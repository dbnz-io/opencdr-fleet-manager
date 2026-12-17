"""Offline contract checks for the inline Fleet StackSet collector."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from botocore.exceptions import ClientError

from opencdr_fleet import stackset_collector as collector
from opencdr_fleet.stackset_evidence import _validate

NOW = datetime(2026, 12, 17, 14, tzinfo=UTC)
OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "prod"}
REGION = OWNER["home_region"]
ADMIN = "222222222222"
RUNTIME = "8" * 64
TEMPLATE = '{"Resources": {}}'
SHA = hashlib.sha256(b'{"Resources":{}}').hexdigest()
DRIFT = {"action": "drift"}


def _binding(name, *accounts, admin=ADMIN):
    return {
        "arn": f"arn:aws:cloudformation:{REGION}:{admin}:stackset/"
        f"{name}:12345678-1234-1234-1234-123456789012",
        "accounts": list(accounts),
        "region": REGION,
        "version": "1.3.1",
        "release_sha256": RUNTIME,
        "template_sha256": SHA,
    }


def _stack(spec):
    name = spec["arn"].split("/")[-1]
    return {
        "StackSetARN": spec["arn"],
        "StackSetName": name.split(":")[0],
        "StackSetId": name,
        "Status": "ACTIVE",
        "PermissionModel": "SERVICE_MANAGED",
        "ManagedExecution": {"Active": False},
        "AutoDeployment": {"Enabled": False},
        "Tags": [
            {"Key": "opencdr:manager", "Value": "opencdr-deploy-stacksets-v1"},
            {"Key": "opencdr:release-sha256", "Value": RUNTIME},
            {"Key": "opencdr:template-sha256", "Value": SHA},
        ],
        "Parameters": [
            {"ParameterKey": "Stage", "ParameterValue": "prod"},
            {
                "ParameterKey": "ArtifactKey",
                "ParameterValue": f"opencdr-stacksets/opencdr/1.3.1/{RUNTIME}/runtime.zip",
            },
        ],
        "TemplateBody": TEMPLATE,
    }


def _instances(spec):
    return [
        {
            "StackSetId": spec["arn"].split("/")[-1],
            "Account": account,
            "Region": spec["region"],
            "Status": "CURRENT",
            "DriftStatus": "NOT_CHECKED",
            "StatusReason": "SENSITIVE",
        }
        for account in spec["accounts"]
    ]


@pytest.fixture
def setup(monkeypatch):
    def prepare(*sets, call_as="DELEGATED_ADMIN", drift="true"):
        s3 = Mock(spec=["put_object"])
        s3.put_object.return_value = {"VersionId": "one"}
        clients = []
        for spec in sets:
            client = Mock(
                spec=[
                    "describe_stack_set",
                    "list_stack_instances",
                    "list_stack_set_operations",
                    "detect_stack_set_drift",
                ]
            )
            client.describe_stack_set.return_value = {"StackSet": _stack(spec)}
            client.list_stack_instances.return_value = {"Summaries": _instances(spec)}
            client.list_stack_set_operations.return_value = {"Summaries": []}
            client.detect_stack_set_drift.side_effect = lambda **kw: {
                "OperationId": kw["OperationId"]
            }
            clients.append(client)
        manifest = {"deployment": OWNER, "sets": list(sets)}
        for key, value in {
            "MANIFEST_JSON": json.dumps(manifest),
            "BUCKET_NAME": "fleet-evidence",
            "OBJECT_KEY": "reports/inventory.json",
            "CALL_AS": call_as,
            "DRIFT_ENABLED": drift,
        }.items():
            monkeypatch.setenv(key, value)
        context = SimpleNamespace(
            invoked_function_arn="arn:aws:lambda:us-east-1:111111111111:function:collector",
            get_remaining_time_in_millis=lambda: 120000,
        )
        monkeypatch.setattr(collector, "_now", lambda: NOW)
        cloud = iter(clients)

        def client(service, *, region_name, config):
            assert config.ignore_configured_endpoint_urls
            assert region_name == REGION
            if service == "s3":
                return s3
            assert service == "cloudformation"
            return next(cloud)

        monkeypatch.setattr(collector.boto3, "client", client)
        return SimpleNamespace(
            cfn=clients[0], clients=clients, s3=s3, context=context, manifest=manifest
        )

    return prepare


@pytest.fixture
def spec():
    return _binding("Core", "444444444444", "333333333333")


def _collect(aws):
    result = collector.handler({}, aws.context)
    aws.s3.put_object.assert_called_once()
    request = aws.s3.put_object.call_args.kwargs
    assert b"SENSITIVE" not in request["Body"]
    data = json.loads(request.pop("Body"))
    assert request == {
        "ContentType": "application/json",
        "ExpectedBucketOwner": OWNER["account_id"],
        "ServerSideEncryption": "AES256",
        "Bucket": "fleet-evidence",
        "Key": "reports/inventory.json",
    }
    assert data.keys() == {"deployment", "reports"}
    assert data["deployment"] == OWNER
    assert result == {"reports": [row["state"] for row in data["reports"]]}
    for row in data["reports"]:
        raw = json.dumps({"deployment": OWNER, "report": row}).encode()
        assert _validate(raw, OWNER, now=NOW)["report"] == row
    return data["reports"]


def test_publishes_one_version_across_three_cohorts_and_bounds_disclosure(setup, spec):
    aws = setup(spec, _binding("B", "555555555555"), _binding("C", "666666666666"))
    one, two = _instances(spec)
    one.update(Status="OUTDATED", DriftStatus="DRIFTED", LastDriftCheckTimestamp=NOW)
    aws.cfn.list_stack_instances.side_effect = [
        {"Summaries": [one], "NextToken": "SENSITIVE"},
        {"Summaries": [two]},
    ]
    aws.clients[1].describe_stack_set.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "SENSITIVE"}}, "DescribeStackSet"
    )
    first, second, third = _collect(aws)
    assert first["source"] == {
        "provider": "aws-cloudformation-stacksets",
        "stack_set_arn": spec["arn"],
        "region": REGION,
        "administration_account_id": ADMIN,
    }
    expected = {"StackSetName": spec["arn"].split("/")[-1], "CallAs": "DELEGATED_ADMIN"}
    aws.cfn.describe_stack_set.assert_called_once_with(**expected)
    aws.cfn.list_stack_instances.assert_called_with(
        **expected, MaxResults=100, NextToken="SENSITIVE"
    )
    assert first["state"] == third["state"] == "complete"
    assert first["scope"]["release_version"] == third["scope"]["release_version"] == "1.3.1"
    assert first["targets"] == [
        {
            "account_id": "333333333333",
            "region": REGION,
            "state": "current",
            "drift": "not_checked",
        },
        {
            "account_id": "444444444444",
            "region": REGION,
            "state": "outdated",
            "drift": "drifted",
            "drift_checked_at": "2026-12-17T14:00:00Z",
        },
    ]
    assert second["state"] == "partial" and second["error_code"] == "access_denied"
    assert second["targets"][0]["state"] == "unavailable"
    assert "release_version" not in second["scope"]
    for client in aws.clients:
        client.detect_stack_set_drift.assert_not_called()
        client.list_stack_set_operations.assert_not_called()


def test_self_uses_exact_owner_and_never_infers_a_drift_time(setup):
    aws = setup(_binding("A", "444444444444", admin=OWNER["account_id"]), call_as="SELF")
    row = aws.cfn.list_stack_instances.return_value["Summaries"][0]
    row.update(DriftStatus="IN_SYNC", LastDriftCheckTimestamp=NOW + timedelta(minutes=1))
    (report,) = _collect(aws)
    assert report["targets"][0]["drift"] == "unknown"
    assert "drift_checked_at" not in report["targets"][0]
    assert aws.cfn.describe_stack_set.call_args.kwargs["CallAs"] == "SELF"


@pytest.mark.parametrize(
    "change",
    [
        lambda s: s.update(StackSetARN="other"),
        lambda s: s.update(StackSetId="other"),
        lambda s: s.update(StackSetName="other"),
        lambda s: s.update(PermissionModel="SELF_MANAGED"),
        lambda s: s.update(Status="DELETED"),
        lambda s: s.update(TemplateBody='{"Resources": {"new": {}}}'),
        lambda s: s["Tags"][0].update(Value="unrelated"),
        lambda s: s["Tags"][1].update(Value="0" * 64),
        lambda s: s["Tags"][2].update(Value="0" * 64),
        lambda s: s["Tags"].append(s["Tags"][1]),
        lambda s: s["Parameters"][0].update(ParameterValue="another"),
        lambda s: s["Parameters"][1].update(ParameterValue="other.zip"),
        lambda s: s["Parameters"].append(s["Parameters"][0]),
    ],
)
def test_unverified_set_cannot_report_version_or_start_drift(setup, spec, change):
    for event in ({}, DRIFT):
        aws = setup(spec)
        change(aws.cfn.describe_stack_set.return_value["StackSet"])
        if event:
            assert collector.handler(event, aws.context) == {"drift": ["unconfirmed"]}
        else:
            (report,) = _collect(aws)
            assert "release_version" not in report["scope"]
            assert {row["state"] for row in report["targets"]} == {"unavailable"}
        aws.cfn.list_stack_instances.assert_not_called()
        aws.cfn.detect_stack_set_drift.assert_not_called()


def test_bad_page_preserves_prior_page_only_and_hides_missing(setup, spec):
    aws = setup(spec)
    one, two = _instances(spec)
    aws.cfn.list_stack_instances.side_effect = [
        {"Summaries": [one], "NextToken": "SENSITIVE"},
        {"Summaries": [two], "NextToken": "SENSITIVE"},
    ]
    (report,) = _collect(aws)
    assert report["state"] == "partial" and report["error_code"] == "invalid_response"
    assert [row["state"] for row in report["targets"]] == ["unavailable", "current"]
    assert "unexpected_count" not in report and "release_version" not in report["scope"]


def test_full_scan_counts_unexpected_instances_privately(setup, spec):
    aws = setup(spec)
    rows = aws.cfn.list_stack_instances.return_value["Summaries"]
    rows[0].update(Account="777777777777")
    (report,) = _collect(aws)
    assert report["unexpected_count"] == 1
    assert "777777777777" not in json.dumps(report)
    assert "release_version" not in report["scope"]
    assert [row["state"] for row in report["targets"]] == ["current", "missing"]


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c.list_stack_instances.return_value["Summaries"].pop(),
        lambda c: c.list_stack_instances.return_value["Summaries"][0].update(
            Account="888888888888"
        ),
        lambda c: c.list_stack_instances.return_value["Summaries"][0].update(Region="us-east-2"),
        lambda c: c.list_stack_instances.return_value["Summaries"][0].update(StackSetId="other"),
        lambda c: c.list_stack_instances.return_value["Summaries"][0].update(
            Account="333333333333"
        ),
        lambda c: c.list_stack_instances.return_value["Summaries"][0].update(
            LastDriftCheckTimestamp=NOW
        ),
        lambda c: c.describe_stack_set.return_value["StackSet"]["AutoDeployment"].update(
            Enabled=True
        ),
        lambda c: c.describe_stack_set.return_value["StackSet"]["ManagedExecution"].update(
            Active=True
        ),
        lambda c: c.describe_stack_set.return_value["StackSet"].update(
            StackSetDriftDetectionDetails={"DriftDetectionStatus": "IN_PROGRESS"}
        ),
        lambda c: c.describe_stack_set.return_value["StackSet"].update(
            StackSetDriftDetectionDetails={"LastDriftCheckTimestamp": NOW}
        ),
        lambda c: c.list_stack_set_operations.return_value.update(Summaries=[{"Status": "QUEUED"}]),
        lambda c: c.list_stack_set_operations.return_value.update(
            Summaries=[{"Status": "RUNNING"}]
        ),
        lambda c: c.list_stack_set_operations.return_value.update(
            Summaries=[{"Status": "SUCCEEDED", "Action": "DETECT_DRIFT", "CreationTimestamp": NOW}]
        ),
        lambda c: c.list_stack_set_operations.return_value.update(NextToken="loop"),
    ],
)
def test_drift_requires_exact_complete_idle_scope(setup, spec, change):
    aws = setup(spec)
    change(aws.cfn)
    collector.handler(DRIFT, aws.context)
    aws.cfn.detect_stack_set_drift.assert_not_called()
    aws.s3.put_object.assert_not_called()


def test_drift_is_opt_in_and_uses_idempotent_operation_id(setup, spec):
    aws = setup(spec, drift="false")
    assert collector.handler(DRIFT, aws.context) == {"drift": "disabled"}
    assert not aws.cfn.mock_calls
    ids = []
    for _ in range(2):
        aws = setup(spec)
        assert collector.handler(DRIFT, aws.context) == {"drift": ["submitted"]}
        aws.cfn.detect_stack_set_drift.assert_called_once()
        call = aws.cfn.detect_stack_set_drift.call_args.kwargs
        assert call["StackSetName"] == spec["arn"].split("/")[-1]
        assert call["CallAs"] == "DELEGATED_ADMIN"
        assert call.keys() == {"OperationId", "CallAs", "StackSetName", "OperationPreferences"}
        ids.append(call["OperationId"])
        aws.s3.put_object.assert_not_called()
    assert ids[0] == ids[1] and ids[0].startswith("ocdr-drift-20261217-")


@pytest.mark.parametrize("event", [{}, DRIFT])
def test_overlapping_targets_rejected_before_reads(event, setup, spec):
    aws = setup(spec, _binding("B", spec["accounts"][0]))
    with pytest.raises(ValueError):
        collector.handler(event, aws.context)
    assert not aws.cfn.mock_calls and not aws.s3.mock_calls


def test_rejects_event_overrides_and_wrong_caller_context(setup, spec):
    aws = setup(spec)
    with pytest.raises(ValueError):
        collector.handler({"action": "drift", "account": "111111111111"}, aws.context)
    aws.context.invoked_function_arn = "arn:aws:lambda:us-east-1:222222222222:function:collector"
    with pytest.raises(ValueError):
        collector.handler({}, aws.context)
    assert not aws.cfn.mock_calls and not aws.s3.mock_calls


def test_rejects_unversioned_result(setup, spec):
    aws = setup(spec)
    aws.s3.put_object.return_value = {"VersionId": "null"}
    with pytest.raises(RuntimeError, match="version unconfirmed"):
        collector.handler({}, aws.context)


def test_drift_rechecks_membership_after_operation_history(setup, spec):
    aws = setup(spec)
    aws.cfn.list_stack_instances.side_effect = [
        {"Summaries": _instances(spec)},
        {"Summaries": _instances(spec)[:1]},
    ]
    assert collector.handler(DRIFT, aws.context) == {"drift": ["blocked"]}
    aws.cfn.detect_stack_set_drift.assert_not_called()


def test_drift_rechecks_template_after_operation_history(setup, spec):
    aws = setup(spec)
    aws.cfn.describe_stack_set.side_effect = [
        {"StackSet": _stack(spec)},
        {"StackSet": dict(_stack(spec), TemplateBody="{}")},
    ]
    assert collector.handler(DRIFT, aws.context) == {"drift": ["unconfirmed"]}
    aws.cfn.detect_stack_set_drift.assert_not_called()


def test_drift_unknown_submission_never_replayed_in_invocation(setup, spec):
    aws = setup(spec)
    aws.cfn.detect_stack_set_drift.side_effect = ClientError(
        {"Error": {"Code": "RequestTimeout", "Message": "SENSITIVE"}}, "DetectStackSetDrift"
    )
    assert collector.handler(DRIFT, aws.context) == {"drift": ["unconfirmed"]}
    aws.cfn.detect_stack_set_drift.assert_called_once()
    aws.s3.put_object.assert_not_called()


def test_upload_error_does_not_include_provider_details(setup, spec):
    aws = setup(spec)
    aws.s3.put_object.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "SENSITIVE"}}, "PutObject"
    )
    with pytest.raises(RuntimeError, match="upload unconfirmed") as failed:
        collector.handler({}, aws.context)
    assert "SENSITIVE" not in str(failed.value)
    assert failed.value.__suppress_context__
    aws.s3.put_object.assert_called_once()


def test_preserves_publication_budget_when_remaining_time_short(setup, spec):
    aws = setup(spec)
    aws.context.get_remaining_time_in_millis = lambda: 12000
    (report,) = _collect(aws)
    assert report["error_code"] == "limit_exceeded"
    assert report["state"] == "partial"
    assert not aws.cfn.mock_calls


def test_independent_core_stages_still_belong_to_one_fleet(setup, spec):
    regional = dict(_binding("B", "444444444444"), region="us-east-2", stage="prod-use2")
    aws = setup(spec, regional)
    aws.clients[1].describe_stack_set.return_value["StackSet"]["Parameters"][0].update(
        ParameterValue="prod-use2"
    )
    first, second = _collect(aws)
    assert first["scope"]["stage"] == "prod"
    assert second["scope"]["stage"] == "prod-use2"
    assert second["scope"]["release_version"] == regional["version"]
    assert second["targets"][0]["region"] == "us-east-2"


def test_drift_requires_exact_regional_core_stage(setup, spec):
    aws = setup(dict(spec, stage="prod-use2"))
    assert collector.handler(DRIFT, aws.context) == {"drift": ["unconfirmed"]}
    aws.cfn.detect_stack_set_drift.assert_not_called()


@pytest.mark.parametrize("stage", ["prod", "", None, "prod/foo", "TEST"])
def test_rejects_redundant_or_invalid_stage_override(setup, spec, stage):
    aws = setup(dict(spec, stage=stage))
    with pytest.raises(ValueError):
        collector.handler({}, aws.context)
    assert not aws.cfn.mock_calls and not aws.s3.mock_calls
