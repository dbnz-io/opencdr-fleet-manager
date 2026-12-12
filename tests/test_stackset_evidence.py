import io
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from opencdr_fleet import handlers
from opencdr_fleet.models import FleetError
from opencdr_fleet.stackset_evidence import MAX_REPORT_BYTES, read_report

ACCOUNT = "123456789012"
OBSERVED_AT = "2026-12-05T12:00:00Z"
NOW = datetime(2026, 12, 5, 13, tzinfo=UTC)
REPORT_PATH = "/management/observer/v1/deployments/stackset"


@pytest.fixture(autouse=True)
def fleet_environment(monkeypatch):
    for key, value in {
        "SECURITY_ACCOUNT_ID": ACCOUNT,
        "AWS_REGION": "us-east-2",
        "FLEET_STAGE": "security",
        "STACKSET_EVIDENCE_OBJECT": "report-bucket/fleet/production.json",
        "FLEET_MANAGEMENT_ACCESS": "observer",
    }.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def envelope():
    return {
        "deployment": {"account_id": ACCOUNT, "home_region": "us-east-2", "stage": "security"},
        "report": {
            "schema": "opencdr.stackset-inventory/v1",
            "collected_at": OBSERVED_AT,
            "source": {
                "provider": "aws-cloudformation-stacksets",
                "stack_set_arn": (
                    "arn:aws:cloudformation:us-east-1:888888888888:stackset/"
                    "OpenCDR-Core:e671120a-7c1b-4c70-816d-48416e5d993b"
                ),
                "administration_account_id": "888888888888",
                "region": "us-east-1",
            },
            "scope": {
                "sha256": "b" * 64,
                "expected_count": 1,
                "stage": "prod",
                "management": "gitops",
                "release_version": "1.3.1+1",
            },
            "state": "complete",
            "targets": [
                {
                    "account_id": "111111111111",
                    "region": "us-east-1",
                    "state": "current",
                    "drift": "drifted",
                    "drift_checked_at": "2026-12-05T11:46:00Z",
                }
            ],
            "unexpected_count": 0,
        },
    }


class S3:
    def __init__(self, value, *, declared=None, error=None):
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.body = io.BytesIO(data)
        self.declared = len(data) if declared is None else declared
        self.error = error
        self.calls = []

    def get_object(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise ClientError({"Error": {"Code": self.error, "Message": "SENSITIVE"}}, "GetObject")
        return {"Body": self.body, "ContentLength": self.declared}


@pytest.mark.parametrize("management", ["gitops", "cli"])
def test_evidence_reads_the_fixed_same_account_object(envelope, management):
    envelope["report"]["scope"]["management"] = management
    s3 = S3(envelope)
    assert read_report(s3=s3, now=NOW) == envelope
    assert s3.calls == [
        {
            "Bucket": "report-bucket",
            "Key": "fleet/production.json",
            "ExpectedBucketOwner": ACCOUNT,
        }
    ]
    assert s3.body.closed


@pytest.mark.parametrize(
    "location",
    ["", "report-bucket/*", "report-bucket/${aws:userid}.json", "report-bucket/../prod.json"],
)
def test_missing_or_unsafe_location_never_reads_s3(monkeypatch, location):
    monkeypatch.setenv("STACKSET_EVIDENCE_OBJECT", location)
    s3 = S3({})
    with pytest.raises(FleetError, match="^stackset_report_unavailable$"):
        read_report(s3=s3, now=NOW)
    assert s3.calls == []


@pytest.mark.parametrize("error", ["AccessDenied", "NoSuchKey"])
def test_unreadable_object_has_one_redacted_error(envelope, error):
    with pytest.raises(FleetError, match="^stackset_report_unavailable$") as exc:
        read_report(s3=S3(envelope, error=error), now=NOW)
    assert exc.value.status == 503


@pytest.mark.parametrize("declared", [2, MAX_REPORT_BYTES + 1])
def test_caps_stream_before_decoding_and_closes_it(envelope, declared):
    s3 = S3(envelope, declared=declared)
    with pytest.raises(FleetError, match="^stackset_report_unavailable$"):
        read_report(s3=s3, now=NOW)
    assert s3.body.closed


@pytest.mark.parametrize(
    "edit",
    [
        lambda e: e["deployment"].update(stage="other"),
        lambda e: e["deployment"].update(home_region="us-east-1"),
        lambda e: e["deployment"].update(account_id="222222222222"),
        lambda e: e["report"]["source"].update(administration_account_id="000000000000"),
        lambda e: e["report"]["source"].update(region="eu-west-1"),
        lambda e: e["report"]["scope"].update(expected_count=True),
        lambda e: e["report"]["scope"].update(stage="Unexpected"),
        lambda e: e["report"]["scope"].update(management="browser"),
        lambda e: e["report"]["scope"].update(release_version="bad/stage"),
        lambda e: e["report"].update(collected_at="2026-12-05T13:05:00Z"),
        lambda e: e["report"]["targets"][0].update(drift_checked_at="2026-12-05T13:00:00Z"),
        lambda e: e["report"]["targets"][0].update(status_reason="SENSITIVE"),
        lambda e: e["report"]["targets"][0].update(drift="not_checked"),
        lambda e: e["report"].update(
            state="partial", error_code="request_failed", unexpected_count=2
        ),
    ],
)
def test_rejects_wrong_identity_schema_and_untrustworthy_time(envelope, edit):
    edit(envelope)
    with pytest.raises(FleetError, match="^stackset_report_unavailable$"):
        read_report(s3=S3(envelope), now=NOW)


def test_partial_keeps_observed_rows_but_cannot_claim_missing(envelope):
    report = envelope["report"]
    del report["unexpected_count"]
    report.update(state="partial", error_code="request_failed")
    report["scope"]["expected_count"] = 2
    report["targets"].append(
        {
            "account_id": "222222222222",
            "region": "us-east-2",
            "state": "unavailable",
            "drift": "unknown",
        }
    )
    assert read_report(s3=S3(envelope), now=NOW) == envelope
    report["targets"][1]["state"] = "missing"
    with pytest.raises(FleetError, match="^stackset_report_unavailable$"):
        read_report(s3=S3(envelope), now=NOW)


def test_duplicate_targets_and_duplicate_raw_json_keys_are_rejected(envelope):
    raw = json.dumps(envelope).replace('"deployment":', '"deployment": {}, "deployment":', 1)
    report = envelope["report"]
    report["scope"]["expected_count"] = 2
    report["targets"].append(report["targets"][0].copy())
    for value in (raw.encode(), envelope):
        with pytest.raises(FleetError, match="^stackset_report_unavailable$"):
            read_report(s3=S3(value), now=NOW)


def test_iam_observer_endpoint_only(monkeypatch, envelope):
    monkeypatch.delenv("CASE_TABLE_NAME", raising=False)
    monkeypatch.setattr(handlers, "Store", lambda: None)
    s3 = S3(envelope)
    monkeypatch.setattr(
        "opencdr_fleet.stackset_evidence.read_report", lambda: read_report(s3=s3, now=NOW)
    )
    context = SimpleNamespace(
        invoked_function_arn=f"arn:aws:lambda:us-east-2:{ACCOUNT}:function:fleet",
        aws_request_id="fixture",
    )
    role = f"arn:aws:iam::{ACCOUNT}:role/ApprovedFleetObserver"
    event = {
        "path": REPORT_PATH,
        "httpMethod": "GET",
        "requestContext": {"identity": {"userArn": role}},
    }
    assert handlers.api({**event, "requestContext": {}}, context)["statusCode"] == 403
    assert handlers.api({**event, "httpMethod": "POST"}, context)["statusCode"] == 403
    assert (
        handlers.api({**event, "queryStringParameters": {"key": "other.json"}}, context)[
            "statusCode"
        ]
        == 400
    )
    wrong_context = SimpleNamespace(
        invoked_function_arn="arn:aws:lambda:us-east-2:999999999999:function:fleet",
        aws_request_id="fixture",
    )
    assert handlers.api(event, wrong_context)["statusCode"] == 503
    assert not s3.calls
    result = handlers.api(event, context)
    assert result["statusCode"] == 200
    assert result["headers"]["Cache-Control"] == "no-store"
    assert json.loads(result["body"]) == envelope
    assert len(s3.calls) == 1
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "operator")
    assert (
        handlers.api({**event, "path": REPORT_PATH.replace("/observer/", "/operator/")}, context)[
            "statusCode"
        ]
        == 404
    )
    assert len(s3.calls) == 1
