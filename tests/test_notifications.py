"""Fleet HTTP, real collector transaction and stream seam with moto, no outbound effects."""

import hashlib
import json
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import yaml
from test_cases import ACTOR, IDENTITY
from test_detections import factory, message, page
from test_detections import iam_agent as agent_fixture
from test_infrastructure import Loader

from opencdr_fleet import handlers
from opencdr_fleet import notification_channels as channels
from opencdr_fleet import notification_delivery as delivery
from opencdr_fleet._contracts.delegation import CURRENT
from opencdr_fleet.detections import collect_detections
from opencdr_fleet.models import FleetError
from opencdr_fleet.store import wire

iam_agent = agent_fixture
OWNER = {"account_id": "123456789012", "home_region": "us-east-1", "stage": "test"}
STREAM = "arn:aws:dynamodb:us-east-1:123456789012:table/detections/stream/now"
CONTEXT = SimpleNamespace(
    invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:x", aws_request_id="test"
)
SLACK = "https://hooks.slack.com/services/T00/B00/mock_token_a"
DISCORD = "https://discord.com/api/webhooks/123456/fake_mock_token"
JIRA = {
    "base_url": "https://example.atlassian.net",
    "project_key": "SEC",
    "email": "user@example.com",
    "api_token": "mock_token",
}
SNS = "arn:aws:sns:us-east-1:123456789012:opencdr-alerts"


@pytest.fixture
def api(detection_store, monkeypatch):
    for key, val in {
        "CASE_TABLE_NAME": "cases",
        "NOTIFICATION_TABLE": "notifications",
        "NOTIFICATION_STACK_ID": "stack-a",
        "NOTIFICATION_STREAM_ARN": STREAM,
        "DETECTION_POLLING_ENABLED": "true",
        "FLEET_REVIEW_ENFORCEMENT": "true",
    }.items():
        monkeypatch.setenv(key, val)
    for name in ("cases", "notifications"):
        detection_store.client.create_table(
            TableName=name,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
        )
    for module in (handlers, delivery):
        monkeypatch.setattr(module, "Store", lambda: detection_store)

    def call(
        action="",
        payload=None,
        *,
        tier="administrator",
        identity=IDENTITY,
        status=200,
        path=None,
        method=None,
    ):
        monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", tier)
        request = {
            "httpMethod": method or ("POST" if action else "GET"),
            "path": "/management/"
            + tier
            + "/v1/"
            + (path or ("notifications" + ("/" + action if action else ""))),
            "requestContext": {"identity": identity},
            "body": json.dumps(payload or {}),
        }
        resp = handlers.api(request, CONTEXT)
        result = json.loads(resp["body"])
        assert resp["statusCode"] == status, result
        if status == 200:
            assert result["deployment"] == OWNER
        return result

    return call


def payload(channel="slack", rev=0):
    return {"channel": channel, "request_id": uuid.uuid4().hex, "expected_rev": rev}


def setup(channel="slack", rev=0, agents=None):
    return {
        **payload(channel, rev),
        "config": {"webhook_url": SLACK if channel == "slack" else DISCORD},
        "agents": agents or ["account-a"],
        "severities": ["HIGH", "CRITICAL"],
    }


def reviewed(api, data, action="setup"):
    result = api("review", {**data, "action": action})
    assert result["state"] == "pending"
    return {**data, "approval_id": result["approval_id"]}


def live(store, sequence=1, severity="HIGH"):
    raw = page(sequence=sequence)
    raw["items"][0]["payload"].update(
        severity=severity,
        _opencdr_delivery={"schema": "1.0.0", "origin": "live"},
        raw_secret="private",
    )
    result = collect_detections(store, message(int(time.time() * 1000) + sequence), factory(raw)[0])
    assert result["records"] == 1
    key = hashlib.sha256(f"d-{sequence}".encode()).hexdigest()
    return {
        "eventName": "INSERT",
        "eventSource": "aws:dynamodb",
        "eventSourceARN": STREAM,
        "dynamodb": {"Keys": wire({"pk": "AGENT#account-a", "sk": "DETECTION#" + key})},
    }


def test_complete_scope_delivery_and_cleanup(api, detection_store, iam_agent, monkeypatch):
    store = detection_store
    send = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "send", send)
    assert not api()["channels"]
    earlier = live(store)
    data = reviewed(api, setup())
    assert not api()["channels"]
    result = api("setup", data)
    assert api("setup", data) == result
    assert result["state"] == "saved" and result["revision"] == 1
    assert api()["last_change"] == {
        "channel": "slack",
        "action": "setup",
        "request_id": data["request_id"],
    }
    params = store.ssm.describe_parameters()["Parameters"]
    assert len(params) == 1 and params[0]["Type"] == "SecureString"
    assert "mock_token" not in str(store.ddb.Table("notifications").scan())
    current = live(store, 2)
    low = live(store, 3, "low")
    for event in [earlier, low, {**current, "eventName": "MODIFY"}]:
        delivery.worker({"Records": [event]}, CONTEXT)
    send.assert_not_called()
    for _ in range(2):
        delivery.worker({"Records": [current]}, CONTEXT)
    send.assert_called_once()
    channel, value, owner, notice = send.call_args.args
    assert channel == "slack" and value == data["config"] and owner == OWNER
    assert notice["agent_id"] == iam_agent["agent_id"] and "private" not in str(notice)
    assert notice["severity"] == "HIGH" and notice["test"] is False
    test = payload(rev=1)
    assert api("test", test)["state"] == "accepted"
    assert api("test", test)["state"] == "accepted" and send.call_count == 2
    info = api()["channels"][0]
    assert info["last_test"]["request_id"] == test["request_id"]
    assert info["last_delivery"]["request_id"] == notice["request_id"]
    assert "mock_token" not in str(info)
    remove = reviewed(api, payload(rev=1), "remove")
    assert api("remove", remove)["state"] == "removed"
    assert api()["channels"] == [] and not store.ssm.describe_parameters()["Parameters"]
    assert not delivery.dispatch_record(store, live(store, 4))
    assert send.call_count == 2


def test_review_bindings_and_replay(api, iam_agent, monkeypatch):
    data = setup()
    api("setup", data, status=428)
    body = reviewed(api, data)
    for override in (
        {"agents": ["*"]},
        {"config": {"webhook_url": SLACK + "x"}},
        {"severities": ["LOW"]},
    ):
        api("setup", {**body, **override}, status=409)
    other = {**IDENTITY, "caller": "AROAABCDEFGHIJKLMNOPQ:other"}
    api("setup", body, status=409, identity=other)
    api("review", {**data, "action": "setup", "agents": ["missing"]}, status=404)
    assert api()["revision"] == 0
    stale = reviewed(api, setup())
    api("setup", body)
    api("setup", stale, status=409)
    api("setup", {**body, "agents": ["*"]}, status=409)
    monkeypatch.setenv("NOTIFICATION_STACK_ID", "replaced")
    api(status=409)


def test_direct_admin_only(api):
    for tier in ("operator", "observer", "responder", "triage", "integration"):
        api(tier=tier, status=403)
    token = CURRENT.set(object())
    try:
        api(status=403)
    finally:
        CURRENT.reset(token)


def test_failed_channel_independent_from_unknown_no_resend(
    api, detection_store, iam_agent, monkeypatch
):
    api("setup", reviewed(api, setup(agents=["*"])))
    api("setup", reviewed(api, setup("discord", 1)))
    send = MagicMock(side_effect=lambda name, *_: "failed" if name == "slack" else "unknown")
    monkeypatch.setattr(channels, "send", send)
    event = live(detection_store)
    for _ in range(2):
        results = delivery.dispatch_record(detection_store, event)
        assert {result["state"] for result in results} == {"unknown", "failed"}
    assert send.call_count == 2
    disabled = live(detection_store, 2)
    detection_store.registry.update_item(
        Key={"id": iam_agent["id"]},
        UpdateExpression="SET enabled=:no",
        ExpressionAttributeValues={":no": False},
    )
    assert delivery.dispatch_record(detection_store, disabled) == [] and send.call_count == 2


def test_lost_receipt_keeps_unknown_original_claim(api, detection_store, monkeypatch):
    api("setup", reviewed(api, setup(agents=["*"])))
    table = detection_store.ddb.Table("notifications")
    sender = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "send", sender)
    monkeypatch.setattr(table, "update_item", MagicMock(side_effect=TimeoutError))
    before = delivery.current(table)
    key = uuid.uuid4().hex
    for _ in range(2):
        result = delivery.attempt(detection_store, table, before, "slack", key, actor=ACTOR)
        assert result["state"] == "unknown"
    sender.assert_called_once()


def test_live_eligibility_excludes_historical_and_guardduty():
    event = page()["items"][0]
    assert not delivery.candidate(event)
    event["payload"]["_opencdr_delivery"] = {"schema": "1.0.0", "origin": "live"}
    assert delivery.candidate(event)
    for change in ("detection.backfilled", "detection.handling_updated"):
        assert not delivery.candidate({**event, "change_type": change})
    for disallowed in (
        {"source": "guardduty"},
        {"notify": False},
        {"notify": "true"},
        {"primary_signal": {"source": "aws.guardduty"}},
    ):
        assert not delivery.candidate({**event, "payload": {**event["payload"], **disallowed}})


def owner_setup(api, status=200):
    grant = {
        "enabled": True,
        "target_ids": ["account-a"],
        "operations": ["configuration.write"],
        "expires_at": int(time.time()) + 3600,
        "permissions": ["read", "approve", "mutate", "policy_admin"],
    }
    api(
        "grant",
        {
            "request_id": uuid.uuid4().hex,
            "reason": "Owner grant",
            "expected_rev": 0,
            "grant": grant,
        },
        method="PUT",
        path="review-grants/" + ACTOR,
    )
    policy = {
        "reviewers": [ACTOR],
        "allow_self_if_sole": True,
        "emergency_actors": [],
        "max_lifetime_seconds": 3600,
        "operations": ["configuration.write"],
    }
    api(
        "policy",
        {
            "request_id": uuid.uuid4().hex,
            "reason": "Owner review",
            "expected_rev": 0,
            "policy": policy,
        },
        method="PUT",
        path="review-policy",
        status=status,
    )


def test_owner_review_policy_is_mandatory_and_secrets_stay_out_of_material(api, iam_agent):
    pending = reviewed(api, setup())
    owner_setup(api)
    assert api()["owner_review_required"]
    api("setup", pending, status=404)
    api("review", {**setup(agents=["*"]), "action": "setup"}, status=403)
    data = reviewed(api, setup())
    key = data["approval_id"]
    review = api(path="reviews/" + key)
    assert review["review"]["state"] == "pending" and "mock_token" not in str(review)
    api("setup", data, status=403)
    assert not api()["channels"]
    approval = {
        "request_id": uuid.uuid4().hex,
        "reason": "Reviewed destination",
        "expected_rev": 1,
        "mode": "self_exception",
        "approve": True,
    }
    api("decision", approval, path="reviews/" + key + "/decisions")
    api("setup", {**data, "severities": ["LOW"]}, status=409)
    assert api("setup", data)["state"] == "saved"


@pytest.mark.parametrize(
    "value",
    [
        {"agents": ["*", "account-a"]},
        {"agents": []},
        {"severities": []},
        {"severities": ["UNKNOWN"]},
        {"config": {"webhook_url": "https://example.org"}},
        {"config": {"webhook_url": "https://hooks.slack.com.evil.invalid/services/t/b/c"}},
        {"config": {"webhook_url": "https://user@hooks.slack.com/services/t/b/c"}},
        {"channel": "jira", "config": {**JIRA, "base_url": "https://another.example.com"}},
        {
            "channel": "email",
            "config": {"topic_arn": "arn:aws:sns:us-east-1:123456789123:opencdr-logs"},
        },
        {"channel": "webhook", "config": {"webhook_url": "https://127.0.0.1/"}},
        {"channel": "webhook", "config": {"webhook_url": "http://public.example.com/"}},
        {"channel": "webhook", "config": {"webhook_url": "https://internal.example.com:444"}},
        {"channel": "securityhub", "config": {"key": "forged"}},
    ],
)
def test_validation(value, monkeypatch):
    monkeypatch.setenv("SECURITY_ACCOUNT_ID", OWNER["account_id"])
    monkeypatch.setenv("AWS_DEFAULT_REGION", OWNER["home_region"])
    monkeypatch.setenv("FLEET_STAGE", OWNER["stage"])
    from opencdr_fleet.notifications import _check

    with pytest.raises(FleetError):
        _check("setup", {**setup(), **value})


def test_public_dns_restriction_and_ambiguous_transport(monkeypatch):
    fake = MagicMock(
        return_value=[(None, None, None, None, (ip, 443)) for ip in ("1.1.1.1", "10.0.0.5")]
    )
    monkeypatch.setattr(channels.socket, "getaddrinfo", fake)
    with pytest.raises(FleetError):
        channels._address("public.invalid")
    fake.return_value = fake.return_value[:1]
    assert channels._address("public.invalid") == ("1.1.1.1", 443)
    post = MagicMock(side_effect=TimeoutError)
    monkeypatch.setattr(channels, "_post", post)
    assert channels.send("slack", setup()["config"], OWNER, delivery._message("x")) == "unknown"
    post.assert_called_once()


def test_all_transports_only_claim_acceptance_with_receipt(monkeypatch):
    client = MagicMock()
    client.meta.partition = "aws"
    client.publish.return_value = {"MessageId": "test"}
    client.batch_import_findings.return_value = {"SuccessCount": 1, "FailedCount": 0}
    monkeypatch.setattr(channels.boto3, "client", MagicMock(return_value=client))
    post = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "_post", post)
    notice = delivery._message("request")
    assert channels.send("jira", JIRA, OWNER, notice) == "accepted"
    assert post.call_args.args[0].endswith("/rest/api/3/issue")
    assert "api_token" not in str(post.call_args.args[2])
    assert channels.send("discord", setup("discord")["config"], OWNER, notice) == "accepted"
    assert post.call_args.args[2]["allowed_mentions"] == {"parse": []}
    assert channels.send("slack", setup()["config"], OWNER, notice) == "accepted"
    assert (
        channels.send("webhook", {"webhook_url": "https://example.org"}, OWNER, notice)
        == "accepted"
    )
    assert channels.send("securityhub", {}, OWNER, notice) == "accepted"
    assert channels.send("email", {"topic_arn": SNS}, OWNER, notice) == "accepted"
    client.publish.return_value = {}
    client.batch_import_findings.return_value = {"SuccessCount": 0, "FailedCount": 1}
    assert channels.send("securityhub", {}, OWNER, notice) == "failed"
    assert channels.send("email", {"topic_arn": SNS}, OWNER, notice) == "unknown"


def test_stream_and_delivery_iam_isolation():
    config = yaml.load(
        (Path(__file__).resolve().parents[1] / "serverless.yml").read_text(), Loader=Loader
    )
    functions = config["functions"]
    resources = config["resources"]["Resources"]
    worker = functions["notificationDelivery"]
    assert worker["handler"] == "opencdr_fleet.notification_delivery.worker"
    assert resources["NotificationTable"]["DeletionPolicy"] == "Retain"
    assert resources["DetectionTable"]["Properties"]["StreamSpecification"] == {
        "StreamViewType": "KEYS_ONLY"
    }
    mapping = resources["NotificationStreamMapping"]["Properties"]
    assert mapping["BatchSize"] == 1 and mapping["MaximumRetryAttempts"] == 3
    assert "detectionPollingEnabled" in mapping["Enabled"]
    assert mapping["StartingPosition"] == "LATEST"
    assert "ssm:PutParameter" not in str(worker)
    assert "execute-api:Invoke" not in str(worker)
    for name, fn in functions.items():
        if name not in ("notificationDelivery", "managementAdministrator"):
            assert "NotificationTable.Arn" not in str(fn)
            assert "/notifications/*" not in str(fn)


def test_owner_transition_requires_narrow_scope_first(api, iam_agent):
    api("setup", reviewed(api, setup(agents=["*"])))
    owner_setup(api, status=409)
    assert not api()["owner_review_required"]


def test_remove_while_collection_disabled_and_agent_missing(
    api, detection_store, iam_agent, monkeypatch
):
    api("setup", reviewed(api, setup()))
    monkeypatch.setenv("DETECTION_POLLING_ENABLED", "false")
    assert api()["collection_enabled"] is False
    api("test", payload(rev=1), status=409)
    api("review", {**setup(rev=1), "action": "setup"}, status=409)
    detection_store.registry.delete_item(Key={"id": iam_agent["id"]})
    assert api("remove", reviewed(api, payload(rev=1), "remove"))["state"] == "removed"


def test_agent_id_reuse_never_inherits_destination(api, detection_store, iam_agent, monkeypatch):
    api("setup", reviewed(api, setup()))
    sender = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "send", sender)
    current = live(detection_store)
    detection_store.registry.update_item(
        Key={"id": iam_agent["id"]},
        UpdateExpression="SET created_at=:new",
        ExpressionAttributeValues={":new": "replacement"},
    )
    assert delivery.dispatch_record(detection_store, current) == []
    assert delivery.dispatch_record(detection_store, live(detection_store, 2)) == []
    sender.assert_not_called()


def test_fresh_members_only_in_explicit_wildcard(api, detection_store, monkeypatch):
    from opencdr_fleet.models import registration

    api("setup", reviewed(api, setup(agents=["*"])))
    detection_store.save_agent(
        registration(
            {
                "agent_id": "account-a",
                "account_id": "111111111111",
                "region": "us-east-1",
                "stage": "prod",
                "api_url": "https://abc123.execute-api.us-east-1.amazonaws.com/prod",
            }
        ),
        create=True,
    )
    sender = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "send", sender)
    assert (
        delivery.dispatch_record(detection_store, live(detection_store))[0]["state"] == "accepted"
    )
    sender.assert_called_once()


def test_lost_ssm_reference_rejects_test_without_sending(api, detection_store, monkeypatch):
    sender = MagicMock(return_value="accepted")
    monkeypatch.setattr(channels, "send", sender)
    api("setup", reviewed(api, setup(agents=["*"])))
    name = detection_store.ssm.describe_parameters()["Parameters"][0]["Name"]
    detection_store.ssm.put_parameter(
        Name=name,
        Overwrite=True,
        Type="SecureString",
        Value=json.dumps({"webhook_url": SLACK + "different"}),
    )
    api("test", payload(rev=1), status=409)
    sender.assert_not_called()
