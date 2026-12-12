"""Actual delegated Fleet handlers and Moto registry; no live downstream Core reads."""

import json
import time
from decimal import Decimal
from types import SimpleNamespace

import pytest

from opencdr_fleet import handlers, identity
from opencdr_fleet._contracts.delegation import actor_id
from opencdr_fleet._contracts.identity_store import Identities
from opencdr_fleet.agent_inventory import digest
from opencdr_fleet.models import FleetError, cursor_decode, cursor_encode, public_registration

OWNER = {"account_id": "123456789012", "home_region": "us-east-1", "stage": "test"}
PRINCIPAL = "aws:123456789012:AROAABCDEFGHIJKLMNOP"


@pytest.fixture
def inventory_api(store, agent_record, monkeypatch):
    monkeypatch.setenv("CASE_TABLE_NAME", "inventory-identities")
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "observer")
    store.client.create_table(
        TableName="inventory-identities",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    for name in ["a", "b", "c", "d", "e", "hidden"]:
        row = {
            **agent_record,
            "id": "AGENT#" + name,
            "agent_id": name,
            "name": name,
            "api_url": "https://secret.execute-api.us-east-1.amazonaws.com/prod",
            "auth_mode": "iam",
            "allow_writes": True,
        }
        if name == "hidden":
            row.update(name="HIDDEN-SENTINEL", account_id="999999999999")
        store.registry.put_item(Item=row)
    admin = Identities(store.client, "inventory-identities", "owner-admin", store.get_agent)
    common = {"expected_rev": 0, "request_id": "0" * 32, "reason": "Offline scope"}
    admin.update(
        "issuer",
        "opencdr-saas",
        {**common, "tenant": "org-a", "principals": [PRINCIPAL], "enabled": True},
    )
    actors = [actor_id("opencdr-saas", "org-a", s) for s in ("user-a", "user-b")]
    grants = []
    for subject, actor in zip(("user-a", "user-b"), actors, strict=True):
        grant = {
            **common,
            "issuer": "opencdr-saas",
            "tenant": "org-a",
            "subject": subject,
            "permissions": ["read"],
            "agent_ids": ["a", "b", "c", "d", "e"],
            "enabled": True,
        }
        admin.update("subject", actor, grant)
        grants.append(grant)
    monkeypatch.setattr(handlers, "Store", lambda: store)
    monkeypatch.setattr(identity, "Store", lambda: store)
    context = SimpleNamespace(
        invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:api",
        aws_request_id="offline",
    )

    def call(
        query=None, subject="user-a", owner=None, delegated=True, path="/v1/configuration/inventory"
    ):
        now = int(time.time())
        envelope = {
            "identity": {
                "issuer": "opencdr-saas",
                "tenant": "org-a",
                "subject": subject,
                "audience": owner or OWNER,
                "issued_at": now,
                "expires_at": now + 60,
            },
            "operation": {
                "method": "GET",
                "path": path,
                "query": query or {"kind": "agents"},
                "body": {},
            },
        }
        event = {
            "httpMethod": "POST" if delegated else "GET",
            "path": "/management/observer" + ("/v1/delegated" if delegated else path),
            "requestContext": {
                "identity": {
                    "userArn": "arn:aws:sts::123456789012:assumed-role/test/session",
                    "caller": PRINCIPAL.split(":")[-1] + ":session",
                }
            },
            "body": json.dumps(envelope) if delegated else "{}",
            "queryStringParameters": {} if delegated else query or {"kind": "agents"},
        }
        response = handlers.api(event, context)
        return response["statusCode"], json.loads(response["body"])

    return store, admin, actors, grants, call


def test_delegated_scope_before_pagination_and_safe_projection(inventory_api, monkeypatch):
    store, _, _, _, call = inventory_api
    read = store.get_agent
    seen = []

    def tracked(name):
        seen.append(name)
        return read(name)

    monkeypatch.setattr(store, "get_agent", tracked)
    pages = []
    cursor = None
    while True:
        status, page = call(
            {"kind": "agents", "limit": "2", **({"cursor": cursor} if cursor else {})}
        )
        assert status == 200, page
        pages.append(page)
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert [row["agent_id"] for p in pages for row in p["items"]] == ["a", "b", "c", "d", "e"]
    assert all(p["snapshot"] is False and p["examined"] == len(p["items"]) for p in pages)
    assert set(seen) == {"a", "b", "c", "d", "e"}
    assert all(row["eligible"] for p in pages for row in p["items"])
    assert pages[0]["items"][0]["registration_sha256"] == digest(public_registration(read("a")))
    public = json.dumps(pages)
    for secret in [
        "HIDDEN-SENTINEL",
        "999999999999",
        "api_url",
        "auth_mode",
        "allow_writes",
        "secret.execute-api",
        "poll_token",
    ]:
        assert secret not in public
    status, report = call(path="/v1/status")
    assert status == 200
    assert report["capabilities"]["authorized_agent_inventory"] == "1.0.0"


def test_unknown_missing_disabled_and_legacy_metadata_stay_visible(inventory_api):
    store, _, _, _, call = inventory_api
    store.registry.update_item(Key={"id": "AGENT#b"}, UpdateExpression="REMOVE rev")
    store.registry.update_item(
        Key={"id": "AGENT#c"},
        UpdateExpression="SET enabled=:no",
        ExpressionAttributeValues={":no": False},
    )
    store.registry.update_item(
        Key={"id": "AGENT#d"},
        UpdateExpression="SET account_id=:bad, rev=:huge",
        ExpressionAttributeValues={":bad": "broken", ":huge": Decimal("9007199254740992")},
    )
    store.registry.delete_item(Key={"id": "AGENT#e"})
    status, page = call()
    assert status == 200, page
    by = {r["agent_id"]: r for r in page["items"]}
    assert by["a"]["eligible"] is True
    assert by["b"]["registration_rev"] is None and by["b"]["eligible"] is False
    assert by["c"]["enabled"] is False and by["c"]["unavailable_reason"] == "agent_disabled"
    assert by["d"]["owner"] is None and by["d"]["registration_rev"] is None
    assert (
        by["e"]["registration_sha256"] is None
        and by["e"]["unavailable_reason"] == "registration_missing"
    )
    assert all(r["registration_rev"] != 0 for r in page["items"])


@pytest.mark.parametrize(
    "change", ["registration", "actor", "owner", "scope-revision", "limit", "expired"]
)
def test_cursor_bound_to_current_evidence_identity_scope_and_time(inventory_api, change):
    store, admin, actors, grants, call = inventory_api
    status, first = call({"kind": "agents", "limit": "2"})
    assert status == 200
    query = {"kind": "agents", "limit": "2", "cursor": first["next_cursor"]}
    kwargs = {}
    if change == "registration":
        store.registry.update_item(
            Key={"id": "AGENT#e"},
            UpdateExpression="SET rev=:r",
            ExpressionAttributeValues={":r": 99},
        )
    if change == "actor":
        kwargs["subject"] = "user-b"
    if change == "owner":
        kwargs["owner"] = {**OWNER, "stage": "wrong"}
    if change == "scope-revision":
        admin.update(
            "subject",
            actors[0],
            {
                **grants[0],
                "expected_rev": 1,
                "request_id": "1" * 32,
                "agent_ids": ["a", "b", "c", "d"],
            },
        )
    if change == "limit":
        query["limit"] = "3"
    if change == "expired":
        token = cursor_decode(query["cursor"])
        token.update(issued_at=int(time.time()) - 61, expires_at=int(time.time()) - 1)
        query["cursor"] = cursor_encode(token)
    status, body = call(query, **kwargs)
    assert status in {400, 403, 409}, body
    assert "items" not in body


@pytest.mark.parametrize(
    "mode",
    ["permission", "revoked", "direct", "unreadable", "revoke-during-read", "change-during-read"],
)
def test_denied_unreadable_and_racing_reads_fail_without_partial_disclosure(
    inventory_api, monkeypatch, mode
):
    store, admin, actors, grants, call = inventory_api
    if mode in {"permission", "revoked"}:
        admin.update(
            "subject",
            actors[0],
            {
                **grants[0],
                "expected_rev": 1,
                "request_id": "2" * 32,
                **({"permissions": ["library"]} if mode == "permission" else {"enabled": False}),
            },
        )
    original = store.get_agent
    count = 0

    def race(name):
        nonlocal count
        count += 1
        if mode == "unreadable":
            raise FleetError("unreadable", 503)
        if mode == "revoke-during-read" and count == 1:
            admin.update(
                "subject",
                actors[0],
                {**grants[0], "expected_rev": 1, "request_id": "3" * 32, "enabled": False},
            )
        if mode == "change-during-read" and count == 6:
            store.registry.update_item(
                Key={"id": "AGENT#a"},
                UpdateExpression="SET rev=:r",
                ExpressionAttributeValues={":r": 99},
            )
        return original(name)

    if mode in {"unreadable", "revoke-during-read", "change-during-read"}:
        monkeypatch.setattr(store, "get_agent", race)
    status, body = call(delegated=mode != "direct")
    assert status in {403, 409, 503}, body
    assert "items" not in body and "HIDDEN-SENTINEL" not in json.dumps(body)


@pytest.mark.parametrize(
    "query",
    [
        {"kind": "settings"},
        {"kind": "agents", "limit": "26"},
        {"kind": "agents", "limit": "0"},
        {"kind": "agents", "agent_ids": "hidden"},
        {"kind": "agents", "cursor": "not-json"},
    ],
)
def test_strict_query(inventory_api, query):
    status, body = inventory_api[-1](query)
    assert status in {400, 403}
    assert "items" not in body


def test_capability_is_explicitly_unavailable_without_identity_store(inventory_api, monkeypatch):
    call = inventory_api[-1]
    monkeypatch.delenv("CASE_TABLE_NAME")
    status, report = call(delegated=False, path="/v1/status")
    assert status == 200
    assert report["capabilities"]["authorized_agent_inventory"] is False
    status, body = call()
    assert status == 503
    assert "items" not in body


def test_hidden_registration_changes_do_not_affect_scoped_continuation(inventory_api):
    store, _, _, _, call = inventory_api
    status, first = call({"kind": "agents", "limit": "2"})
    assert status == 200
    store.registry.update_item(
        Key={"id": "AGENT#hidden"},
        UpdateExpression="SET rev=:r",
        ExpressionAttributeValues={":r": 999},
    )
    status, second = call({"kind": "agents", "limit": "2", "cursor": first["next_cursor"]})
    assert status == 200
    assert second["evidence_generation"] == first["evidence_generation"]
    assert [r["agent_id"] for r in second["items"]] == ["c", "d"]


def test_delayed_continuation_expires_before_disclosure_with_authority_still_valid(
    inventory_api, monkeypatch
):
    from opencdr_fleet import agent_inventory

    store, _, _, _, call = inventory_api
    started = int(time.time())
    status, first = call({"kind": "agents", "limit": "2"})
    assert status == 200
    token = cursor_decode(first["next_cursor"])
    # Shorten this valid cursor to expire before the fresh delegated assertion.
    # The assertion created by call() lasts 60 seconds and remains valid at +11.
    token.update(issued_at=started, expires_at=started + 10)
    original = store.get_agent
    reads = 0

    def delayed(name):
        nonlocal reads
        reads += 1
        result = original(name)
        if reads == 6:  # Five scoped reads, then the first selected-row reread.
            monkeypatch.setattr(agent_inventory.time, "time", lambda: started + 11)
        return result

    monkeypatch.setattr(store, "get_agent", delayed)
    status, body = call(
        {"kind": "agents", "limit": "2", "cursor": cursor_encode(token)}
    )
    assert reads == 7
    assert status == 409
    assert body["error_code"] == "agent_inventory_evidence_expired"
    assert "items" not in body
