import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from opencdr_fleet import handlers
from opencdr_fleet.agent import Agent

IDENTITY = {
    "userArn": "arn:aws:sts::123456789012:assumed-role/operator/s",
    "caller": "AROAABCDEFGHIJKLMNOP:s",
}


@pytest.fixture
def library_api(store, monkeypatch):
    store.client.create_table(
        TableName="library",
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": k, "AttributeType": "S"} for k in ("pk", "sk")],
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
    )
    store.s3.create_bucket(Bucket="library-artifacts")
    monkeypatch.setenv("LIBRARY_TABLE_NAME", "library")
    monkeypatch.setenv("LIBRARY_BUCKET", "library-artifacts")
    monkeypatch.setattr(
        Agent, "verify", MagicMock(side_effect=AssertionError("Library fanout forbidden"))
    )
    monkeypatch.setattr(handlers, "Store", lambda: store)
    context = SimpleNamespace(
        invoked_function_arn="arn:aws:lambda:us-east-1:123456789012:function:library",
        aws_request_id="test",
    )

    def call(tier, method, path, body=None, query=None, identity=None):
        monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", tier)
        response = handlers.api(
            {
                "path": f"/management/{tier}/v1" + path,
                "httpMethod": method,
                "body": json.dumps(body or {}),
                "queryStringParameters": query or {},
                "requestContext": {"identity": identity if identity is not None else IDENTITY},
            },
            context,
        )
        return response["statusCode"], json.loads(response["body"])

    return call


def test_library_authority_and_iam_roles_through_real_fleet_entrypoint(library_api):
    call = library_api
    body = {
        "kind": "signal",
        "runtime_id": "r1",
        "title": "Draft",
        "description": "",
        "request_id": "a" * 32,
        "reason": "author",
    }
    for tier in ["observer", "triage", "delivery", "integration"]:
        assert call(tier, "POST", "/library/items", body)[0] == 403
    code, result = call("operator", "POST", "/library/items", body)
    assert code == 200, result
    assert result["deployment"] == {
        "account_id": "123456789012",
        "home_region": "us-east-1",
        "stage": "test",
    }
    cid = result["item"]["content_id"]
    assert result["item"]["created_by"] == "aws:123456789012:AROAABCDEFGHIJKLMNOP"
    assert call("operator", "POST", "/library/items", body)[1]["idempotent"]
    assert call("observer", "GET", "/library/items")[1]["page_count"] == 1
    assert call("triage", "GET", f"/library/items/{cid}")[0] == 200
    assert (
        call("operator", "GET", "/library/items", identity={"userArn": IDENTITY["userArn"]})[0]
        == 403
    )
    assert call("operator", "POST", f"/library/items/{cid}/deploy", {})[0] == 404


def test_missing_library_capability_never_falls_back(library_api, monkeypatch):
    monkeypatch.delenv("LIBRARY_BUCKET")
    assert library_api("operator", "GET", "/library/items")[0] == 503


def library_item(call, number, runtime_id, kind="signal"):
    code, result = call(
        "operator",
        "POST",
        "/library/items",
        {
            "kind": kind,
            "runtime_id": runtime_id,
            "title": runtime_id,
            "description": "",
            "request_id": f"{number:032x}",
            "reason": "Author fixture",
        },
    )
    assert code == 200, result
    return result["item"]


def save_version(call, head, number, document, dependencies=()):
    return call(
        "operator",
        "POST",
        f"/library/items/{head['content_id']}/versions",
        {
            "expected_rev": head["rev"],
            "request_id": f"{number:032x}",
            "reason": "Save fixture version",
            "document": document,
            "dependencies": list(dependencies),
            "provenance": {"kind": "authored"},
        },
    )


def ref(version):
    return {key: version[key] for key in ("content_id", "version", "artifact_sha256")}


def test_tag_filters_and_frozen_packages_use_authored_versions(library_api, store):
    call = library_api
    head = library_item(call, 1, "r1")
    untagged = library_item(call, 2, "r2")
    list_head = library_item(call, 3, "allowed", "list")
    code, saved_list = save_version(
        call, list_head, 4, {"list_id": "allowed", "matcher": "exact", "values": ["a"]}
    )
    assert code == 200, saved_list
    document = {
        "rule_id": "r1",
        "rule_kind": "signal",
        "enabled": False,
        "notify": False,
        "severity": "LOW",
        "conditions": [{"field": "actor.user_name", "op": "in_list", "list_id": "allowed"}],
        "tags": {
            "cloud": [" AWS "],
            "service": ["s3"],
            "tactic": ["ta0112"],
            "other": [" Access Review ", "access review"],
        },
    }
    dependency = ref(saved_list["version"])
    code, saved = save_version(call, head, 5, document, [dependency])
    assert code == 200, saved
    canonical_tags = {
        "cloud": ["aws"],
        "service": ["s3"],
        "tactic": ["TA0112"],
        "other": ["Access Review"],
    }
    assert saved["item"]["tags"] == saved["version"]["tags"] == canonical_tags
    assert "rule_tag_projection" not in saved["item"]

    filter_query = {
        "tags": json.dumps({"cloud": ["azure", "aws"], "tactic": ["TA0112"]}),
        "limit": "1",
    }
    found = []
    for _ in range(4):
        code, page = call("observer", "GET", "/library/items", query=filter_query)
        assert code == 200, page
        found.extend(page["items"])
        if page["next_after"] is None:
            break
        filter_query["after"] = page["next_after"]
    else:
        pytest.fail("Filtered pagination did not advance")
    assert [item["content_id"] for item in found] == [head["content_id"]]

    # Simulate a tagged artifact saved before the item-head projection existed.
    store.client.update_item(
        TableName="library",
        Key={"pk": {"S": "ITEM"}, "sk": {"S": head["content_id"]}},
        UpdateExpression="REMOVE tags, rule_tag_projection",
    )
    assert call("observer", "GET", "/library/items", query={"tags": '{"other":["ACCESS REVIEW"]}'})[
        1
    ]["items"] == found
    untagged_page = call("observer", "GET", "/library/items", query={"untagged": "true"})[1]
    assert [item["content_id"] for item in untagged_page["items"]] == [untagged["content_id"]]

    selected = ref(saved["version"])
    code, release = call(
        "operator",
        "POST",
        "/library/releases",
        {
            "request_id": f"{6:032x}",
            "reason": "Freeze exact pins",
            "title": "Pinned fixture",
            "description": "",
            "items": [selected],
        },
    )
    assert code == 200, release
    release_path = f"/library/releases/{release['release']['release_id']}"
    retagged = {**document, "tags": {"cloud": ["azure"]}}
    assert save_version(call, saved["item"], 7, retagged)[0] == 200
    assert call("observer", "GET", "/library/items", query={"tags": '{"cloud":["aws"]}'})[1][
        "items"
    ] == []
    frozen = call("observer", "GET", f"{release_path}/artifact")[1]["manifest"]
    assert frozen["roots"] == [selected]
    assert {tuple(ref(item).items()) for item in frozen["items"]} == {
        tuple(selected.items()),
        tuple(dependency.items()),
    }
    code, result = call(
        "operator",
        "POST",
        f"{release_path}/compilations",
        {
            "request_id": f"{8:032x}",
            "reason": "Compile pinned fixture",
            "artifact_sha256": release["release"]["artifact_sha256"],
        },
    )
    assert code == 200, result
    compiled = call(
        "observer", "GET", f"{release_path}/compilations/{result['record']['compilation_id']}"
    )[1]["artifact"]
    assert compiled["valid"], compiled["errors"]
    assert compiled["rule_manifest"]["rules"][0]["tags"] == canonical_tags
    assert compiled["deployment_state"] == "not_requested"


def test_invalid_and_conflicting_tag_filters_are_rejected(library_api):
    call = library_api
    head = library_item(call, 1, "r1")
    invalid = {"rule_id": "r1", "rule_kind": "signal", "tags": {"tactic": ["stealth"]}}
    code, result = save_version(call, head, 2, invalid)
    assert code == 400 and result["code"] == "invalid_library_rule_tags"
    for query in ({"tags": "null"}, {"tags": '{"cloud":["aws"]}', "untagged": "true"}):
        code, result = call("observer", "GET", "/library/items", query=query)
        assert code == 400 and result["code"] == "invalid_library_rule_tags"


def test_verified_import_retains_tags_in_the_version_and_filter(library_api, monkeypatch):
    from opencdr_fleet._contracts import library_imports

    call = library_api
    head = library_item(call, 1, "r1")
    source = {
        "rule_id": "r1",
        "rule_kind": "signal",
        "tags": {"cloud": [" AWS "], "tactic": ["ta0112"]},
    }
    monkeypatch.setattr(library_imports, "fetch_git", lambda origin: source)
    path = f"/library/items/{head['content_id']}"
    code, result = call(
        "operator",
        "POST",
        f"{path}/imports",
        {
            "expected_rev": head["rev"],
            "request_id": f"{2:032x}",
            "reason": "Import verified fixture",
            "dependencies": [],
            "provenance": {
                "kind": "git-import",
                "repository": "https://github.com/example/rules",
                "commit": "a" * 40,
                "path": "r1.json",
                "upstream_sha256": "b" * 64,
            },
        },
    )
    assert code == 200, result
    assert result["version"]["provenance"]["verification"] == "verified_git"
    artifact = call("observer", "GET", f"{path}/versions/1/artifact")[1]["artifact"]
    canonical_tags = {"cloud": ["aws"], "tactic": ["TA0112"]}
    assert artifact["document"]["tags"] == canonical_tags
    filtered = call("observer", "GET", "/library/items", query={"tags": '{"tactic":["TA0112"]}'})
    assert filtered[1]["items"][0]["tags"] == canonical_tags


def test_library_uses_core_tag_contract_through_fleet_entrypoint(library_api):
    call = library_api
    status, body = call(
        "operator",
        "POST",
        "/library/items",
        {
            "kind": "signal",
            "runtime_id": "tagged-rule",
            "title": "Tagged rule",
            "description": "",
            "request_id": "b" * 32,
            "reason": "author",
        },
    )
    assert status == 200, body
    content_id = body["item"]["content_id"]
    tagged = {
        "expected_rev": 1,
        "document": {
            "rule_id": "tagged-rule",
            "rule_kind": "signal",
            "tags": {"cloud": [" AWS ", "aws"], "service": ["EC2"], "tactic": ["ta0001"]},
        },
        "dependencies": [],
        "provenance": {"kind": "authored"},
        "request_id": "c" * 32,
        "reason": "author",
    }
    status, body = call("operator", "POST", f"/library/items/{content_id}/versions", tagged)
    tags = {"cloud": ["aws"], "service": ["ec2"], "tactic": ["TA0001"]}
    assert status == 200, body
    assert body["version"]["tags"] == tags
    status, body = call(
        "observer", "GET", "/library/items", query={"tags": json.dumps({"service": ["ec2"]})}
    )
    assert status == 200, body
    assert [(item["content_id"], item["tags"]) for item in body["items"]] == [(content_id, tags)]
    assert "rule_tag_projection" not in body["items"][0]
    status, body = call("observer", "GET", "/library/items", query={"untagged": "true"})
    assert status == 200 and not body["items"]
