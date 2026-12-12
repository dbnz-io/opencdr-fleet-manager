from unittest.mock import Mock, call

import pytest

from opencdr_fleet.api import forward


def context_rule():
    return {
        "rule_id": "context-fixture",
        "rule_kind": "signal",
        "contract_version": "3.2.0",
        "enabled": False,
        "notify": False,
        "severity": "LOW",
        "conditions": [
            {
                "op": "any_of",
                "value": [
                    [
                        {
                            "field": "raw_event.resources",
                            "op": "array_any_in_list",
                            "item_field": "id",
                            "list_id": "protected-fixture",
                        }
                    ]
                ],
            }
        ],
    }


def context_manifest():
    return {
        "release_id": "context-fixture",
        "release_version": "1",
        "contract_version": "3.2.0",
        "rules": [context_rule()],
        "removal_policy": "ignore",
    }


def context_schema():
    return {"contract_version": "3.2.0", "condition_operators": ["array_any_in_list"]}


@pytest.mark.parametrize(
    "schema",
    [
        {"contract_version": "3.1.0", "condition_operators": ["array_any_in_list"]},
        {"contract_version": "3.2.0", "condition_operators": ["in_list"]},
        {"contract_version": "3.2.0", "condition_operators": "array_any_in_list"},
        {"condition_operators": ["array_any_in_list"]},
        None,
    ],
)
def test_direct_legacy_release_apply_never_sends_to_unsupported_core(schema):
    client = Mock()
    client.request.return_value = (200, schema)
    result = forward(client, "POST", "/rule-releases/apply", None, context_manifest())
    assert result == {
        "status_code": 409,
        "error_code": "core_rule_context_contract_required",
        "attempted": False,
        "outcome": "not_sent",
    }
    client.verify.assert_called_once()
    client.request.assert_called_once_with("GET", "/rules/schema")


def test_direct_rule_gate_preserves_native_rule_defaults():
    client = Mock()
    client.request.side_effect = [(200, context_schema()), (201, {"accepted": True})]
    rule = context_rule()
    for field in ("rule_id", "enabled", "notify"):
        rule.pop(field)
    assert forward(client, "PUT", "/rules/context-fixture", None, rule) == {
        "status_code": 201,
        "body": {"accepted": True},
        "attempted": True,
    }
    assert client.request.call_args_list == [
        call("GET", "/rules/schema"),
        call("PUT", "/rules/context-fixture", query=None, body=rule),
    ]


def test_old_signed_release_and_native_validation_skip_schema_lookup():
    client = Mock()
    client.request.return_value = (200, {"valid": True})
    old_manifest = {
        **context_manifest(),
        "contract_version": "3.1.0",
        "rules": [
            {
                **context_rule(),
                "contract_version": "3.1.0",
                "conditions": [{"field": "activity_name", "op": "equals", "value": "Observed"}],
            }
        ],
    }
    assert forward(client, "POST", "/rule-releases/plan", None, old_manifest)["attempted"]
    assert forward(client, "POST", "/rules/validate", None, context_rule())["attempted"]
    assert client.request.call_args_list == [
        call("POST", "/rule-releases/plan", query=None, body=old_manifest),
        call("POST", "/rules/validate", query=None, body=context_rule()),
    ]


def test_new_operator_cannot_be_disguised_as_legacy_manifest():
    client = Mock()
    result = forward(
        client,
        "POST",
        "/rule-releases/plan",
        None,
        {**context_manifest(), "contract_version": "3.1.0"},
    )
    assert result["error_code"] == "invalid_context_rule_manifest" and not result["attempted"]
    client.request.assert_not_called()


def test_fleet_status_advertises_embedded_contract_support_without_claiming_target_support(store):
    from opencdr_fleet.api import dispatch

    code, report = dispatch(
        {"httpMethod": "GET", "path": "/v1/status", "queryStringParameters": {}}, store
    )
    assert code == 200
    assert report["capabilities"]["rule_contract"] == "3.2.0"
    assert report["capabilities"]["supported_rule_contract_versions"] == [
        "3.0.0", "3.1.0", "3.2.0"
    ]
    # Target rule support remains an authenticated per-Core schema observation.
    assert "context_rule_contract" not in report["capabilities"]
