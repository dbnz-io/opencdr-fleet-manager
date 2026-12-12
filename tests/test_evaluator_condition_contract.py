from decimal import Decimal

from opencdr_fleet._evaluator.detection_engine import evaluate_condition, rule_matches
from opencdr_fleet._evaluator.rule_schema import validate_rule_document


def test_fleet_evaluator_uses_bounded_any_of_as_fail_closed_operator():
    event = {
        "activity_name": "UpdateTrail",
        "api": {"service": "cloudtrail.amazonaws.com"},
        "raw_event": {"detail": {"requestParameters": {"enableLogFileValidation": False}}},
    }
    rule = {
        "conditions": [
            {"field": "api.service", "op": "equals", "value": "cloudtrail.amazonaws.com"},
            {
                "op": "any_of",
                "value": [
                    [{"field": "activity_name", "op": "equals", "value": "StopLogging"}],
                    [
                        {"field": "activity_name", "op": "equals", "value": "UpdateTrail"},
                        {
                            "field": "raw_event.detail.requestParameters.enableLogFileValidation",
                            "op": "boolean_equals",
                            "value": False,
                        },
                    ],
                ],
            },
        ],
    }
    assert rule_matches(event, rule)
    event["raw_event"]["detail"]["requestParameters"] = {"s3BucketName": "logs"}
    assert not rule_matches(event, rule)
    assert not rule_matches(
        event,
        {
            "conditions": rule["conditions"]
            + [{"op": "any_of", "value": rule["conditions"][1]["value"] * 9}]
        },
    )


def test_fleet_typed_operators_and_schema_are_strict():
    assert evaluate_condition(
        {"raw_event": {"flag": False}},
        {"field": "raw_event.flag", "op": "boolean_equals", "value": False},
    )
    assert not evaluate_condition(
        {"raw_event": {"flag": "false"}},
        {"field": "raw_event.flag", "op": "boolean_equals", "value": False},
    )
    assert evaluate_condition(
        {"raw_event": {"values": [Decimal("2")]}},
        {"field": "raw_event.values", "op": "array_contains", "value": 2},
    )
    assert not evaluate_condition(
        {"raw_event": {"values": [True]}},
        {"field": "raw_event.values", "op": "array_contains", "value": 1},
    )
    validate_rule_document(
        {
            "rule_id": "fleet-contract",
            "rule_kind": "signal",
            "enabled": True,
            "notify": False,
            "severity": "LOW",
            "response_mode": "unarmed",
            "conditions": [
                {"field": "api.service", "op": "equals", "value": "cloudtrail.amazonaws.com"},
                {
                    "op": "any_of",
                    "value": [
                        [{"field": "raw_event.flag", "op": "boolean_equals", "value": False}]
                    ],
                },
            ],
        }
    )
