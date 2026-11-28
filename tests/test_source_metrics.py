from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from opencdr_fleet._contracts.case_contract import CaseError
from opencdr_fleet._contracts.delegation import operation_permission, scope_operation
from opencdr_fleet._contracts.source_metrics import source_totals
from opencdr_fleet.models import FleetError
from opencdr_fleet.source_metrics import cached_summary, validate_summary

NOW = datetime(2026, 11, 28, 12, tzinfo=UTC)
AGENT = {
    "agent_id": "workload",
    "account_id": "123456789012",
    "region": "us-east-1",
    "stage": "dev",
    "rev": 2,
    "enabled": True,
}


def sample():
    value = {
        "schema_version": "1.0.0",
        "count_quality": "lower_bound",
        "history_complete": False,
        "correlation_attribution": "primary_source",
        "time_basis": "native_event_time_integration_job_time_detection_creation_time",
        "deployment": {"account_id": "123456789012", "home_region": "us-east-1", "stage": "dev"},
        "from_day": "2026-11-22",
        "through_day": "2026-11-28",
        "observed_at": NOW.isoformat(),
        "rows": [
            {
                "source": "aws.iam",
                "account_id": "123456789012",
                "region": "us-east-1",
                "kind": "events",
                "rule_id": "",
                "day": "2026-11-28",
                "count": 7,
            }
        ],
        "configured": [],
        "inventory_complete": True,
        "query_complete": True,
    }

    value["sources"] = source_totals(value["rows"], value["configured"])
    return value


def test_serves_cached_counts_without_member_calls():
    store = Mock()
    store.get_status.return_value = {
        "source_summary": sample(),
        "source_summary_registration_rev": 2,
        "source_summary_verified_at": NOW.isoformat(),
    }
    result = cached_summary(store, AGENT, now=NOW)
    assert result["rows"][0]["count"] == 7 and result["stale"] is False
    assert [call[0] for call in store.mock_calls] == ["get_status"]


@pytest.mark.parametrize(
    "overrides,offset",
    [
        ({"source_summary_error": "collection_failed"}, 0),
        ({"source_summary_registration_rev": 1}, 0),
        ({}, 86400),
    ],
)
def test_failed_refresh_revision_change_and_old_snapshot_remain_stale(overrides, offset):
    store = Mock()
    store.get_status.return_value = {
        "source_summary": sample(),
        "source_summary_registration_rev": 2,
        **overrides,
    }
    assert cached_summary(store, AGENT, now=NOW + timedelta(seconds=offset))["stale"] is True


def test_unsupported_is_not_zero():
    store = Mock()
    store.get_status.return_value = {"source_summary_error": "unsupported"}
    with pytest.raises(FleetError, match="source_metrics_unavailable"):
        cached_summary(store, AGENT, now=NOW)


def test_rejects_wrong_identity_and_hidden_payload():
    value = sample()
    value["deployment"]["account_id"] = "999999999999"
    with pytest.raises(FleetError):
        validate_summary(value, AGENT)
    value = sample()
    value["rows"][0]["raw_event"] = {"secret": "hidden"}
    with pytest.raises(FleetError):
        validate_summary(value, AGENT)


def test_source_read_is_scoped_to_granted_agent():
    operation = {
        "method": "GET",
        "path": "/v1/agents/workload/sources/summary",
        "query": {},
        "body": {},
    }
    assert operation_permission("GET", operation["path"]) == "read"
    assert (
        scope_operation(SimpleNamespace(agents={"workload"}), operation)["path"]
        == operation["path"]
    )
    with pytest.raises(CaseError, match="delegation_account_scope_denied"):
        scope_operation(SimpleNamespace(agents={"different"}), operation)
    with pytest.raises(CaseError):
        operation_permission("PUT", operation["path"])


@pytest.mark.parametrize(
    "count", [True, -1, 2**53, Decimal("NaN"), Decimal("Infinity"), Decimal("1.5")]
)
def test_invalid_counts_fail_closed(count):
    value = sample()
    value["rows"][0]["count"] = count
    with pytest.raises(FleetError, match="invalid_source_count"):
        validate_summary(value, AGENT)


def test_forged_aggregate_is_rejected():
    value = sample()
    value["sources"][0]["events_received"] = 1000
    with pytest.raises(FleetError, match="invalid_source_totals"):
        validate_summary(value, AGENT)


def test_fleet_api_serves_snapshot_and_rejects_query_overrides():
    from opencdr_fleet.api import dispatch

    store = Mock()
    store.get_agent.return_value = AGENT
    store.get_status.return_value = {
        "source_summary": sample(),
        "source_summary_registration_rev": AGENT["rev"],
    }
    request = {
        "httpMethod": "GET",
        "path": "/v1/agents/workload/sources/summary",
        "pathParameters": {"agent_id": "workload"},
    }
    code, result = dispatch(request, store)
    assert code == 200 and result["sources"][0]["events_received"] == 7
    assert {call[0] for call in store.mock_calls} == {"get_agent", "get_status"}
    with pytest.raises(FleetError, match="invalid_source_query"):
        dispatch({**request, "queryStringParameters": {"account_id": "foreign"}}, store)


@pytest.mark.parametrize(
    "field,value", [("source", ""), ("account_id", "other"), ("day", "2026-11-27x")]
)
def test_malformed_dimensions_are_not_cached(field, value):
    report = sample()
    report["rows"][0][field] = value
    with pytest.raises(FleetError, match="invalid_source_dimensions"):
        validate_summary(report, AGENT)


def test_duplicate_daily_buckets_do_not_inflate_kpis():
    report = sample()
    report["rows"].append(dict(report["rows"][0]))
    with pytest.raises(FleetError, match="duplicate_source_row"):
        validate_summary(report, AGENT)
