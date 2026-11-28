"""Cached per-agent source counters. Serving a page never fans out to Core."""

import re
from datetime import UTC, datetime
from decimal import Decimal

from ._contracts.source_metrics import source_totals
from .models import FleetError, json_text
from .polling_policy import stale_after_seconds


def validate_summary(value, agent):
    expected = {
        "account_id": agent["account_id"],
        "home_region": agent["region"],
        "stage": agent["stage"],
    }
    if not isinstance(value, dict) or value.get("deployment") != expected:
        raise FleetError("source_identity_mismatch", 502)
    required = {
        "schema_version": "1.0.0",
        "count_quality": "lower_bound",
        "history_complete": False,
        "correlation_attribution": "primary_source",
        "time_basis": "native_event_time_integration_job_time_detection_creation_time",
    }
    if type(value.get("history_complete")) is not bool or any(
        value.get(k) != v for k, v in required.items()
    ):
        raise FleetError("invalid_source_summary", 502)
    try:
        size = len(json_text(value).encode())
    except (ValueError, TypeError, OverflowError):
        raise FleetError("invalid_source_count", 502) from None
    if size > 240_000:
        raise FleetError("source_summary_too_large", 502)
    for field in ("query_complete", "inventory_complete"):
        if type(value.get(field)) is not bool:
            raise FleetError("invalid_source_summary", 502)
    try:
        start = datetime.strptime(value["from_day"], "%Y-%m-%d").date()
        end = datetime.strptime(value["through_day"], "%Y-%m-%d").date()
        observed = datetime.fromisoformat(value["observed_at"])
        if (end - start).days != 6 or not observed.tzinfo or observed.date() != end:
            raise ValueError()
    except (KeyError, ValueError, TypeError):
        raise FleetError("invalid_source_period", 502) from None
    rows, configs = value.get("rows"), value.get("configured")
    if (
        not isinstance(rows, list)
        or len(rows) > 700
        or not isinstance(configs, list)
        or len(configs) > 200
    ):
        raise FleetError("invalid_source_rows", 502)

    def valid_dimensions(row):
        return all(
            isinstance(row.get(key), str) and re.fullmatch(pattern, row[key])
            for key, pattern in (
                ("source", r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}"),
                ("account_id", r"[0-9]{12}"),
                ("region", r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]"),
            )
        )

    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
            "source",
            "account_id",
            "region",
            "kind",
            "rule_id",
            "day",
            "count",
        }:
            raise FleetError("invalid_source_row", 502)
        if (
            row["kind"] not in {"events", "signals", "correlations"}
            or type(row["count"]) not in (int, Decimal)
            or (isinstance(row["count"], Decimal) and not row["count"].is_finite())
            or not 0 <= row["count"] <= 2**53 - 1
            or int(row["count"]) != row["count"]
        ):
            raise FleetError("invalid_source_count", 502)
        if (
            not all(
                isinstance(row[k], str) and len(row[k]) <= 256
                for k in ("source", "account_id", "region", "rule_id", "day")
            )
            or not valid_dimensions(row)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", row["day"])
            or not value["from_day"] <= row["day"] <= value["through_day"]
        ):
            raise FleetError("invalid_source_dimensions", 502)
        bucket = tuple(row[k] for k in ("source", "account_id", "region", "kind", "rule_id", "day"))
        if bucket in seen:
            raise FleetError("duplicate_source_row", 502)
        seen.add(bucket)
    for row in configs:
        if (
            not isinstance(row, dict)
            or set(row) != {"source", "account_id", "region", "state"}
            or not valid_dimensions(row)
            or row["state"] not in {"enabled", "disabled", "declared_subscription"}
            or not all(isinstance(v, str) and len(v) <= 256 for v in row.values())
        ):
            raise FleetError("invalid_source_configuration", 502)
    try:
        totals = source_totals(rows, configs)
    except ValueError:
        raise FleetError("invalid_source_count", 502) from None
    if value.get("sources") != totals:
        raise FleetError("invalid_source_totals", 502)
    return {
        k: value[k]
        for k in (
            *required,
            "deployment",
            "observed_at",
            "from_day",
            "through_day",
            "query_complete",
            "inventory_complete",
            "rows",
            "configured",
            "sources",
        )
    }


def cached_summary(store, agent, *, now=None):
    state = store.get_status(agent["agent_id"])
    value = state.get("source_summary")
    if not value:
        raise FleetError("source_metrics_unavailable", 503)
    value = validate_summary(value, agent)
    now = now or datetime.now(UTC)
    observed = datetime.fromisoformat(value["observed_at"])
    age = (now - observed).total_seconds()
    stale = (
        bool(state.get("source_summary_error"))
        or not agent["enabled"]
        or state.get("source_summary_registration_rev") != agent["rev"]
        or age < 0
        or age > stale_after_seconds()
    )
    return {
        **value,
        "agent_id": agent["agent_id"],
        "stale": stale,
        "collected_at": state.get("source_summary_verified_at"),
    }
