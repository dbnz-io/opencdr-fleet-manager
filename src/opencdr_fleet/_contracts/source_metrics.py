"""Source KPI reduction, shared byte-for-byte with Fleet. No payload or authority."""

METRICS = {
    "events": "events_received",
    "signals": "signals_created",
    "correlations": "correlation_detections",
}


def source_totals(rows, configured):
    sources, rules = {}, {}

    def entry(value):
        key = tuple(value[k] for k in ("source", "account_id", "region"))
        if key not in sources:
            sources[key] = {
                **dict(zip(("source", "account_id", "region"), key, strict=True)),
                "configuration_state": "not_reported",
                "events_received": None,
                "signals_created": None,
                "correlation_detections": None,
                "correlation_rules_fired": None,
                "latest_activity_day": None,
                "rule_field_coverage": "unknown",
            }
            rules[key] = set()
        return key, sources[key]

    for value in configured:
        _, row = entry(value)
        row["configuration_state"] = value["state"]
    for value in rows:
        key, row = entry(value)
        metric = METRICS[value["kind"]]
        row[metric] = (row[metric] or 0) + int(value["count"])
        if row[metric] > 2**53 - 1:
            raise ValueError("source_count_overflow")
        if int(value["count"]) > 0:
            row["latest_activity_day"] = max(row["latest_activity_day"] or "", value["day"])
            if value["kind"] == "correlations" and value["rule_id"]:
                rules[key].add(value["rule_id"])
    for key, row in sources.items():
        row["correlation_rules_fired"] = len(rules[key]) or None
    return [sources[key] for key in sorted(sources)]
