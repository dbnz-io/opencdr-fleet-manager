"""Standalone scheduled Lambda. CloudFormation embeds this module as index.py."""

import hashlib
import json
import os
import re
from datetime import UTC, datetime, timedelta

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ACCOUNT = r"[0-9]{12}"
REGION = r"[a-z]{2,5}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}"
STACK_SET = re.compile(
    rf"arn:(aws(?:-[a-z0-9]+)*):cloudformation:({REGION}):({ACCOUNT}):stackset/"
    r"([A-Za-z][A-Za-z0-9-]{0,127}:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})"
)
CONFIG = Config(
    connect_timeout=2,
    read_timeout=5,
    retries={"total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)
MAX_BYTES = 256 * 1024
MAX_PAGES = 100
COOLDOWN = timedelta(hours=23)


def _now():
    return datetime.now(UTC)


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_encode(value)).hexdigest()


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _region(value):
    return _matches(REGION, value) and len(value) <= 32


def _configuration(context):
    manifest = json.loads(os.environ["MANIFEST_JSON"], object_pairs_hook=_unique)
    owner, sets = manifest["deployment"], manifest["sets"]
    account, home = owner["account_id"], owner["home_region"]
    function = context.invoked_function_arn.split(":", 6)
    call_as = os.environ["CALL_AS"]
    bucket, key = os.environ["BUCKET_NAME"], os.environ["OBJECT_KEY"]
    if not (
        manifest.keys() == {"deployment", "sets"}
        and owner.keys() == {"account_id", "home_region", "stage"}
        and _matches(ACCOUNT, account)
        and _region(home)
        and _matches(r"[a-z][a-z0-9-]{0,31}", owner["stage"])
        and len(function) == 7
        and function[0] == "arn"
        and function[2:6] == ["lambda", home, account, "function"]
        and call_as in ("SELF", "DELEGATED_ADMIN")
        and os.environ["DRIFT_ENABLED"] in ("true", "false")
        and _matches(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
        and _matches(r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*\.json", key)
        and len(bucket + "/" + key) <= 1024
        and isinstance(sets, list)
        and sets
    ):
        raise ValueError("Invalid Fleet collector configuration")
    arns, targets = set(), set()
    for spec in sets:
        arn, accounts, region = spec["arn"], spec["accounts"], spec["region"]
        match = STACK_SET.fullmatch(arn)
        if not (
            spec.keys() - {"stage"}
            == {"arn", "accounts", "region", "version", "release_sha256", "template_sha256"}
            and (
                "stage" not in spec
                or (
                    _matches(r"[a-z][a-z0-9-]{0,31}", spec["stage"])
                    and spec["stage"] != owner["stage"]
                )
            )
            and match
            and len(arn) <= 256
            and match[1] == function[1]
            and _region(match[2])
            and (match[3] == account) == (call_as == "SELF")
            and arn not in arns
            and _region(region)
            and _matches(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", spec["version"])
            and all(
                _matches(r"[a-f0-9]{64}", spec[k]) for k in ("release_sha256", "template_sha256")
            )
            and isinstance(accounts, list)
            and accounts
        ):
            raise ValueError("Invalid StackSet binding")
        arns.add(arn)
        for value in accounts:
            if not _matches(ACCOUNT, value) or (value, region) in targets or len(targets) >= 1000:
                raise ValueError("Invalid or overlapping StackSet targets")
            targets.add((value, region))
    return owner, sets, call_as, bucket, key


class _Invalid(ValueError):
    """Coarse report error. Never forward AWS diagnostics or template content."""


def _pin(client, request, spec, stage):
    stack = client.describe_stack_set(**request)["StackSet"]
    tags = _unique([(row["Key"], row["Value"]) for row in stack["Tags"]])
    params = _unique([(row["ParameterKey"], row["ParameterValue"]) for row in stack["Parameters"]])
    # ocdr fingerprints the materialized CloudFormation JSON, not its whitespace.
    body = json.loads(stack["TemplateBody"], object_pairs_hook=_unique)
    prefix = f"opencdr-stacksets/opencdr/{spec['version']}/{spec['release_sha256']}"
    if not (
        stack.get("StackSetARN") == spec["arn"]
        and stack.get("StackSetId") == request["StackSetName"]
        and stack.get("StackSetName") == request["StackSetName"].split(":")[0]
        and stack.get("Status") == "ACTIVE"
        and stack.get("PermissionModel") == "SERVICE_MANAGED"
        and tags.get("opencdr:manager") == "opencdr-deploy-stacksets-v1"
        and tags.get("opencdr:release-sha256") == spec["release_sha256"]
        and tags.get("opencdr:template-sha256") == spec["template_sha256"]
        and _digest(body) == spec["template_sha256"]
        and params.get("Stage") == stage
        and params.get("ArtifactKey") == prefix + "/runtime.zip"
    ):
        raise _Invalid("stack_set_mismatch")
    return stack


def _pages(method, request, context):
    tokens, cursor = set(), {}
    for _ in range(MAX_PAGES):
        if context.get_remaining_time_in_millis() < 16000:
            raise _Invalid("limit_exceeded")
        page = method(**request, MaxResults=100, **cursor)
        rows = page["Summaries"]
        if not isinstance(rows, list) or len(rows) > 100:
            raise _Invalid("invalid_response")
        token = page.get("NextToken")
        if token is not None:
            if not isinstance(token, str) or not 1 <= len(token) <= 1024 or token in tokens:
                raise _Invalid("invalid_response")
            tokens.add(token)
            cursor = {"NextToken": token}
        yield rows
        if token is None:
            return
    raise _Invalid("limit_exceeded")


def _instances(client, request, context, seen):
    for page in _pages(client.list_stack_instances, request, context):
        accepted = {}
        for row in page:
            target = row["Account"], row["Region"]
            if (
                row.get("StackSetId") != request["StackSetName"]
                or not _matches(ACCOUNT, target[0])
                or not _region(target[1])
                or target in seen
                or target in accepted
            ):
                raise _Invalid("invalid_response")
            accepted[target] = row
        seen.update(accepted)


def _timestamp(value):
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _target(pair, row, complete, observed):
    result = {"account_id": pair[0], "region": pair[1], "drift": "unknown"}
    if row is None:
        return dict(result, state="missing" if complete else "unavailable")
    status = row.get("Status")
    result["state"] = status.lower() if status in ("CURRENT", "OUTDATED", "INOPERABLE") else "other"
    drift, checked = row.get("DriftStatus"), row.get("LastDriftCheckTimestamp")
    if drift == "NOT_CHECKED":
        result["drift"] = "not_checked"
    elif (
        drift in ("DRIFTED", "IN_SYNC")
        and isinstance(checked, datetime)
        and checked.utcoffset() is not None
        and checked <= observed
    ):
        result.update(drift=drift.lower(), drift_checked_at=_timestamp(checked))
    return result


def _error(exc):
    if isinstance(exc, _Invalid):
        return str(exc)
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
            return "access_denied"
        if code in ("StackSetNotFound", "StackSetNotFoundException"):
            return "stack_set_not_found"
    if isinstance(exc, (ClientError, BotoCoreError)):
        return "request_failed"
    return "invalid_response"


def _drift_guard(stack, seen, now):
    details = stack.get("StackSetDriftDetectionDetails", {})
    if (
        stack.get("AutoDeployment", {}).get("Enabled") is not False
        or stack.get("ManagedExecution", {}).get("Active") is not False
        or details.get("InProgressStackInstancesCount", 0) != 0
        or details.get("DriftDetectionStatus")
        not in (None, "COMPLETED", "FAILED", "PARTIAL_SUCCESS", "STOPPED")
    ):
        return "blocked"
    for row in [details, *seen.values()]:
        if row.get("StackInstanceStatus", {}).get("DetailedStatus") in ("PENDING", "RUNNING"):
            return "blocked"
        checked = row.get("LastDriftCheckTimestamp")
        if checked is not None and now - checked < COOLDOWN:
            return "recent"
    return None


def _drift(client, request, spec, stage, stack, seen, context):
    # Drift detection runs across the entire StackSet. Never filter its membership.
    now = _now()
    if reason := _drift_guard(stack, seen, now):
        return reason
    for rows in _pages(client.list_stack_set_operations, request, context):
        for operation in rows:
            if operation["Status"] not in ("SUCCEEDED", "FAILED", "STOPPED"):
                return "blocked"
            if (
                operation["Action"] == "DETECT_DRIFT"
                and now - operation["CreationTimestamp"] < COOLDOWN
            ):
                return "recent"
    # A long operations listing can span a change. Recheck identity and every
    # member before submission. AWS provides no atomic membership precondition.
    if context.get_remaining_time_in_millis() < 16000:
        return "blocked"
    current = _pin(client, request, spec, stage)
    latest = {}
    _instances(client, request, context, latest)
    if latest.keys() != seen.keys():
        return "blocked"
    if reason := _drift_guard(current, latest, _now()):
        return reason
    # OperationId is the idempotency key supported by DetectStackSetDrift.
    key = "ocdr-drift-" + now.strftime("%Y%m%d-") + _digest(spec["arn"])
    response = client.detect_stack_set_drift(
        **request,
        OperationId=key,
        OperationPreferences={
            "FailureToleranceCount": 0,
            "MaxConcurrentCount": 1,
            "RegionConcurrencyType": "SEQUENTIAL",
        },
    )
    if response.get("OperationId") != key:
        raise _Invalid("invalid_response")
    return "submitted"


def _collect(owner, spec, call_as, context, drift):
    _, region, account, name = STACK_SET.fullmatch(spec["arn"]).groups()
    request = {"CallAs": call_as, "StackSetName": name}
    expected = sorted((a, spec["region"]) for a in spec["accounts"])
    # A regional Core stage can differ from the Fleet that owns this report.
    stage = spec.get("stage", owner["stage"])
    scope = {"expected_count": len(expected), "stage": stage, "management": "cli"}
    manifest = {
        "schema": "opencdr.stackset-targets/v1",
        "stack_set_arn": spec["arn"],
        "management": "cli",
        "stage": stage,
        "targets": [{"account_id": a, "region": r} for a, r in expected],
        "release_version": spec["version"],
    }
    scope["sha256"] = _digest(manifest)
    seen, outcome = {}, {}
    try:
        if context.get_remaining_time_in_millis() < 16000:
            raise _Invalid("limit_exceeded")
        client = boto3.client("cloudformation", region_name=region, config=CONFIG)
        stack = _pin(client, request, spec, stage)
        _instances(client, request, context, seen)
        exact = seen.keys() == set(expected)
        if drift:
            if not exact:
                return "blocked"
            return _drift(client, request, spec, stage, stack, seen, context)
        if exact:
            scope["release_version"] = spec["version"]
        outcome.update(state="complete", unexpected_count=len(seen.keys() - set(expected)))
    except (
        ClientError,
        BotoCoreError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as exc:
        if drift:
            return "unconfirmed"
        # Keep this cohort visible alongside its healthy siblings. Never infer a
        # missing target or a desired release from an incomplete read.
        outcome.update(state="partial", error_code=_error(exc))
    now = _now()
    return {
        "schema": "opencdr.stackset-inventory/v1",
        "collected_at": _timestamp(now),
        "source": {
            "provider": "aws-cloudformation-stacksets",
            "stack_set_arn": spec["arn"],
            "administration_account_id": account,
            "region": region,
        },
        "scope": scope,
        "targets": [
            _target(pair, seen.get(pair), outcome["state"] == "complete", now) for pair in expected
        ],
        **outcome,
    }


def handler(event, context):
    if event not in ({}, {"action": "drift"}):
        raise ValueError("Unexpected collector event")
    try:
        owner, sets, call_as, bucket, key = _configuration(context)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Invalid Fleet collector configuration") from None
    drift = event == {"action": "drift"}
    if drift and os.environ["DRIFT_ENABLED"] != "true":
        return {"drift": "disabled"}
    results = [_collect(owner, spec, call_as, context, drift) for spec in sets]
    if drift:
        return {"drift": results}
    data = _encode({"deployment": owner, "reports": results})
    if len(data) > MAX_BYTES:
        raise ValueError("StackSet evidence exceeds the Fleet limit")
    try:
        response = boto3.client("s3", region_name=owner["home_region"], config=CONFIG).put_object(
            Bucket=bucket,
            Key=key,
            Body=data,
            ContentType="application/json",
            ExpectedBucketOwner=owner["account_id"],
            ServerSideEncryption="AES256",
        )
    except (ClientError, BotoCoreError, OSError):
        raise RuntimeError("StackSet evidence upload unconfirmed") from None
    version = response.get("VersionId") if isinstance(response, dict) else None
    if not isinstance(version, str) or version in ("", "null"):
        raise RuntimeError("StackSet evidence version unconfirmed")
    return {"reports": [report["state"] for report in results]}
