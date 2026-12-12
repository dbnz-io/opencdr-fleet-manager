"""Read one bounded deployment report from the customer's Fleet account."""

from __future__ import annotations

import json
import os
import re
from contextlib import closing
from datetime import UTC, datetime, timedelta

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from .models import FleetError

MAX_REPORT_BYTES = 256 * 1024
MAX_TARGETS = 1000
ACCOUNT = r"[0-9]{12}"
REGION = r"[a-z]{2,5}(?:-[a-z0-9]+)+-[1-9][0-9]{0,2}"
STAGE = r"[a-z][a-z0-9-]{0,31}"
STACK_SET = re.compile(
    rf"arn:aws(?:-[a-z0-9]+)*:cloudformation:(?P<region>{REGION}):"
    rf"(?P<account>{ACCOUNT}):stackset/[A-Za-z][-A-Za-z0-9]{{0,127}}:"
    r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
)
OBJECT_PATH = re.compile(
    r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/"
    r"(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*\.json"
)
READ_OPTIONS = Config(
    connect_timeout=2,
    read_timeout=4,
    retries={"mode": "standard", "total_max_attempts": 1},
    ignore_configured_endpoint_urls=True,
)
ERROR_CODES = {
    "caller_mismatch",
    "access_denied",
    "request_failed",
    "stack_set_not_found",
    "stack_set_mismatch",
    "invalid_response",
    "limit_exceeded",
}


def _fields(value, required, optional=()):
    if not isinstance(value, dict):
        return False
    mandatory = set(required)
    return mandatory <= value.keys() <= mandatory.union(optional)


def _matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def _region(value):
    return _matches(value, REGION) and len(value) <= 32


def _time(value):
    if not _matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"):
        raise ValueError("invalid time")
    return datetime.fromisoformat(value)


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def _deployment():
    owner = {
        "account_id": os.getenv("SECURITY_ACCOUNT_ID"),
        "home_region": os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION")),
        "stage": os.getenv("FLEET_STAGE"),
    }
    if not (
        _matches(owner["account_id"], ACCOUNT)
        and _region(owner["home_region"])
        and _matches(owner["stage"], r"[A-Za-z0-9_-]{1,128}")
    ):
        raise ValueError("invalid deployment")
    return owner


def _valid_source(source):
    if (
        not _fields(source, ("provider", "stack_set_arn", "administration_account_id", "region"))
        or source["provider"] != "aws-cloudformation-stacksets"
    ):
        return False
    arn = source["stack_set_arn"]
    match = STACK_SET.fullmatch(arn) if isinstance(arn, str) and len(arn) <= 256 else None
    return bool(
        match
        and _region(source["region"])
        and source["region"] == match["region"]
        and source["administration_account_id"] == match["account"]
    )


def _valid_scope(scope):
    return (
        _fields(scope, ("sha256", "expected_count", "stage", "management"), ("release_version",))
        and _matches(scope["sha256"], r"[0-9a-f]{64}")
        and type(scope["expected_count"]) is int
        and 1 <= scope["expected_count"] <= MAX_TARGETS
        and _matches(scope["stage"], STAGE)
        and scope["management"] in ("gitops", "cli")
        and (
            "release_version" not in scope
            or _matches(scope["release_version"], r"[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}")
        )
    )


def _target_key(target, report_state, observed):
    if (
        not _fields(target, ("account_id", "region", "state", "drift"), ("drift_checked_at",))
        or not _matches(target["account_id"], ACCOUNT)
        or not _region(target["region"])
        or target["state"]
        not in ("current", "outdated", "inoperable", "other", "missing", "unavailable")
        or target["drift"] not in ("in_sync", "drifted", "not_checked", "unknown")
        or (target["state"] == "missing" and report_state != "complete")
        or (report_state == "unavailable" and target["state"] != "unavailable")
        or (target["state"] in ("missing", "unavailable") and target["drift"] != "unknown")
    ):
        raise ValueError("invalid target")
    if target["drift"] in ("in_sync", "drifted"):
        if _time(target.get("drift_checked_at")) > observed:
            raise ValueError("check after observation")
    elif "drift_checked_at" in target:
        raise ValueError("unexpected check time")
    return target["account_id"], target["region"]


def _validate(raw, owner, *, now):
    envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
    if not _fields(envelope, ("deployment", "report")) or envelope["deployment"] != owner:
        raise ValueError("report owner mismatch")
    report = envelope["report"]
    if (
        not _fields(
            report,
            ("schema", "collected_at", "source", "scope", "state", "targets"),
            ("error_code", "unexpected_count"),
        )
        or report["schema"] != "opencdr.stackset-inventory/v1"
        or not _valid_source(report["source"])
        or not _valid_scope(report["scope"])
        or not isinstance(report["targets"], list)
        or len(report["targets"]) != report["scope"]["expected_count"]
        or report["state"] not in ("complete", "partial", "unavailable")
    ):
        raise ValueError("invalid report")
    if report["state"] == "complete":
        if (
            "error_code" in report
            or type(report.get("unexpected_count", 0)) is not int
            or report.get("unexpected_count", 0) < 0
        ):
            raise ValueError("invalid report counts")
    elif (
        "unexpected_count" in report
        or not isinstance(report.get("error_code"), str)
        or report["error_code"] not in ERROR_CODES
    ):
        raise ValueError("invalid report outcome")
    observed = _time(report["collected_at"])
    if observed > now + timedelta(minutes=1):
        raise ValueError("observation in the future")
    keys = [_target_key(target, report["state"], observed) for target in report["targets"]]
    if keys != sorted(set(keys)):
        raise ValueError("duplicate or unordered targets")
    return envelope


def read_report(*, s3=None, now=None):
    path = os.getenv("STACKSET_EVIDENCE_OBJECT", "")
    if len(path) > 1024 or not OBJECT_PATH.fullmatch(path):
        raise FleetError("stackset_report_unavailable", 503)
    bucket, key = path.split("/", 1)
    try:
        owner = _deployment()
        client = s3 if s3 is not None else boto3.client("s3", config=READ_OPTIONS)
        response = client.get_object(
            Bucket=bucket, Key=key, ExpectedBucketOwner=owner["account_id"]
        )
        with closing(response["Body"]) as body:
            declared_bytes = response.get("ContentLength")
            if type(declared_bytes) is not int or not 1 <= declared_bytes <= MAX_REPORT_BYTES:
                raise ValueError("invalid report length")
            raw = body.read(MAX_REPORT_BYTES + 1)
            if not isinstance(raw, bytes) or len(raw) != declared_bytes:
                raise ValueError("invalid read length")
        return _validate(raw, owner, now=now or datetime.now(UTC))
    except (BotoCoreError, ClientError, ValueError, OSError, KeyError, RecursionError):
        raise FleetError("stackset_report_unavailable", 503) from None
