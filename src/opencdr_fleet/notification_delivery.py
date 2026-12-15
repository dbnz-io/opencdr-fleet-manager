"""First live Fleet inserts only. Persist a claim before each provider effect."""

import hashlib
import logging
import os
import re
import time
from datetime import datetime

from botocore.exceptions import ClientError

from . import notification_channels as providers
from ._contracts.case_store import Cases, decode, digest
from .models import FleetError, now_iso
from .notification_review import identity_hash, require
from .notifications import _receipt, _record, current, deployment, resolve
from .store import Store, conditional, wire

LOG = logging.getLogger(__name__)


def candidate(entry):
    payload = entry["payload"]
    context = payload.get("primary_signal") or payload
    if (
        entry.get("change_type") != "detection.created"
        or payload.get("_opencdr_delivery") != {"schema": "1.0.0", "origin": "live"}
        or payload.get("notify", True) is not True
        or not isinstance(context, dict)
        or context.get("notify", True) is not True
    ):
        return False
    # Fleet never opts an account into forwarding GuardDuty findings.
    for data in (payload, context):
        if any(
            "guardduty" in str(data.get(field, "")).lower()
            for field in ("source", "event_source", "integration_id")
        ):
            return False
    return True


def _message(request, record=None):
    message = {
        "request_id": request,
        "timestamp": now_iso(),
        "test": record is None,
        "severity": "INFORMATIONAL",
        "source": "opencdr-fleet-manager",
    }
    if record:
        # No raw payload, third-party URLs, principal names or mention syntax.
        for key in ("agent_id", "account_id", "region", "stage", "kind", "detection_id"):
            message[key] = re.sub(r"[^A-Za-z0-9_.:/-]", "_", str(record[key]))[:128]
        message["severity"] = record["summary"]["severity"]
        rule = record["summary"].get("rule_id")
        if isinstance(rule, str):
            message["rule_id"] = re.sub(r"[^A-Za-z0-9_.:-]", "_", rule)[:128]
    return message


def attempt(store, table, config, channel, request, *, record=None, actor=None):
    target = config["targets"].get(channel)
    require(target, "notification_channel_missing", 404)
    kind = "test" if record is None else "delivery"
    key = {"pk": "ATTEMPT#" + channel, "sk": request}
    generation = target["generation"]
    previous = _record(table, key)
    if previous:
        require(
            previous["generation"] == generation
            and previous["kind"] == kind
            and previous.get("actor") == actor,
            "notification_request_conflict",
            409,
        )
        return _receipt(previous)
    owner = deployment()
    message = _message(request, record)
    # Failure to read from SSM before the claim is safe for the stream to retry.
    secret = resolve(store, channel, target)
    stamp = message["timestamp"]
    ttl = int(time.time()) + 90 * 86400
    row = {
        **key,
        "state": "unknown",
        "request_id": request,
        "generation": generation,
        "kind": kind,
        "channel": channel,
        "revision": int(config["revision"]),
        "at": stamp,
        "expires_at": ttl,
        "actor": actor,
    }
    if record:
        row["agent_id"] = record["agent_id"]
    pointer = {
        "pk": "LATEST#" + channel,
        "sk": kind,
        "generation": generation,
        "request_id": request,
        "expires_at": ttl,
    }
    # Authorize at the claim. Subsequent configuration changes stop new claims,
    # and cannot recall an already-authorized outgoing request.
    checks = [
        {
            "ConditionCheck": {
                "TableName": table.name,
                "Key": wire({"pk": "NOTIFICATIONS", "sk": "CONFIG"}),
                "ConditionExpression": "revision = :rev AND stack_id = :stack",
                "ExpressionAttributeValues": wire(
                    {":rev": config["revision"], ":stack": config["stack_id"]}
                ),
            }
        }
    ]
    owner_guard = Cases(store.client, os.environ["CASE_TABLE_NAME"], None, "", "", [], None)
    checks.extend(owner_guard.ownership_fences(checks))
    if record:
        checks.append(
            {
                "ConditionCheck": {
                    "TableName": store.registry.name,
                    "Key": wire({"id": "AGENT#" + record["agent_id"]}),
                    "ConditionExpression": (
                        "rev = :rev AND enabled = :yes AND auth_mode = :iam "
                        "AND created_at = :created"
                    ),
                    "ExpressionAttributeValues": wire(
                        {
                            ":rev": record["notification_registration_rev"],
                            ":created": record["notification_registered_at"],
                            ":yes": True,
                            ":iam": "iam",
                        }
                    ),
                }
            }
        )
    try:
        store.client.transact_write_items(
            TransactItems=[
                *checks,
                {
                    "Put": {
                        "TableName": table.name,
                        "Item": wire(row),
                        "ConditionExpression": "attribute_not_exists(pk)",
                    }
                },
                {"Put": {"TableName": table.name, "Item": wire(pointer)}},
            ]
        )
    except ClientError as exc:
        if conditional(exc):
            previous = _record(table, key)
            if (
                previous
                and previous["generation"] == generation
                and previous["kind"] == kind
                and previous.get("actor") == actor
            ):
                return _receipt(previous)
            raise FleetError("notification_revision_conflict", 409) from None
        raise
    # A timeout, lost receipt or process crash keeps the immutable original claim.
    result = providers.send(channel, secret, owner, message)
    if result in ("accepted", "failed"):
        try:
            table.update_item(
                Key=key,
                ConditionExpression="#state=:unknown AND generation=:gen",
                UpdateExpression="SET #state=:state",
                ExpressionAttributeNames={"#state": "state"},
                ExpressionAttributeValues={
                    ":unknown": "unknown",
                    ":state": result,
                    ":gen": generation,
                },
            )
            row["state"] = result
        except Exception:
            LOG.warning("notification_receipt_unconfirmed request=%s", request)
    return _receipt(row)


def _incoming(store, event):
    if event.get("eventName") != "INSERT" or event.get("eventSource") != "aws:dynamodb":
        return None
    if event.get("eventSourceARN") != os.environ["NOTIFICATION_STREAM_ARN"]:
        raise FleetError("invalid_notification_stream", 403)
    keys = decode(event["dynamodb"]["Keys"])
    if not (keys["pk"].startswith("AGENT#") and keys["sk"].startswith("DETECTION#")):
        return None
    record = _record(store.ddb.Table(os.environ["DETECTION_TABLE"]), keys)
    if not record or not record.get("notification_registration_rev"):
        return None
    if (
        record["expires_at"] <= time.time()
        or keys["pk"] != "AGENT#" + record["agent_id"]
        or (
            keys["sk"] != "DETECTION#" + hashlib.sha256(record["detection_id"].encode()).hexdigest()
        )
    ):
        return None
    if record["summary"]["severity"] == "INFO":
        record["summary"]["severity"] = "INFORMATIONAL"
    return record


def dispatch_record(store, event):
    record = _incoming(store, event)
    if not record:
        return []
    table = store.ddb.Table(os.environ["NOTIFICATION_TABLE"])
    config = current(table)
    eligible = []
    for channel, target in config["targets"].items():
        if (
            target["agents"] != ["*"]
            and record["agent_id"] not in target["agents"]
            or record["summary"]["severity"] not in target["severities"]
            or record["notification_received_at"] <= target["since"]
            or datetime.fromisoformat(record["committed_at"])
            <= datetime.fromisoformat(target["since"])
        ):
            continue
        eligible.append(channel)
    if not eligible:
        return []
    agent = store.get_agent(record["agent_id"])
    if (
        not agent["enabled"]
        or agent["auth_mode"] != "iam"
        or agent["rev"] != record["notification_registration_rev"]
        or agent["created_at"] != record["notification_registered_at"]
        or any(record[k] != agent[k] for k in ("account_id", "region", "stage"))
    ):
        return []
    results = []
    failed = False
    for channel in eligible:
        target = config["targets"][channel]
        if target["agents"] != ["*"] and target["bindings"].get(
            record["agent_id"]
        ) != identity_hash(agent):
            continue
        request = digest([channel, record["agent_id"], record["detection_id"]])[:32]
        try:
            results.append(attempt(store, table, config, channel, request, record=record))
        except Exception:
            # Retry discovery and claims only. Durable attempts cannot be repeated.
            failed = True
    if failed:
        raise FleetError("notification_claim_unavailable", 503)
    return results


def worker(event, context):
    from .handlers import check_account

    check_account(context)
    if os.getenv("DETECTION_POLLING_ENABLED") != "true":
        return
    store = Store()
    for record in event["Records"]:
        try:
            dispatch_record(store, record)
        except Exception:
            raise RuntimeError("notification_delivery_unconfirmed") from None
