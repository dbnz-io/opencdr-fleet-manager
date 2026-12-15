"""Administrator-only Fleet destinations and idempotent API receipts."""

import json
import os
import re
import time
import uuid

from botocore.exceptions import ClientError

from . import notification_channels as providers
from ._contracts.case_contract import iam_principal
from ._contracts.case_store import digest
from ._contracts.delegation import CURRENT
from .models import FleetError, agent_id, json_text, now_iso
from .notification_review import NotificationReview, require
from .store import conditional, wire

CONFIG = {"pk": "NOTIFICATIONS", "sk": "CONFIG"}


def deployment():
    return {
        "account_id": os.environ["SECURITY_ACCOUNT_ID"],
        "home_region": os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION")),
        "stage": os.environ["FLEET_STAGE"],
    }


def _check(action, data):
    fields = {"request_id", "channel", "expected_rev"}
    if action == "setup":
        fields |= {"severities", "agents", "config"}
    require(action in ("test", "setup", "remove") and set(data) == fields)
    require(
        isinstance(data["request_id"], str) and re.fullmatch("[0-9a-f]{32}", data["request_id"])
    )
    require(type(data["expected_rev"]) is int and 0 <= data["expected_rev"] < 2**53)
    require(data["channel"] in providers.CHANNELS)
    if action == "setup":
        levels = data["severities"]
        require(
            isinstance(levels, list)
            and 1 <= len(levels) <= len(providers.SEVERITIES)
            and all(level in providers.SEVERITIES for level in levels)
            and len(set(levels)) == len(levels)
        )
        agents = data["agents"]
        if agents != ["*"]:
            require(
                isinstance(agents, list)
                and 1 <= len(agents) <= 90
                and len({agent_id(x) for x in agents}) == len(agents)
            )
        providers.validate(data["channel"], data["config"], deployment())


def _record(table, key):
    return table.get_item(Key=key, ConsistentRead=True).get("Item")


def current(table):
    identity = os.environ["NOTIFICATION_STACK_ID"]
    row = _record(table, CONFIG)
    if row:
        require(row.get("stack_id") == identity, "notification_stack_mismatch", 409)
        return row
    return {**CONFIG, "revision": 0, "targets": {}, "stack_id": identity}


def _receipt(row):
    return {k: row[k] for k in ("state", "request_id", "revision", "at", "channel")}


def _latest(table, channel, target, kind):
    pointer = _record(table, {"pk": "LATEST#" + channel, "sk": kind})
    if pointer and pointer["generation"] == target["generation"]:
        result = _record(table, {"pk": "ATTEMPT#" + channel, "sk": pointer["request_id"]})
        if result:
            return _receipt(result)
    return None


def _list(table, config, review):
    channels = []
    for name, target in sorted(config["targets"].items()):
        row = {"channel": name, "severities": target["severities"], "agents": target["agents"]}
        for kind in ("test", "delivery"):
            latest = _latest(table, name, target, kind)
            if latest:
                row["last_" + kind] = latest
        channels.append(row)
    return {
        "version": 1,
        "revision": int(config["revision"]),
        "channels": channels,
        "collection_enabled": os.getenv("DETECTION_POLLING_ENABLED") == "true",
        "supported": list(providers.CHANNELS),
        "last_change": config.get("last_change"),
        "owner_review_required": bool(review.policy),
    }


def _secret_name(channel, identifier):
    return (
        f"/opencdr-fleet-manager/{os.environ['FLEET_STAGE']}/notifications/{channel}/{identifier}"
    )


def _stage(store, channel, config):
    if not config:
        return {}
    # Unique immutable parameters prevent stale concurrent updates changing active credentials.
    key = uuid.uuid4().hex
    result = store.ssm.put_parameter(
        Name=_secret_name(channel, key),
        Value=json_text(config),
        Type="SecureString",
        Overwrite=False,
    )
    return {"secret_id": key, "version": int(result["Version"]), "config_sha256": digest(config)}


def resolve(store, channel, target):
    if channel == "securityhub":
        return {}
    param = store.ssm.get_parameter(
        Name=_secret_name(channel, target["secret_id"]), WithDecryption=True
    )["Parameter"]
    value = json.loads(param["Value"])
    require(
        param["Type"] == "SecureString"
        and param["Version"] == target["version"]
        and digest(value) == target["config_sha256"],
        "notification_destination_changed",
        409,
    )
    providers.validate(channel, value, deployment())
    return value


def _cleanup(store, channel, target):
    if target and "secret_id" in target:
        try:
            store.ssm.delete_parameter(Name=_secret_name(channel, target["secret_id"]))
        except Exception:
            return False
    return True


def _apply(store, table, review, action, data, config, token):
    channel = data["channel"]
    request = data["request_id"]
    old = config["targets"].get(channel)
    fences, expires = review.authorize(token)
    fences.extend(
        review.reviews.ownership_fences(
            [{"ConditionCheck": {"TableName": table.name, "Key": wire(CONFIG)}}]
        )
    )
    next_rev = data["expected_rev"] + 1
    change = {"channel": channel, "action": action, "request_id": request}
    result = {
        "state": "saved" if action == "setup" else "removed",
        "revision": next_rev,
        "channel": channel,
        "request_id": request,
    }
    targets = {**config["targets"]}
    replacement = None
    if action == "setup":
        require(
            os.getenv("DETECTION_POLLING_ENABLED") == "true",
            "notification_collection_disabled",
            409,
        )
        replacement = {
            **_stage(store, channel, data["config"]),
            "agents": data["agents"],
            "severities": data["severities"],
            "bindings": review.bindings,
            "generation": request,
            "since": now_iso(),
        }
        targets[channel] = replacement
    else:
        targets.pop(channel)
    tx = {
        "TableName": table.name,
        "Item": wire(
            {
                **CONFIG,
                "stack_id": config["stack_id"],
                "revision": next_rev,
                "targets": targets,
                "wildcard": any(t["agents"] == ["*"] for t in targets.values()),
                "last_change": change,
            }
        ),
        "ConditionExpression": "attribute_not_exists(pk)",
    }
    if data["expected_rev"]:
        tx.update(
            ConditionExpression="revision = :rev AND stack_id = :stack",
            ExpressionAttributeValues=wire(
                {":rev": data["expected_rev"], ":stack": config["stack_id"]}
            ),
        )
    receipt = {
        "TableName": table.name,
        "Item": wire(
            {
                "pk": "CHANGE",
                "sk": request,
                "binding": digest([review.actor, action, data, token]),
                "actor": review.actor,
                "at": now_iso(),
                "result": result,
            }
        ),
        "ConditionExpression": "attribute_not_exists(pk)",
    }
    if time.time() >= expires:
        _cleanup(store, channel, replacement)
        raise FleetError("notification_review_expired", 409)
    try:
        store.client.transact_write_items(TransactItems=[*fences, {"Put": tx}, {"Put": receipt}])
    except ClientError as exc:
        if conditional(exc):
            # A timed-out first transaction might have committed before an SDK retry.
            # Never retire an active secret, even on a subsequent conditional error.
            observed = current(table)
            if observed["targets"].get(channel, {}).get("secret_id") != (replacement or {}).get(
                "secret_id"
            ):
                _cleanup(store, channel, replacement)
            raise FleetError("notification_revision_conflict", 409) from None
        raise
    if not _cleanup(store, channel, old):
        result["credential_cleanup_pending"] = True
    return result


def handle(store, event, body):
    from .notification_delivery import attempt

    require(
        os.getenv("FLEET_MANAGEMENT_ACCESS") == "administrator" and CURRENT.get() is None,
        "notification_direct_administrator_required",
        403,
    )
    identity = event.get("requestContext", {}).get("identity", {})
    actor = iam_principal(identity)
    require(
        os.getenv("NOTIFICATION_TABLE") and os.getenv("CASE_TABLE_NAME"),
        "notifications_unavailable",
        503,
    )
    require(
        not event.get("queryStringParameters") and not event.get("multiValueQueryStringParameters")
    )
    table = store.ddb.Table(os.environ["NOTIFICATION_TABLE"])
    owner = deployment()
    review = NotificationReview(store, identity, owner, table)
    config = current(table)
    path = event["path"]
    if path == "/v1/notifications" and event["httpMethod"] == "GET":
        require(not body)
        return 200, {**_list(table, config, review), "deployment": owner}
    require(
        event["httpMethod"] == "POST" and isinstance(body, dict), "invalid_notification_method", 405
    )
    action = path.removeprefix("/v1/notifications/")
    data = dict(body)
    is_review = action == "review"
    token = None
    if is_review:
        action = data.pop("action", None)
        require(action in ("setup", "remove"))
    elif action in ("setup", "remove"):
        token = data.pop("approval_id", None)
        require(
            isinstance(token, str) and re.fullmatch("[0-9a-f]{32}", token),
            "notification_review_required",
            428,
        )
    _check(action, data)
    if action in ("setup", "test") and not token:
        require(
            os.getenv("DETECTION_POLLING_ENABLED") == "true",
            "notification_collection_disabled",
            409,
        )
    if token:
        prior = _record(table, {"pk": "CHANGE", "sk": data["request_id"]})
        if prior:
            require(
                prior["binding"] == digest([actor, action, data, token]),
                "notification_request_conflict",
                409,
            )
            return 200, {**prior["result"], "deployment": owner}
    require(config["revision"] == data["expected_rev"], "notification_revision_conflict", 409)
    if action == "test":
        result = attempt(store, table, config, data["channel"], data["request_id"], actor=actor)
    else:
        review.prepare(action, data, config)
        if is_review:
            result = {**review.propose(data), "revision": data["expected_rev"]}
        else:
            result = _apply(store, table, review, action, data, config, token)
    return 200, {**result, "deployment": owner}
