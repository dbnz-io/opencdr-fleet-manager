"""Bounded delegated registration discovery; no runtime or owner-wide inventory reads."""

import hashlib
import os
import re
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from ._contracts.delegation import CURRENT
from .models import (
    FleetError,
    agent_id,
    cursor_decode,
    cursor_encode,
    json_text,
    public_registration,
)

VERSION = "1.0.0"
MAX_SAFE = 9007199254740991


def digest(value):
    return hashlib.sha256(json_text(value).encode()).hexdigest()


def owner():
    return {
        "account_id": os.environ["SECURITY_ACCOUNT_ID"],
        "home_region": os.getenv("AWS_REGION", os.getenv("AWS_DEFAULT_REGION")),
        "stage": os.environ["FLEET_STAGE"],
    }


def projection(name, row):
    result = {
        "agent_id": name,
        "name": None,
        "owner": None,
        "registration_rev": None,
        "registration_sha256": None,
        "enabled": None,
        "eligible": False,
        "unavailable_reason": "registration_missing",
    }
    if row is None:
        return result
    result["registration_sha256"] = digest(public_registration(row))
    label = row.get("name")
    if (
        isinstance(label, str)
        and 1 <= len(label) <= 100
        and not re.search(r"[\x00-\x1f\x7f-\x9f]", label)
    ):
        result["name"] = label
    revision = row.get("rev")
    if (
        isinstance(revision, (int, Decimal))
        and not isinstance(revision, bool)
        and revision == int(revision)
        and 1 <= revision <= MAX_SAFE
    ):
        result["registration_rev"] = int(revision)
    if type(row.get("enabled")) is bool:
        result["enabled"] = row["enabled"]
    account, region, stage = (row.get(k) for k in ("account_id", "region", "stage"))
    if (
        all(isinstance(v, str) for v in (account, region, stage))
        and re.fullmatch(r"\d{12}", account)
        and re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-\d", region)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", stage)
    ):
        result["owner"] = {"account_id": account, "home_region": region, "stage": stage}
    reason = "registration_metadata_unknown"
    if (
        result["owner"]
        and result["registration_rev"]
        and result["enabled"] is not None
        and row.get("agent_id") == name
    ):
        reason = (
            "agent_disabled"
            if not result["enabled"]
            else "agent_writes_disabled"
            if row.get("allow_writes") is not True
            else "agent_iam_required"
            if row.get("auth_mode") != "iam"
            else "registration_write_access_unknown"
            if row.get("write_access", "operator") not in {"operator", "responder", "administrator"}
            else None
        )
    result["eligible"] = reason is None
    result["unavailable_reason"] = reason
    return result


def inventory(store, query):
    authority = CURRENT.get()
    if authority is None or "read" not in authority.permissions:
        raise FleetError("delegated_inventory_read_required", 403)
    authority.fresh()
    if set(query) - {"kind", "limit", "cursor"} or query.get("kind") != "agents":
        raise FleetError("invalid_agent_inventory_query")
    raw_limit = query.get("limit", "20")
    if (
        not isinstance(raw_limit, str)
        or not re.fullmatch(r"[1-9][0-9]?", raw_limit)
        or not 1 <= int(raw_limit) <= 25
    ):
        raise FleetError("invalid_agent_inventory_limit")
    limit = int(raw_limit)
    names = sorted(authority.agents)
    if not 1 <= len(names) <= 100:
        raise FleetError("agent_inventory_scope_unavailable", 503)
    for name in names:
        agent_id(name)

    def read(name):
        try:
            return store.get_agent(name)
        except FleetError as error:
            if error.code == "agent_not_found" and error.status == 404:
                return None
            raise
        except ClientError:
            raise FleetError("agent_inventory_unavailable", 503) from None

    # Enumerate ONLY exact grant IDs, before pagination. The bounded complete scope
    # fingerprint invalidates continuation when any authorized registration changes.
    rows = {name: read(name) for name in names}
    generation = digest(
        {
            name: digest(public_registration(rows[name])) if rows[name] is not None else None
            for name in names
        }
    )
    deployment = owner()
    scope = ":".join(deployment[k] for k in ("account_id", "home_region", "stage"))
    binding = dict(
        owner=scope,
        actor=authority.actor,
        issuer_rev=int(authority.issuer_revision),
        subject_rev=int(authority.subject_revision),
        scope_sha256=digest(names),
        evidence_generation=generation,
        limit=limit,
    )
    now = int(time.time())
    issued, expires, offset = now, min(now + 60, int(authority.expires_at)), 0
    token = cursor_decode(query.get("cursor"))
    if token is not None:
        if set(token) != set(binding) | {"issued_at", "expires_at", "offset"} or any(
            token.get(k) != v for k, v in binding.items()
        ):
            raise FleetError("agent_inventory_cursor_stale", 409)
        issued, expires, offset = (token[k] for k in ("issued_at", "expires_at", "offset"))
        if (
            any(type(v) is not int for v in (issued, expires, offset))
            or not issued <= now < expires <= issued + 60
            or not 0 < offset < len(names)
            or offset % limit
        ):
            raise FleetError("invalid_agent_inventory_cursor")
    selected = names[offset : offset + limit]
    items = [projection(name, rows[name]) for name in selected]
    # Detect mutation during the read and revoke stale identity before disclosure.
    for name in selected:
        if digest(read(name)) != digest(rows[name]):
            raise FleetError("agent_inventory_changed_during_read", 409)
    authority.fresh()
    if time.time() >= expires:
        raise FleetError("agent_inventory_evidence_expired", 409)
    next_offset = offset + len(selected)
    next_cursor = (
        cursor_encode(
            {**binding, "issued_at": issued, "expires_at": expires, "offset": next_offset}
        )
        if next_offset < len(names)
        else None
    )
    return {
        "schema_version": VERSION,
        "owner": scope,
        "actor": authority.actor,
        "deployment": deployment,
        "items": items,
        "next_cursor": next_cursor,
        "examined": len(selected),
        "snapshot": False,
        "evidence_generation": generation,
        "issued_at": issued,
        "expires_at": expires,
    }
