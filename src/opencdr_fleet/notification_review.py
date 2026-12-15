"""Expiring direct-admin reviews. Existing Fleet review policies remain authoritative."""

import os
import time
from urllib.parse import urlsplit

from ._contracts.approval_api import ReviewAPI
from ._contracts.approval_authority import FencedReviews
from ._contracts.case_store import digest
from .models import FleetError
from .store import wire


def require(condition, code="invalid_notification_request", status=400):
    if not condition:
        raise FleetError(code, status)


def identity_hash(item):
    return digest({k: item[k] for k in ("account_id", "region", "stage", "created_at")})


class ScopeCheckedPolicy(FencedReviews):
    """Make wildcard opt-in and enabling scoped owner grants mutually exclusive."""

    def transact(self, operations):
        table = os.environ["NOTIFICATION_TABLE"]
        key = {"pk": "NOTIFICATIONS", "sk": "CONFIG"}
        config = self.client.get_item(TableName=table, Key=wire(key), ConsistentRead=True).get(
            "Item"
        )
        if config:
            require(
                config.get("wildcard") == {"BOOL": False},
                "narrow_wildcard_notifications_before_owner_policy",
                409,
            )
        check = {
            "ConditionCheck": {
                "TableName": table,
                "Key": wire(key),
                "ConditionExpression": "attribute_not_exists(pk) OR #wild = :no",
                "ExpressionAttributeNames": {"#wild": "wildcard"},
                "ExpressionAttributeValues": wire({":no": False}),
            }
        }
        return super().transact([*operations, check])


class NotificationReview:
    def __init__(self, store, identity, owner, table):
        self.store = store
        self.table = table
        scope = ":".join(owner[k] for k in ("account_id", "home_region", "stage"))
        self.reviews = ReviewAPI(
            store.client,
            os.environ["CASE_TABLE_NAME"],
            scope,
            identity,
            "administrator",
            store.get_agent,
        ).reviews
        self.policy = self.reviews.get("REVIEW_POLICY", scope)
        self.actor = self.reviews.actor

    def prepare(self, action, data, current):
        channel = data["channel"]
        old = current["targets"].get(channel)
        require(old or action == "setup", "notification_channel_missing", 404)
        selected = data.get("agents", [])
        prior = old["agents"] if old else []
        if self.policy:
            require(
                selected != ["*"] and prior != ["*"], "notification_explicit_agents_required", 403
            )
        ids = sorted((set(selected) | set(prior)) - {"*"})
        require(len(ids) <= 90, "notification_scope_too_large")
        targets = []
        self.fences = []
        self.bindings = {}
        for name in ids:
            key = {"id": "AGENT#" + name}
            item = self.store.registry.get_item(Key=key, ConsistentRead=True).get("Item")
            if name in selected:
                require(item, "agent_not_found", 404)
                require(
                    item["enabled"] and item["auth_mode"] == "iam",
                    "notification_agent_unavailable",
                    409,
                )
                self.bindings[name] = identity_hash(item)
            # A removed or disabled member can always be dropped from an existing scope.
            condition = {
                "TableName": self.store.registry.name,
                "Key": wire(key),
                "ConditionExpression": "attribute_not_exists(id)",
            }
            if item:
                condition.update(
                    ConditionExpression="rev=:rev AND created_at=:created",
                    ExpressionAttributeValues=wire(
                        {":rev": item["rev"], ":created": item["created_at"]}
                    ),
                )
            self.fences.append({"ConditionCheck": condition})
            targets.append(
                {
                    "target_id": name,
                    "registration_rev": int(item["rev"]) if item else 0,
                    "snapshot_sha256": identity_hash(item) if item else digest({"missing": name}),
                    "expected_revisions": {"notifications": data["expected_rev"]},
                }
            )
        config = data.get("config", {})
        destination = urlsplit(config.get("webhook_url") or config.get("base_url", "")).hostname
        self.material = {
            "content": {
                "kind": "fleet.notifications." + action,
                "channel": channel,
                "agents": selected,
                "prior_agents": prior,
                "severities": data.get("severities", []),
                "destination_host": destination or config.get("topic_arn", channel),
                "configuration_sha256": digest(data.get("config", {})),
                "request_id": data["request_id"],
            },
            "dependencies": {
                "owner": self.reviews.owner,
                "revision": data["expected_rev"],
                "previous_sha256": digest(old),
                "stack_id": current["stack_id"],
                "targets": targets,
            },
        }
        self.plan = {
            "operation": "configuration.write",
            "content_sha256": digest(self.material["content"]),
            "dependencies_sha256": digest(self.material["dependencies"]),
            "response_required": False,
            "targets": targets,
        }
        self.token = digest(
            {"owner": self.reviews.owner, "actor": self.actor, "request_id": data["request_id"]}
        )[:32]
        self.key = {"pk": "REVIEW", "sk": self.token}
        self.binding = digest({"plan": self.plan, "actor": self.actor})

    def propose(self, data):
        now = int(time.time())
        if self.policy:
            prior = self.reviews.get("REVIEW#" + self.reviews.namespace + "#" + self.token, "META")
            expires = (
                prior["expires_at"]
                if prior
                else now + min(900, self.policy["policy"]["max_lifetime_seconds"])
            )
            result = self.reviews.propose(
                self.plan,
                material=self.material,
                expires_at=expires,
                request_id=data["request_id"],
                reason="Review centralized Fleet notification change",
            )
            require(result["approval_id"] == self.token, "notification_review_conflict", 409)
        else:
            previous = self.table.get_item(Key=self.key, ConsistentRead=True).get("Item")
            if previous:
                expires = previous["expires_at"]
                require(
                    previous["binding"] == self.binding and expires > now,
                    "notification_review_conflict",
                    409,
                )
            else:
                expires = now + 900
                self.table.put_item(
                    Item={
                        **self.key,
                        "binding": self.binding,
                        "expires_at": expires,
                        "actor": self.actor,
                    },
                    ConditionExpression="attribute_not_exists(pk)",
                )
        return {
            "state": "pending",
            "approval_id": self.token,
            "expires_at": int(expires),
            "owner_review_required": bool(self.policy),
        }

    def authorize(self, token):
        require(token == self.token, "notification_review_mismatch", 409)
        if self.policy:
            grant = self.reviews.authorize(token, self.plan)
            return [*self.fences, *grant["fences"]], grant["expires_at"]
        row = self.table.get_item(Key=self.key, ConsistentRead=True).get("Item")
        require(
            row and row["binding"] == self.binding and row["expires_at"] > time.time(),
            "notification_review_expired_or_changed",
            409,
        )
        return [
            *self.fences,
            {
                "ConditionCheck": {
                    "TableName": self.table.name,
                    "Key": wire(self.key),
                    "ConditionExpression": "binding = :digest AND expires_at = :expiration",
                    "ExpressionAttributeValues": wire(
                        {":digest": self.binding, ":expiration": row["expires_at"]}
                    ),
                }
            },
            {
                "ConditionCheck": {
                    "TableName": self.reviews.table,
                    "Key": wire({"pk": "REVIEW_POLICY", "sk": self.reviews.owner}),
                    "ConditionExpression": "attribute_not_exists(pk)",
                }
            },
        ], int(row["expires_at"])
