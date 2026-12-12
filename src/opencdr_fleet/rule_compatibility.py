"""Require current, authenticated Core support before sending context-list rules."""

from ._contracts.case_store import digest
from ._evaluator.rule_schema import LIST_CONDITION_OPS, iter_rule_conditions
from .models import FleetError

CONTEXT_CONTRACT = "3.2.0"
CONTEXT_OPERATOR = "array_any_in_list"


def uses_context_rule(rule):
    return isinstance(rule, dict) and (
        rule.get("contract_version") == CONTEXT_CONTRACT
        or any(condition.get("op") == CONTEXT_OPERATOR for condition in iter_rule_conditions(rule))
    )


def validate_context_manifest(manifest):
    if not isinstance(manifest, dict):
        return False
    rules = manifest.get("rules")
    required = manifest.get("contract_version") == CONTEXT_CONTRACT or (
        isinstance(rules, list) and any(uses_context_rule(rule) for rule in rules)
    )
    if not required:
        return False
    from ._evaluator.rule_release import validate_manifest

    if (
        manifest.get("contract_version") != CONTEXT_CONTRACT
        or not validate_manifest(manifest)["valid"]
    ):
        raise FleetError("invalid_context_rule_manifest", 409)
    return True


def review_requires_context(binding):
    plan = binding["plan"]
    operation = plan["operation"]
    if operation not in {"rule.write", "list.write", "release.apply", "package.apply"}:
        return False
    material = binding.get("material")
    content = material.get("content") if isinstance(material, dict) else None
    if not isinstance(content, dict) or digest(content) != plan["content_sha256"]:
        raise FleetError("core_rule_review_material_unverified", 409)
    if operation == "release.apply":
        return validate_context_manifest(content)
    changes = content.get("changes")
    if (
        content.get("kind") != operation
        or not isinstance(changes, list)
        or not changes
        or any(not isinstance(change, dict) for change in changes)
    ):
        raise FleetError("core_rule_review_material_unverified", 409)
    rules = [
        change.get("document")
        for change in changes
        if change.get("resource") == "rule" and change.get("action") == "put"
    ]
    if any(not isinstance(rule, dict) for rule in rules):
        raise FleetError("core_rule_review_material_unverified", 409)
    # This content is already validated by Core when it issues its approval.
    if any(uses_context_rule(rule) for rule in rules):
        return True

    changed_lists = {
        change["id"]
        for change in changes
        if change.get("resource") == "list" and isinstance(change.get("id"), str)
    }
    if not changed_lists:
        return False
    dependencies = material.get("dependencies")
    existing = dependencies.get("rules") if isinstance(dependencies, dict) else None
    if (
        not isinstance(existing, list)
        or any(not isinstance(rule, dict) for rule in existing)
        or digest(dependencies) != plan["dependencies_sha256"]
    ):
        raise FleetError("core_rule_review_material_unverified", 409)
    changed_rules = {
        (change["rule_kind"], change["id"])
        for change in changes
        if change.get("resource") == "rule"
        and isinstance(change.get("rule_kind"), str)
        and isinstance(change.get("id"), str)
    }
    return any(
        isinstance(condition.get("op"), str)
        and condition["op"] in LIST_CONDITION_OPS
        and isinstance(condition.get("list_id"), str)
        and condition["list_id"] in changed_lists
        for rule in existing
        if (rule.get("rule_kind"), rule.get("rule_id")) not in changed_rules
        and uses_context_rule(rule)
        for condition in iter_rule_conditions(rule)
    )


def current_context_contract(client):
    code, schema = client.request("GET", "/rules/schema")
    if code >= 500:
        raise FleetError("core_rule_context_contract_unavailable", 503)
    if (
        code != 200
        or not isinstance(schema, dict)
        or schema.get("contract_version") != CONTEXT_CONTRACT
        or not isinstance(schema.get("condition_operators"), list)
        or CONTEXT_OPERATOR not in schema["condition_operators"]
    ):
        raise FleetError("core_rule_context_contract_required", 409)
    return {"contract_version": CONTEXT_CONTRACT, "condition_operator": CONTEXT_OPERATOR}
