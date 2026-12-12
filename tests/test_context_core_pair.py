"""Pair canonical Core compiler/schema with Fleet's actual Moto-backed owner flow.

The Core approval transport is a bounded fixture. These tests exercise Core's
native plan/material compiler and Fleet's native plan, independent owner peer
approval, enqueue and worker gates; they do not claim provider IAM or Core runtime
activation. No Core sibling checkout means this optional paired group is skipped.
"""

import importlib
import socket
import time
from copy import deepcopy
from pathlib import Path

import pytest
from test_reviewed_rollouts import authorized, cmd
from test_reviewed_rollouts import reviewed as reviewed_fixture
from test_reviewed_rollouts import rollout as rollout_fixture
from test_rule_compatibility import context_manifest, context_rule

from opencdr_fleet._contracts.case_contract import CaseError
from opencdr_fleet._evaluator import detection_engine as fleet_engine
from opencdr_fleet.rollouts import digest

reviewed = reviewed_fixture
rollout = rollout_fixture
CORE = Path(__file__).resolve().parents[2] / "opencdr-internal"


@pytest.fixture
def native_core(monkeypatch):
    if not (CORE / "src/domain/rule_schema.py").is_file():
        pytest.skip("Paired canonical Core checkout is unavailable")
    monkeypatch.syspath_prepend(str(CORE))

    def reject(*args, **kwargs):
        raise AssertionError("Paired context tests must remain offline")

    monkeypatch.setattr(socket.socket, "connect", reject)
    return {
        "prepare": importlib.import_module("src.management.release_review").prepare,
        "schema": importlib.import_module("src.domain.rule_management").rule_contract,
        "response": importlib.import_module("src.domain.management_auth").response_effects,
        "plan": importlib.import_module("src.management.approval_contract").plan,
        "engine": importlib.import_module("src.domain.detection_engine"),
    }


def core_binding(native, owner, *, indirect=False):
    rule = context_rule()
    catalog = {
        "list_id": "protected-fixture",
        "matcher": "exact",
        "value_type": "resource_id",
        "rev": 1,
        "version": 1,
        "version_id": "fixture-v1",
        "values": ["critical-second"],
    }
    if not indirect:
        material = native["prepare"](
            owner,
            {"kind": "release.apply", "manifest": context_manifest()},
            observe=lambda: {"supported": True, "generation": "fixture", "writing": False},
            load_rules=lambda: [],
            load_list=lambda _: catalog,
            with_material=True,
        )
        return {"owner": owner, **material}
    # Native Core classifies an otherwise list-only change through the installed
    # response-bearing rule dependency; the browser cannot supply this flag.
    rule.update(rev=1, response_module="disable_user")
    changed = {**catalog, "values": ["critical-first", "critical-second"]}
    content = {
        "kind": "list.write",
        "changes": [
            {
                "resource": "list",
                "action": "put",
                "id": catalog["list_id"],
                "expected_rev": 1,
                "document": changed,
            },
        ],
    }
    dependencies = {"rules": [rule], "lists": {catalog["list_id"]: catalog}}
    effects = native["response"](
        [rule],
        [
            {
                "rule_kind": "list",
                "rule_id": catalog["list_id"],
                "action": "update",
                "payload": changed,
            },
        ],
    )
    assert effects == [("signal", rule["rule_id"])]
    fixed = native["plan"](
        {
            "operation": "list.write",
            "content_sha256": digest(content),
            "dependencies_sha256": digest(dependencies),
            "response_required": bool(effects),
            "targets": [
                {
                    "target_id": owner,
                    "registration_rev": 0,
                    "snapshot_sha256": digest(dependencies),
                    "expected_revisions": {"list:protected-fixture": 1},
                }
            ],
        }
    )
    return {
        "owner": owner,
        "plan": fixed,
        "material": {"content": content, "dependencies": dependencies},
    }


def connect_core(native, core):
    def binding(name):
        row = core.manager.store.get_agent(name)
        owner = ":".join(row[key] for key in ("account_id", "region", "stage"))
        return core_binding(native, owner)

    core.binding = binding
    for name in ["account-a", "account-001"]:
        core.schemas[name] = 200, native["schema"]()


def test_core_compiled_release_and_fleet_peer_execution_bind_same_context_contract(
    native_core, reviewed
):
    manager, _, core, _, _, _ = reviewed
    connect_core(native_core, core)
    release, _, _ = authorized(reviewed, ["account-a"])
    target = manager.get(release["rollout_id"], "TARGET#account-a")
    assert target["prepared"]["context_rule_contract"]["contract_version"] == "3.2.0"
    assert manager.execute(release["rollout_id"], "account-a") == "succeeded"
    assert len(core.sent) == 1
    assert manager.status(release["rollout_id"])["complete"]


@pytest.mark.parametrize("old", ["3.0.0", "3.1.0"])
def test_paired_core_material_cannot_prepare_a_mixed_older_target(native_core, reviewed, old):
    manager, helper, core, _, _, _ = reviewed
    connect_core(native_core, core)
    core.schemas["account-001"] = 200, {**native_core["schema"](), "contract_version": old}
    release = manager.plan(
        cmd(
            40,
            targets=[
                {"agent_id": name, "approval_id": "1" * 32, "expected_rev": 2}
                for name in ["account-a", "account-001"]
            ],
        )
    )
    with pytest.raises(CaseError, match="core_rule_context_contract_required"):
        helper.prepare(release["rollout_id"], {})
    assert core.sent == []
    assert manager.status(release["rollout_id"])["prepared_targets"] == 0


def test_each_target_is_rechecked_after_paired_core_material_was_approved(native_core, reviewed):
    manager, _, core, _, _, _ = reviewed
    connect_core(native_core, core)
    release, _, _ = authorized(reviewed, ["account-a", "account-001"])
    core.schemas["account-001"] = (
        200,
        {**native_core["schema"](), "condition_operators": ["in_list"]},
    )
    assert manager.execute(release["rollout_id"], "account-001") == "blocked"
    assert manager.execute(release["rollout_id"], "account-a") == "succeeded"
    assert [name for name, _ in core.sent] == ["account-a"]


def test_native_indirect_response_list_change_keeps_response_and_context_gates(
    native_core, reviewed
):
    manager, helper, core, service, _, _ = reviewed
    row = manager.store.get_agent("account-a")
    owner = ":".join(row[key] for key in ("account_id", "region", "stage"))
    binding = core_binding(native_core, owner, indirect=True)
    assert binding["plan"]["response_required"] is True
    core.binding = lambda _: binding
    core.schemas["account-a"] = 200, {**native_core["schema"](), "contract_version": "3.1.0"}
    release = manager.plan(
        cmd(
            40,
            targets=[
                {"agent_id": "account-a", "approval_id": "1" * 32, "expected_rev": 2},
            ],
        )
    )
    with pytest.raises(CaseError, match="core_rule_context_contract_required"):
        helper.prepare(release["rollout_id"], {})
    core.schemas["account-a"] = 200, native_core["schema"]()
    # Read-only preparation may classify response effects; it never grants them.
    assert helper.prepare(release["rollout_id"], {})["state"] == "ready"
    proposal = helper.proposal({"kind": "rollout.execute", "rollout_id": release["rollout_id"]})
    assert proposal["plan"]["response_required"] is True
    operator = service()
    operator.tier = "operator"
    with pytest.raises(CaseError, match="review_response_access_required"):
        operator.dispatch(
            "POST",
            "/reviews",
            cmd(
                41,
                operation={"kind": "rollout.execute", "rollout_id": release["rollout_id"]},
                expires_at=int(time.time()) + 600,
            ),
            {},
        )
    proof = helper.preflight(
        {
            "targets": [
                {"agent_id": "account-a", "approval_id": "1" * 32, "expected_rev": 2},
            ]
        }
    )
    assert proof["response_required"] is True and proof["required_access"] == "responder"
    with pytest.raises(CaseError, match="fleet_response_authority_required"):
        manager.plan(
            cmd(
                42,
                targets=[
                    {"agent_id": "account-a", "approval_id": "1" * 32, "expected_rev": 2},
                ],
                preflight=[proof],
            )
        )
    assert core.sent == []


def test_paired_evaluators_match_the_second_target_and_fail_closed_on_malformed_items(native_core):
    condition = {
        "field": "raw_event.resources",
        "op": "array_any_in_list",
        "item_field": "id",
        "list_id": "protected-fixture",
    }
    lists = {
        "protected-fixture": {
            "matcher": "exact",
            "value_type": "resource_id",
            "version": 7,
            "version_id": "typed-v7",
            "values": ["critical-second"],
        }
    }
    for items, expected in [
        ([{"id": "ordinary"}, {"id": "critical-second"}], True),
        ([{"id": "ordinary"}], False),
        ([{"id": 1}], False),
    ]:
        results = []
        for engine in [native_core["engine"], fleet_engine]:
            evidence = []
            matched = engine.evaluate_condition(
                {"raw_event": {"resources": items}},
                deepcopy(condition),
                deepcopy(lists),
                condition_evidence=evidence,
            )
            assert matched is expected
            if expected:
                assert evidence[0]["matched_items"] == ["critical-second"]
                assert evidence[0]["list_version"] == 7
            results.append((matched, evidence))
        assert results[0] == results[1]
