"""Read-only authoritative preflight; observations never grant mutation rights."""

import time
from copy import deepcopy

import pytest
from test_reviewed_rollouts import A
from test_reviewed_rollouts import reviewed as reviewed_fixture
from test_reviewed_rollouts import rollout as rollout_fixture

from opencdr_fleet import api
from opencdr_fleet._contracts.case_contract import CaseError
from opencdr_fleet.models import FleetError
from opencdr_fleet.reviewed_rollouts import owner
from opencdr_fleet.rollouts import digest

reviewed = reviewed_fixture
rollout = rollout_fixture


def target(name="account-a"):
    return dict(agent_id=name, approval_id="1" * 32, expected_rev=2)


def request(proof, n=30):
    return dict(
        request_id=f"{n:032x}",
        reason="Reviewed preflight",
        targets=[target(t["agent_id"]) for t in proof["targets"]],
        preflight=[proof],
    )


def signed(proof):
    result = deepcopy(proof)
    result["evidence_sha256"] = digest({k: v for k, v in result.items() if k != "evidence_sha256"})
    return result


def test_preflight_is_read_only_and_proof_binds_exact_current_evidence(reviewed):
    manager, helper, core, _, _, _ = reviewed
    before = manager.table.scan()["Items"]
    proof = helper.preflight({"targets": [target()]})
    assert manager.table.scan()["Items"] == before
    assert proof["report_only"] is True and proof["complete"] is True
    assert proof["owner"] == owner() and proof["actor"] == A
    assert proof["required_access"] == "operator" and proof["response_required"] is False
    assert proof["evidence_sha256"] == digest(
        {k: v for k, v in proof.items() if k != "evidence_sha256"}
    )
    assert proof["request_sha256"] == digest({"targets": [target()]})
    assert int(time.time()) <= proof["expires_at"] <= proof["issued_at"] + 60
    assert not core.sent
    result = manager.plan(request(proof))
    assert result["state"] == "planning"
    assert core.reads.count(("account-a", "/reviews/" + "1" * 32)) == 2


def test_response_preflight_uses_only_read_core_transport_and_requires_grant_before_plan(
    reviewed, monkeypatch
):
    manager, helper, core, service, _, _ = reviewed
    original = core.binding

    def binding(name):
        value = original(name)
        value["plan"]["response_required"] = True
        return value

    core.binding = binding
    manager.store.registry.update_item(
        Key={"id": "AGENT#account-a"},
        UpdateExpression="SET write_access = :v",
        ExpressionAttributeValues={":v": "responder"},
    )
    proof = helper.preflight({"targets": [target()]})
    assert proof["response_required"] is True and proof["required_access"] == "responder"
    assert not core.sent
    with pytest.raises(CaseError, match="fleet_response_authority_required"):
        manager.plan(request(proof))
    monkeypatch.setenv("FLEET_MANAGEMENT_ACCESS", "responder")
    with pytest.raises(CaseError, match="approval_permission_denied"):
        manager.plan(request(proof))
    row = helper.reviews()
    row.authority.begin()
    existing = row.authority(A)
    value = {
        k: existing[k] for k in ["enabled", "expires_at", "permissions", "target_ids", "operations"]
    }
    value["permissions"] = value["permissions"] + ["response"]
    service().dispatch(
        "PUT",
        "/review-grants/" + A,
        dict(
            request_id=f"{31:032x}",
            reason="Explicit responder grant",
            expected_rev=existing["revision"],
            grant=value,
        ),
        {},
    )
    result = manager.plan(request(proof))
    assert result["rollout_id"].startswith("responder-")
    prepared = helper.prepare(result["rollout_id"], {})
    assert prepared["targets"][0]["prepared"]["response_required"] is True


@pytest.mark.parametrize(
    "change",
    [
        "expired",
        "wrong_actor",
        "wrong_owner",
        "partial",
        "extra",
        "digest",
        "registration",
        "approval",
    ],
)
def test_stale_partial_or_forged_evidence_does_not_freeze(reviewed, change):
    manager, helper, core, _, _, _ = reviewed
    proof = helper.preflight({"targets": [target()]})
    before = manager.table.scan()["Items"]
    if change == "expired":
        proof["issued_at"] -= 70
        proof["expires_at"] -= 70
    elif change == "wrong_actor":
        proof["actor"] = "aws:123456789012:AROAQRSTUVWXYZABCDEF"
    elif change == "wrong_owner":
        proof["owner"] = "999999999999:us-east-1:test"
    elif change == "partial":
        proof["complete"] = False
    elif change == "extra":
        proof["extra"] = True
    elif change == "digest":
        proof["evidence_sha256"] = "0" * 64
    elif change == "registration":
        manager.store.registry.update_item(
            Key={"id": "AGENT#account-a"},
            UpdateExpression="SET rev = :v",
            ExpressionAttributeValues={":v": 2},
        )
    elif change == "approval":
        core.expires -= 10
    if change != "digest":
        proof = signed(proof)
    with pytest.raises(CaseError):
        manager.plan(request(proof))
    assert manager.table.scan()["Items"] == before
    assert not core.sent


def test_proofs_cover_exact_targets_and_preflight_is_bounded_atomic_and_capability_versioned(
    reviewed,
):
    manager, helper, core, _, names, _ = reviewed
    before = manager.table.scan()["Items"]
    with pytest.raises(CaseError, match="invalid_preflight_target_count"):
        helper.preflight({"targets": [target(n) for n in names[:9]]})
    first = helper.preflight({"targets": [target()]})
    cmd = request(first)
    cmd["targets"].append(target(names[1]))
    with pytest.raises(CaseError, match="rollout_preflight_target_mismatch"):
        manager.plan(cmd)
    assert manager.table.scan()["Items"] == before
    core.offline = True
    with pytest.raises(FleetError, match="offline"):
        helper.preflight({"targets": [target()]})
    assert manager.table.scan()["Items"] == before and not core.sent
    code, status = api.dispatch({"httpMethod": "GET", "path": "/v1/status"}, manager.store)
    assert code == 200 and status["capabilities"]["reviewed_rollout_preflight"] == "1.0.0"


def test_proof_expiring_during_core_refresh_never_freezes_metadata(reviewed, monkeypatch):
    import opencdr_fleet.reviewed_rollouts as module

    manager, helper, core, _, _, _ = reviewed
    proof = helper.preflight({"targets": [target()]})
    before = manager.table.scan()["Items"]
    current = [time.time()]
    real = module.ReviewedRollouts.preflight

    def delayed(self, body):
        result = real(self, body)
        current[0] = proof["expires_at"]
        return result

    monkeypatch.setattr(module.time, "time", lambda: current[0])
    monkeypatch.setattr(module.ReviewedRollouts, "preflight", delayed)
    with pytest.raises(CaseError, match="rollout_preflight_expired"):
        manager.plan(request(proof))
    assert manager.table.scan()["Items"] == before
    assert not core.sent


def test_owner_grant_revoked_during_read_returns_no_usable_proof(reviewed):
    manager, helper, core, service, _, _ = reviewed
    before = manager.table.scan()["Items"]
    reviews = helper.reviews()
    reviews.authority.begin()
    existing = reviews.authority(A)
    grant = {
        k: existing[k] for k in ["enabled", "expires_at", "permissions", "target_ids", "operations"]
    }
    grant["enabled"] = False
    original = core.agent

    def revoked(record, *args, **kwargs):
        assert args == ("", None), "Preflight must construct only a read-only Core client"
        client = original(record, *args, **kwargs)
        read = client.request

        def request(*a, **kw):
            result = read(*a, **kw)
            service().dispatch(
                "PUT",
                "/review-grants/" + A,
                dict(
                    request_id=f"{99:032x}",
                    reason="Revoke during read",
                    expected_rev=existing["revision"],
                    grant=grant,
                ),
                {},
            )
            return result

        client.request = request
        return client

    manager.agent_factory = revoked
    with pytest.raises(CaseError, match="approval_authority_changed"):
        helper.preflight({"targets": [target()]})
    assert manager.table.scan()["Items"] == before
    assert not core.sent
