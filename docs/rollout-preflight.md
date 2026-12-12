# Authoritative rollout preflight 1.0.0

Fleet advertises `capabilities.reviewed_rollout_preflight: "1.0.0"` when reviewed rollouts and the case authority store are installed. `POST /v1/rollouts/preflight` takes exactly `{targets:[{agent_id,approval_id,expected_rev}]}`, with 1–8 unique agents. It runs over the existing operator-or-higher delegated management lane. Existing observer handlers, IAM policies, and subject grants are not expanded. Internal Core requests are GETs using the existing observer transport.

The report performs no store writes, claims, queue dispatch, or response actions. Owner-local visibility and delegated read/review authority are checked and re-fenced. Any unavailable, denied, expired or changed target fails the complete request; no partial proof is returned.

The complete proof is:

```
{schema_version:"1.0.0", report_only:true, complete:true,
 owner:"account:region:stage", actor:"<native authenticated actor>",
 request_sha256, issued_at, expires_at,
 required_access:"operator"|"responder"|"administrator",
 response_required:<boolean>, targets:[<verified target summary>],
 deployment:{account_id,home_region,stage}, evidence_sha256}
```

A target summary contains `agent_id`, `registration_rev`, `registration_sha256`, `owner`, `approval_id`, `approval_rev`, `binding_sha256`, `expires_at`, `operation`, `content_sha256`, `response_required`, and `required_access`. The registration's configured write tier and Core approval's response flag both contribute to required access. Administrator registrations remain explicitly administrator; clients must not downgrade them.

`request_sha256` hashes `{targets:[...]}`, sorted by agent ID, with each target exactly as requested. `evidence_sha256` hashes every response field except itself, including `deployment`. Hashes use Python sorted-key compact ASCII JSON (the existing Fleet `digest` contract). `expires_at` is at most 60 seconds after `issued_at` and no later than five seconds before any Core approval expiry. The actor is the native delegated human actor where delegation is used.

Capability-aware clients supply **unchanged complete proofs** as `preflight:[...]` in the original `/v1/rollouts/plan` request, before hashing or recording that request. Up to 13 proof chunks cover 100 unique target selections; every requested target must appear exactly once. The plan re-reads all Core approvals and registrations, checks exact owner/actor/target/dependency evidence, verifies current response grants and native tier, and checks expiry again immediately before metadata is frozen. A checksum alone is never authority: a caller cannot mint a usable classification by changing fields and recalculating it. Existing plan callers without the new field retain their prior contract; new rule bridges must require this capability and proof path or use independently authorized per-Core reads.

The preflight observation expires; an already-created plan is reconciled using the original request rather than replaced or silently renewed. Operator plans cannot be switched to responder during prepare, because the native plan freezes the management tier. Select the independently authorized tier from preflight before planning. Later ready rollout summaries and Fleet review bindings remain authoritative for response classification at proposal, approval, enqueue and reconciliation.

The shared delegation allowlist mirrors canonical Core and classifies `POST /rollouts/preflight`, `/reviews/preflight`, and `/reviews/resources` as read/review. Only the Fleet rollout preflight is implemented by Fleet; the Core-specific HTTP operations remain unsupported here. Its new byte hash is recorded in `contracts-pin.json`. Integration must mirror that small canonical delegation change in the Core source before publishing the reviewed shared contract; no new Core HTTP operation is introduced by it.
