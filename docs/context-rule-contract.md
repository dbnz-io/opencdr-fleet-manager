# Context-rule compatibility 3.2.0

Fleet vendors the same reviewed Core rule schema, evaluator and parser sources. The
`array_any_in_list` operator and typed list-evaluation evidence require Core rule
contract `3.2.0`. `GET /v1/status` advertises embedded `capabilities.rule_contract` and
`supported_rule_contract_versions`; these describe Fleet authoring support, not
any member Core deployment. Existing `3.0.0` and `3.1.0` scalar releases remain accepted by
the shared validator; a rule using the new operator cannot claim an older contract.

Before direct context rule writes, legacy release planning/apply, or an authorized
Core review is frozen into a Fleet rollout, Fleet reads that exact Core owner's
`GET /rules/schema`. It requires `contract_version: 3.2.0` and an advertised
`array_any_in_list` operator. Missing, malformed, unavailable or older evidence
blocks the operation. Context compatibility is checked again at execution; cached
health or a successful previous plan does not authorize a later write.

Reviewed list-only changes inspect the owner-verified dependency snapshot. If a
changed list is used by a retained context rule, the same compatibility check
applies. The native review's content/dependency hashes are verified before this
classification. This does not reduce normal responder, independent approval,
registration-revision or subject-grant requirements.

Rule tag metadata is optional. Cloud, service, tactic and other labels are retained
by immutable Library versions and exact frozen packages. Filtering is bounded and
may yield an empty page with a continuation; it is not a complete catalog snapshot.

`POST /v1/rollouts/preflight` and `GET /v1/configuration/inventory?kind=agents`
provide read-only, scoped preparation evidence using the existing delegated lanes.
They neither change registrations nor prove response execution authority. The
StackSet observer report and its existing IAM boundary are unaffected by this code.

Compatibility and provenance are source-level contracts, not deployment evidence.
Local tests use Moto and injected Core clients; they do not establish live provider
IAM, runtime activation, a cloud release, or response-action execution.
