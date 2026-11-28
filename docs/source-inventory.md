# Source inventory and KPIs — contract 1.0.0

Local backend candidate, 28 November 2026. No webpage, source mapping changes,
agent reconfiguration, cloud deployment or historical backfill is included.

## Read API

* Core: `GET /sources/summary` under the existing IAM management URL
  `/management/{access}`. Supported access: observer, operator, responder,
  administrator. API-key, integration and delivery entry points cannot read it.
* Fleet: `GET /v1/agents/{agent_id}/sources/summary` through its IAM management
  entry point. Existing human delegation enforces the granted agent scope.
  It reads the cached poll observation, not a live fanout to Core agents.
* Both accept no query parameters or writes. The window is today and the six
  preceding UTC dates. OpenAPI describes the response and nullable fields.
* `status.capabilities.source_metrics = "1.0.0"` advertises the capability.
  Older Core versions remain supported by Fleet; unavailable counters return
  503 rather than fabricated zeros.

Each source is keyed by source, account ID and region. `aws.iam` remains distinct
from `aws.sts`, even though both use the CloudTrail parser. External integrations
use `integration:<integration_id>` and the collector deployment identity.

## KPI definitions

| Response field | Meaning |
| --- | --- |
| events_received | Unique native EventBridge events entering the processor, or unique framed records in live integration jobs. Includes records that fail later parsing; it is not proof of successful normalization. |
| signals_created | Unique persisted signal detections, excluding analysis/replay. Several rules may emit signals for one event. |
| correlation_detections | Unique persisted correlation detections, attributed to the primary signal's source. |
| correlation_rules_fired | Distinct correlation rule IDs observed emitting those detections during the window; not the number of configured rules. |
| configuration_state | Declared native subscription, enabled/disabled integration, or not reported. This does not prove delivery health. |
| latest_activity_day | Latest UTC day with an observed positive counter; not a heartbeat or a precise last-received timestamp. |
| rule_field_coverage | `unknown`. Counts do not prove fields required by a proposed rule are available. |

No counter row means `null`, not zero. Counts are lower bounds, always accompanied
by `count_quality=lower_bound` and `history_complete=false`. The absence of
measurements cannot establish inactivity. Native event buckets use event time;
integration input uses stable job creation time; detections use creation time.
Therefore ratios between these counters are not cohort conversion rates.

Correlation attribution is explicitly `primary_source`; this version does not
claim every contributing source or cross-agent unique-rule aggregation. Daily
rows expose rule IDs so a permitted consumer can deduplicate across days; do not
sum per-agent distinct-rule counts to claim a global distinct count.

## Collection, bounds and performance

A dedicated encrypted DynamoDB table stores only dimensions, UTC daily counts,
and hashed receipt IDs. Receipt and counter increments share one transaction,
preventing retry inflation within the 35-day retention horizon. Old inputs beyond
30 days and timestamps over five minutes in the future are not counted. There is
no raw event, principal, IP, resource or credential in this table.

Instrumentation is best-effort: errors do not prevent detection. Its dedicated
DynamoDB client uses one attempt, 200ms connect / 500ms read timeouts, and a
30-second process-local cooldown after an error. Those socket settings are not
an end-to-end latency guarantee. Each first counted event/detection costs a
transaction containing two writes; retries still attempt a conditional receipt.
Real AWS throughput, hot daily partitions, cost and tail latency require load
validation before rollout. This version is not an asynchronous telemetry pipeline.

Core performs seven bounded daily queries (100 rows each, at most four concurrent
requests). `query_complete=false` signals truncation. The integration catalog
reads at most 100 evaluated rows, projects only configuration metadata, and marks
`inventory_complete=false` if more remain. Native subscriptions are checked against
the deployment template but are not verified against live EventBridge rules.

Fleet refreshes these observations independently of configuration-reuse decisions.
It verifies deployment identity and the strict bounded contract before retaining
it (maximum 240KB); registry responses omit this detail. Failed refreshes preserve
old data as stale. Disabled agents, changed registration revisions, future timestamps
and expired snapshots cannot be reported fresh. `collected_at` and `observed_at`
remain separate. No client read triggers an agent call.

## Rollout and deferred work

This needs reviewed Core infrastructure/code deployment to create the metric table
and writer permissions, followed by the Fleet update and a successful poll. There
is no data until instrumentation is installed. Deploy Fleet first if desired to
retain compatibility, but it will report older agents as unsupported.

Source subscription/IAM/parser changes remain a separate design decision. There
is no endpoint here to add sources, modify an agent, activate a rule or launch a
rollout. Runtime source samples/field compatibility, exact completeness accounting,
longer windows and all-contributor correlation attribution are deferred.

Before any deployment: reconcile current repository heads, run hosted CI, review
AWS targets and costs, obtain explicit deployment approval, then verify identity,
counts/deduplication, stale/error behavior and latency in the approved environment.
Production and the two-target rollout are not authorized by this local batch.
