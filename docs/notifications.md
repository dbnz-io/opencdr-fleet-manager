# Central notifications

**Fleet Manager 0.3.0 development branch.** No destination is configured by default.
Set up one destination per channel for this Fleet. The same channel can cover several
registered Cores. This leaves every Core's own notification settings unchanged.
Using the same destination on a Core and its Fleet can send two messages.

## Set up and check a channel

1. Open a terminal with direct Fleet administrator access. Replace `NAME` with the
   saved Fleet name and run `ocdr notifications setup --mode fleet --name NAME`.
2. Choose a channel, severities and agents. A selection of specific agents follows
   those registrations. Removing an agent and adding a replacement with its old ID
   requires a fresh setup for the replacement. **All current and future agents**
   includes new registrations automatically, even if you set up Fleet before the first
   Core. This option requires a Fleet without a scoped owner review policy.
3. Check where the messages will go and approve the change. When Fleet requires an
   owner decision, use the existing Fleet review process. Resume the same request
   with `ocdr notifications resume --mode fleet --name NAME` and supply the same
   credentials if prompted.
4. Run `ocdr notifications test --mode fleet --name NAME` for a **real** provider
   request. A test can create a Jira issue or Security Hub finding and notify people.
5. Run `ocdr notifications list --mode fleet --name NAME` to check the configuration
   and latest receipts. Use `ocdr notifications remove --mode fleet --name NAME`
   to stop future requests for one channel. An in-flight request can finish after removal.

Fleet detection collection must be enabled for setup, tests and automatic sending.
You can list and remove channels while it is off. You can remove a scoped channel
after a member is disabled or removed, subject to the existing owner policy and
grants for its original scope. Before enabling a scoped owner review policy, narrow
or remove every all-agents destination. The policy change and wildcard setup
check each other in the same transaction.

## Destinations

| Channel | Required configuration | Meaning of acceptance |
| --- | --- | --- |
| Slack | `webhook_url` from `hooks.slack.com/services/` | HTTP 200 with Slack's `ok` |
| Discord | `webhook_url` from `discord.com` or `discordapp.com` | HTTP 200 or 204 |
| Email | `topic_arn` of an existing standard SNS topic named `opencdr-*` in the Fleet account and Region | SNS returned a message ID. Confirm email subscriptions separately. |
| Security Hub | Empty object. Enable Security Hub in the Fleet account and Region. | One finding imported into the Fleet account's default product with no failures |
| Jira Cloud | `base_url` such as `https://example.atlassian.net`, `project_key`, `email` and `api_token` | HTTP 201 for a Task. The project must support that issue type and the supplied fields. |
| HTTPS webhook | `webhook_url` for a trusted public HTTPS endpoint | HTTP 2xx for a JSON POST |

Outbound HTTPS uses port 443, public IPv4 DNS results, a pinned socket address,
TLS hostname checks and no redirects. Private endpoints and embedded
username/password URLs are rejected. Fleet sends a bounded summary with the
request ID, timestamp, test flag, severity and source. Detection messages also
identify the agent, AWS account, Region, stage, detection kind, detection ID and
rule ID when available. Raw evidence stays in Fleet. Restrict destination access
and keep webhook URLs and API tokens out of logs.

## Detection eligibility and receipts

Fleet processes new detection inserts from its DynamoDB stream. A compatible Core
must emit `detection.created` with the payload marker
`_opencdr_delivery = {"schema":"1.0.0","origin":"live"}`. A rule that disables
notifications, a missing live marker, a GuardDuty source, a historical import or a
handling update is skipped. The Core commit time and Fleet receipt time must both
follow the destination's start time. Delivery checks severity, agent identity,
registration revision and active IAM status again before claiming the request.
Allow `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFORMATIONAL`. Fleet maps `INFO`
to `INFORMATIONAL`.

Delivery is best effort. The stream starts at the latest records, retries work up
to three times and discards records older than one hour. Monitor Lambda errors and
stream age. Failed discovery can leave a detection without a receipt. Each provider
attempt starts with a durable claim, keyed by channel, agent and detection identity
for live requests and by channel and request ID for tests. Test and delivery
receipts expire after 90 days.

- **Accepted** means the provider acknowledged the request. Check the destination
  for actual receipt or human attention.
- **Failed** means a rejection was identified. Check the destination and credentials.
- **Unknown** means Fleet cannot establish the result. Inspect the original request
  before considering another test. Reprocessing an existing claim never resends it.
  A process interruption after the claim can leave this state even if no request left Fleet.

## Administrator API and storage

Use SigV4 under `/management/administrator/v1/notifications`. The Fleet observer
role and delegated callers cannot configure, inspect or test these destinations.

- GET returns the deployment, `version` 1, `revision`, `collection_enabled`,
  `owner_review_required`, `supported`, `last_change` and `channels`. Each channel
  exposes its severity and agent scope and any current `last_test` and
  `last_delivery` receipts. Credentials are excluded.
- POST `/review` takes `action` (`setup` or `remove`), `channel`, `expected_rev`
  and a fresh 32-character lowercase hexadecimal `request_id`. Setup also needs
  `config` as listed above, `severities` and `agents`. Select 1–90 unique IDs
  or `["*"]` when permitted. The union of old and new explicit targets is capped
  at 90. Review binds the actor, Fleet, exact inputs and current registrations.
  A configured owner policy requires a Fleet `configuration.write` approval on
  this scope. Check `/management/administrator/v1/reviews/{approval_id}` when required.
- POST `/setup` or `/remove` before the review expires (at most 15 minutes).
  Replace `action` with the returned `approval_id` and keep the remaining fields
  identical. Confirm the revision and `last_change` after a lost response.
- POST `/test` takes `channel`, `expected_rev` and `request_id` for an existing
  destination. Reuse that ID to reconcile an uncertain attempt.

Credentials travel in the HTTPS request body. Keep request-body tracing disabled
on API Gateway and infrastructure in front of it. Fleet stores each credential
configuration as a separate SSM SecureString under
`/opencdr-fleet-manager/<stage>/notifications/<channel>/` and checks its version
and digest on use. Rotation and removal retire the previous parameter after the
transaction. If a write is interrupted or `credential_cleanup_pending` is returned,
reconcile orphaned parameters against the retained configuration before cleanup.
Never delete a potentially active parameter based on an incomplete request.

The retained notifications table stores configuration tied to the original
CloudFormation stack ID, review bindings and receipts. A replacement stack
cannot automatically reuse that configuration. Remove destinations before
decommissioning Fleet. Stream reads, provider requests, storage and delivery
can incur charges. Verify the packaged infrastructure, actual IAM permissions,
live Core markers and destination receipts before enabling this branch in a
customer environment.
