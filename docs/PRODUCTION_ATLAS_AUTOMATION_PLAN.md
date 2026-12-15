# Production Atlas rollout plan

**Status** — Implementation in progress. Endpoint identity publication and tenant filtering have passed the standalone Enterprise lab regression. Production rollout remains gated.

An analyst should be able to enter an IP and time window on first use. Atlas should investigate whatever evidence that analyst can see, prepare supported data in the background, and explain gaps. Connecting a trusted inventory is an independent feature. It lets the customer delegate future observer verification and renewal once.

## Who makes each decision

| Person | Decision | What happens automatically afterward |
| --- | --- | --- |
| Analyst | Select an IP and time window, then choose a network only if the address is ambiguous. | Atlas discovers visible matches, loads available evidence and shows coverage. |
| Platform administrator | During installation, grant the app access to approved inputs and outputs and set a scheduled search budget. | Atlas discovers supported sources within those bounds, prepares summaries and repairs recoverable gaps. |
| Inventory or network owner | Bind a trusted indexed feed to the assignments and scopes it may assert. Review a preview and enable the rule once. | Atlas verifies new observers, renews continuing assignments, applies explicit removals, and routes unresolved conflicts to that owner. |
| Protocol, service or alert owner | Delegate a protocol binding, a service relationship authority, or an alert scope and destination. | Atlas maintains that specific capability within the delegated limits. |

One customer may assign several of these responsibilities to the same person. Routine renewal, a newly discovered observer inside an approved rule, and recovery of an interrupted feed require zero human approvals. Escalate to a Splunk operator only when the remedy requires platform privileges.

## Release 1 — Endpoint lookup and data preparation

1. **Discover data within the installation grant.** Use index names as hints. Confirm supported sources using actual sourcetypes, required fields and recent evidence, including in customer-named indexes. Select only applicable builders for the active summary version. Track requested start, progress, last completed slice and coverage gaps per source. Show preparation status while independent results load. [Quick Start](../frontend/src/setup/QuickStart.tsx) and [source detection](../frontend/src/setup/sourceProbe.ts).
2. **Resolve the address before choosing a scope.** Use the caller's Splunk permissions for autocomplete, exact discovery, the chooser, Investigate and direct links. Combine identity intervals and conversation summaries overlapping the selected window. One visible scope opens directly. Multiple visible scopes get a chooser with network or cluster and last seen, where known. A conversation-only match opens with identity unavailable. Keep conflicting or successive identities distinct. Never imply uniqueness if a candidate search is capped or incomplete. Remove the requirement to read verified observer configuration before basic lookup. Retain source-specific verification for stronger attribution claims. [Investigation reader](../frontend/src/data/endpointInvestigation.ts).
3. **Fix tenant identity history end to end.** Project the lookup's `ip` into the snapshot's `address` field. Carry identity keys, validity intervals and observation times through the writer and reader. The upgraded writer and reader preserve successive identity keys for a reused address. Distinguish snapshot publication time from the period the identity describes. Rebuild from retained history where possible and mark older unavailable intervals explicitly. In tenant mode enforce Splunk search restrictions on all reads, including status and suggestions. Empty or denied searches must never fall back to shared administrator KV. [Snapshot writer](../splunk_app/splunk_adm/default/savedsearches.conf) and [tenant access model](operators/tenant-scoping.md).
4. **Give empty results a precise meaning.** An identity with a successful, complete and covered conversation search may show “No conversations observed in this window.” For stale, inaccessible, preparing, capped or failed evidence, keep the identity and show which visible part is incomplete. With no visible matches, disclose nothing about hidden scopes, counts or sources.
5. **Repair bounded history automatically.** Detect a first run that never started as well as gaps after successful runs. Reuse the qualified graph backfill for its supported slices. Qualify replay independently for each additional builder before scheduling it. Coalesce duplicate requests, skip completed work and respect retention, concurrency and the customer’s search budget. Show the earliest recoverable time when raw data has aged out. Opening a lookup must never launch an unrestricted raw-data search.

**Release gate.** Reproduce the reported lookup for `10.245.2.194` on December 12, 2026, from 12:16:31 to 1:16:31 p.m. America/New_York. Under a viewer authorized for `CV`, the exact lookup must open the overlapping `CV` identity and return zero matching conversation summary rows. Verify coverage separately before asserting the empty-state wording. The unrelated `cv-lab` mapping must have no effect. Repeat with a viewer lacking `CV` access and with a second *visible* scope containing the same IP. Exercise the real snapshot writer and viewer read path.

## Release 2 — Delegated verification and renewal

**Inventory interface.** Ship a documented, versioned indexed record format. The customer binds an approved input and its permitted producers to an authority, allowed scopes, assignment types, feed cadence and responsible owner. Each assignment needs a stable observer identifier qualified by its issuing system, routing scope, effective time bounds, evidence time, and a revision or event identifier for replay. Support explicit removal and document whether a feed provides complete snapshots or changes. Infer removal from absence only when the feed contract supplies a demonstrably complete authoritative snapshot with an effective time. Hostnames, private IPs and recent traffic alone cannot establish an assignment.

**Decision rules.** Preview and automatic mode must run the same evaluation. Preview reports concrete outcomes and reasons. Enabling the rule delegates future qualifying assignments. Customers without a feed may approve individual mappings for evidence that requires verification.

| Condition | Atlas action |
| --- | --- |
| One permitted assignment matches a stable observer and fresh telemetry | Verify within the intersection of the authority's effective interval and the rule's freshness limits. Record provenance. |
| The same evidence is replayed or later refreshed | Replay produces the same decision. Fresh evidence can extend the interval up to the rule’s limit. |
| The feed stalls or telemetry goes stale | Keep the last verified interval and stop extending it. Retry within budget and open one issue per affected feed or source. Clear the issue after validated recovery. |
| The authority removes or reassigns an observer | Close the preceding interval at the effective time. Evaluate a replacement independently. Keep an audit history of late or corrected records and flag affected historical evidence for reconciliation. |
| Assignments overlap or contradict an explicit manual decision | Hold the disputed observer and interval, preserve provenance and route one exception to its owner. Continue processing independent observers. |

**Protocol profiles.** A scope assignment establishes where an observer belongs. Each protocol profile also needs an authorized lens, scope, index, observer and qualified schema. Validate those conditions and freshness before renewing the profile. Requalify compatible schema changes automatically. Retain profile history so investigations spanning a rotation can use the applicable version on each side. [Protocol runner](../frontend/src/protocols/shared/runner.ts).

**Writer and migration.** Use one least-privileged writer per managed assignment with durable decisions and replay checkpoints. Recover from interrupted writes, concurrent runs, upgrades and search-head failover without duplicate intervals or lost decisions. Keep observation time, assignment effective time and decision time distinct. Reconstruct historical attribution from the evidence valid for that period. Correct derived data through an auditable revision. Preserve original evidence. Exercise preview against the CV fixture, reconcile discrepancies, and hand off the entire guarded CV bundle together, after confirming that every binding and profile has an equivalent managed consumer and rollback path. The deployed CV guard expects specific observers to stay `mapped`; running both writers against those rows would make renewal unreliable. Pausing automation must preserve evidence, decision history and read access. [CV renewal fixture](../tools/atlas_cv_renewal_plan.py).

**Release gate.** In installed Cloud and Enterprise environments, qualify the writer with its actual privileges. Provision, renew, interrupt, restore, rotate and reassign an observer without routine tickets. Test duplicate delivery, a partial snapshot, conflicting authorities, an expired manual mapping and failover during a write. Verify tenant isolation and historical results after each change. Enable automatic mode only for qualified platform configurations.

## Independent follow-on releases

- **Shared business-service ownership.** Extend the indexed format with separately delegated ownership and directed relationship records. Validate freshness, revisions, direction and conflicts. Use the existing import as an explicit draft and preview path. Publish approved data so two equally authorized analysts see the same relationships in fresh browsers. Keep ITSI exports under the existing review and delivery model. [CMDB reconciliation](operators/itsi-cmdb.md) and [business-service import](../frontend/src/businessServices/README.md).
- **Alerts that follow the active data.** Preview the exact scopes, environments, summary version and destination when an owner enables delivery. Validate evidence requirements when summary versions change and switch automatically when semantics are equivalent. If coverage is lost, surface one actionable issue. Widening scope or changing the delivery audience requires a new grant. Test a summary migration and confirm the production dependency alert evaluates only the selected environments. [Shipped alert definitions](../splunk_app/splunk_adm/default/savedsearches.conf).

## Production acceptance

Run a fresh-install journey with a nonstandard index, a tenant-restricted analyst and no inventory connection. Investigate during preparation, miss a scheduled run and repeat after recovery. Then connect inventory, enable a previewed rule, rotate a protocol profile and trigger failover during reconciliation. Verify each step through the analyst and owner interfaces.

Record time to first usable endpoint result, coverage lag, search budget consumption, routine operator actions, and exceptions per underlying incident. Healthy renewals and recoverable gaps must require zero operator actions. Capture installed evidence separately for Cloud and Enterprise, including cross-tenant denial, partial results, rollback and writer recovery. Record performance baselines from those runs before setting release thresholds.


## Implementation and rollout record

| Capability | Available in the working tree | Remaining release gate |
| --- | --- | --- |
| Endpoint investigation | Current published identity intervals, separate caller-scoped conversation reads, IP-first discovery, scope chooser and partial results. The standalone Enterprise tests publish real KV fixtures, check address reuse, query both summary contracts and revoke the viewer’s scope. | Repeat the Cloud UI test under restricted customer roles and verify stale and interrupted publications. |
| Preparation | Installation-scoped activation of supported saved searches, bounded source probes and durable completion records. The identity builder and snapshot publisher can be delegated together. | Qualify native scheduler recovery, budget consumption, historical slice repair, and per-source progress after a fresh install. |
| Conversation coverage | Empty investigations retain visible identities and identify incomplete conversation coverage. | Publish and verify receipts for the exact scope, contract, source set, and time slices. Qualified graph manifests apply only to the graph. |
| Indexed inventory | Server-selected authority and telemetry bindings drive an administrator preview, grouped exceptions and a scheduled, compare-and-swap decision journal. An installed test submits real indexed assignments to the authenticated preview and verifies the bound raw attestation. | Qualify a separate event-time attribution reader, explicit closures, renewal of protocol grants, long-lived history capacity, exception routing to feed owners and Cloud/cluster failover. The existing enrichment searches read current mappings. |
| Protocols, ownership and alerts | Compatible adjacent protocol profiles split bounded investigation windows. Live ownership readers can resolve a shared indexed snapshot. A native alert preview evaluates grant candidates. | Verify profile rotation with real telemetry, qualify shared relationship imports, and bind actual alert delivery to both continuous coverage and a revocable destination grant. |

For CV, keep the existing renewal process active while evaluating the new
journal in parallel. Before cutover, compare every observer and protocol profile
in the guarded bundle, exercise the event-time reader across a reassignment
and test restoration of the prior writer. Record the package digest, actual
permissions, installed platform and evidence from each acceptance run.

## Cisco Validated Cloud acceptance run, December 12, 2026

Splunk Cloud Victoria 10.8.0.2 installed Atlas 0.10.9 build `1797103714` on the Cisco Validated search head. The package SHA-256 was `261a17ad73078ec2afaae2b311449a6a11cfcc82a408f02925e59d4dcd152e9e`. AppInspect request `dbde7dc1-7468-4d1a-8970-95abed41a105` completed with six warnings, zero errors and zero failures. ACS reported the stack ready with no restart required.

The original identity lookup contained one overlapping record. The upgraded snapshot reader initially returned zero because its publisher was disabled. Enabling the hourly identity snapshot and dispatching it once made that interval searchable. With the scope field blank, an administrator entered the reported IP and the exact release-gate window. The installed Endpoints page selected CV, displayed identity history and reported incomplete conversation coverage. Independent Cloud searches returned one visible identity interval and zero matching conversation summaries. The history and ecosystem panels also rendered after the frontend bundle fixes.

This run exercised an existing installation with tenant isolation disabled. Fresh-install preparation, restricted-viewer authorization and automatic observer renewal still require qualification. The inventory preview reported that the stack has no verified authority grant.
