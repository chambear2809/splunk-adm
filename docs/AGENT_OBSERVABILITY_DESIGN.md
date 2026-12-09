# Agent Dependency Mapping — data and UX contract

Status: implementation contract for Application Atlas Agents workspace and
the `agent_protocols` protocol lens (2026-12-01).

This document is the binding schema for Splunk Agent Observability, OpenTelemetry
GenAI/MCP spans, Cisco AI Defense attributes, and Atlas network/K8s correlation.
Implementation must stay fail-closed. Missing sources are **Not covered**, never
healthy empty.

## Surfaces

1. **Agents workspace** (`agents.xml`, optional `pages/agents.js`): fleet
   overview, 3-layer Agent-to-Silicon topology graph, session/trace waterfall,
   loop/drift detection, redundancy-aware what-if impact.
2. **`agent_protocols` lens** (`pages/protocol-agent_protocols.js`): MCP / A2A /
   LLM API wire health and Instrumented vs Shadow AI egress matrix. Follows
   [superpowers/specs/2026-11-27-protocol-lenses-ux.md](superpowers/specs/2026-11-27-protocol-lenses-ux.md).

## Identity joins

Exact identity only. Never join on display names.

- Service: `(service.name, deployment.environment.name, k8s.cluster.name, k8s.namespace.name)`
- Runtime: `k8s.pod.name` when present
- Session: `gen_ai.conversation.id`
- Trace: `trace_id`
- Tool call: `gen_ai.tool.call.id`

Routing scopes still isolate IP spaces. Scopes are not authorization partitions.

## Allowlisted OTel fields (`otel:traces`)

Runtime: `trace_id`, `span_id`, `parent_span_id`, `span_kind`, `service.name`,
`deployment.environment.name`, `k8s.cluster.name`, `k8s.namespace.name`,
`k8s.pod.name`, `duration_ms`, `status_code`, `error.type`.

GenAI: `gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.conversation.id`,
`gen_ai.provider.name` (fallback `gen_ai.system`), `gen_ai.request.model`,
`gen_ai.response.model`, `gen_ai.response.finish_reasons`, `gen_ai.tool.name`,
`gen_ai.tool.type`, `gen_ai.tool.call.id`, `gen_ai.usage.input_tokens`,
`gen_ai.usage.output_tokens`.

MCP and graph: `mcp.method.name`, `server.address`, `graph.node.id`,
`graph.node.parent_id`.

Cisco AI Defense: `gen_ai.security.event_id` (gateway), `gen_ai.system=aidefense`
(SDK).

### Merged MCP spans

When GenAI already created `execute_tool`, MCP instrumentation MAY add
`mcp.method.name` to that same span. Count one tool invocation. Separate CLIENT
MCP spans remain valid when no outer execute_tool span exists.

### Forbidden projections

Never select, table, or export: `gen_ai.input.messages`,
`gen_ai.output.messages`, `gen_ai.system_instructions`,
`gen_ai.tool.definitions`, `gen_ai.tool.call.arguments`,
`gen_ai.tool.call.result`, `gen_ai.retrieval.query.text`,
`gen_ai.retrieval.documents`, `cookie`, `authorization`, `src_user`, `_raw`.

## Splunk Agent Observability HEC bridge (`atlas:agent_obs`)

Schema: `application_atlas.agent_obs.v1`. Sourcetype: `atlas:agent_obs`.

Exporter: `tools/export_agent_obs.py` → `tools/capture_agent_obs.py` →
`tools/hec_delivery.py`.

- `POST /v2/projects/{project_id}/export_records` with `redact=true` and
  `export_computed_metrics_only=true`.
- Tokens only from `SPLUNK_AO_API_KEY` / `SPLUNK_AO_O11Y_TOKEN`.
- Verified HTTPS, refuse redirects, `O_NOFOLLOW` + `0600` + `nlink==1` + size
  caps, duplicate JSON keys rejected, atomic files, `export_completion` row.

Indexed metric rows carry evaluator scores, guardrail verdicts, token/cost
aggregates, and redacted metadata only. Prompt text is never indexed.

Fail closed unless `adm_agent_obs_schema_qualified=1` and a verified
`adm_observer_scope` row exists:

- `observer_kind=agent_obs_export`
- `ao_project_id`, `organization_id` (AO org), `scope`, `cluster`
- `mapping_status=verified`
- optional HTTPS `agent_obs_origin` without path, query, fragment, or userinfo

Multiple conflicting authorities for one scope/cluster fail closed.

## Caps and windows

- Zero searches on Agents or `agent_protocols` page load.
- Trace drill-in: `<=256` spans (`MAX_INPUT_ROWS`).
- Topology: `<=100` ranked nodes; truncated graphs show **Unknown**, not empty.
- Event windows: 15m / 30m / 60m. Optional 5-minute summaries for 24h / 7d.

## Status vocabulary

OK, Attention, Not covered, None observed, Unknown. Always icon + label +
colour. Not covered never looks like None observed.

## RBAC

`views/agents` and `collections/adm_agent_profiles` read:
`adm_viewer`, `adm_investigate`, `admin`, `sc_admin`. Write: `admin`,
`sc_admin`. `export = none`. Never `*`.

## Agent dependencies on Map

An incident responder investigating a controller lookup needs to answer three questions. Which agent called which tool? Which workload made the request, and what did the caller observe? Which network observation points can corroborate that connection? Put the agent on Map as a selectable node. Keep the selected trace and time window visible when the operator moves between the map, node inspector and span waterfall.

### Evidence the map can support

| Relationship | Evidence | Interpretation |
| --- | --- | --- |
| Agent invoked tool | Agent identity and named tool on an execute-tool span | One observed invocation. A merged MCP method describes the protocol used by the same call. |
| Agent ran on workload | Kubernetes resource identity on that span | Workload placement. A host-network source IP can be shared by many pods. |
| Tool contacted endpoint | Peer address on the tool span, with socket and response status when recorded | Client-reported destination and outcome. Duration belongs to the span. |
| Exporter observed traffic | Source-timed flow, protocol and both socket endpoints, scoped to the workload and event interval | Independent evidence of a connection. Several exporters can observe the same traffic. |
| Device named in a lookup result | APIC inventory returned by the operation | The object being queried can be a different device from the one that observed traffic. |

Splunk APM links trace-flow selections to spans and identifies inferred services separately. Atlas can apply that interaction at the agent level. Select the agent to see its actions, then select the action for its timing, peer and provenance. Multiplexing and connection reuse mean that flow counts cannot stand in for call counts. [Splunk trace flow map](https://help.splunk.com/en/splunk-observability-cloud/monitor-application-performance/manage-services-spans-and-traces-in-splunk-apm/view-and-filter-for-spans-within-a-trace) and [inferred services](https://help.splunk.com/en/splunk-observability-cloud/monitor-application-performance/manage-services-spans-and-traces-in-splunk-apm/inferred-services-in-splunk-apm).

Trace and parent span IDs establish application causality where propagation succeeds. Use the trace ID together with the span ID when looking up parents. A missing parent leaves a gap. Pin and test the collector's semantic-convention mapping, including nested and flat attributes. Preserve the named tool when the generic protocol method is also present. [W3C Trace Context](https://www.w3.org/TR/trace-context/) and [Splunk AI monitoring concepts](https://help.splunk.com/en/splunk-observability-cloud/observability-for-ai/splunk-ai-agent-monitoring/key-concepts-in-ai-agent-monitoring).

Flow records describe traffic at an observation point over an interval. Show direction from the actual record and attach each exporter independently. Export order cannot establish hop order. NAT, overlapping address space, clock skew, duplicate records and concurrent requests over a pooled socket all limit attribution. Require additional evidence for each translation, routing-domain join or per-request assignment. Hubble can supply pod-side observations where deployed. Its default visibility is node-local. [IPFIX protocol](https://datatracker.ietf.org/doc/html/rfc7011) and [Cilium Hubble](https://docs.cilium.io/en/stable/observability/hubble/).

### Production acceptance

| Area | Acceptance exercise | Release evidence |
| --- | --- | --- |
| Identity and isolation | Replay identical agent names, pod names, span IDs and private IPs from two clusters and routing domains. Reuse a pod name after recreation. | Zero cross-domain edges. Ambiguous identities remain visibly unresolved. |
| Incomplete coverage | Remove a parent, sample out one operation, deny the flow index, expire a mapping and exceed the result cap. | The operator can distinguish missing access, partial coverage, no matching records and an observed failure. |
| Correlation accuracy | Replay the known lookup beside unrelated HTTPS traffic, a reused connection, a reverse flow and duplicate export. | One observed invocation. A matching exporter has independent provenance. Conflicting or ambiguous evidence cannot establish a physical route. |
| Viewer permissions and privacy | Run as index-limited and unrestricted viewers. Inspect search fields, CSV, inspector and shareable URLs. | Viewer permissions apply to every search. Prompts, tool arguments and results, credentials and authorization headers stay out of map payloads. |
| Load and usability | Exercise representative fleet sizes and concurrent investigations on the target search head. Record p50/p95 time to usable graph, search duration, scanned events, concurrency and truncation. Exercise keyboard selection, long labels and narrow viewports. | Agreed latency and search-budget targets at expected concurrency; bounded, cancellable searches; visible partial-result state; usable node labels. |
| Operations | Run the read-only lookup from the regular deployment through its usual CNI, rotate the service credential, interrupt the collector, recover it and repeat. Rehearse upgrade and rollback on a representative stack. | A repeatable operator-owned check with a named owner, known-good package and evidence that spans resume without duplicate invocations. |

Sampling changes how much traffic can be represented. Document the sampler and exporter coverage alongside fleet-level counts. Restrict telemetry at collection and projection, because sensitive data can enter an observability backend before a UI renders it. [OpenTelemetry sampling](https://opentelemetry.io/docs/concepts/sampling/) and [handling sensitive data](https://opentelemetry.io/docs/security/handling-sensitive-data/).

The December 7 Cisco Validated exercise established a successful client-side lookup and matching raw flow observations from two exporters. It used a temporary host-network pod. The scoped path search returned no rows and the exporter mapping readback lacked historical validity bounds. These are separate acceptance results. A [subsequent regular-pod run](../README.md#cisco-validated-agent-dependency-mapping-december-8-2026) verified managed egress and bounded path observations. Viewer-role behavior, historical scope attribution, sustained load and operational recovery remain open.

### Pilot decision and measures

Use the read-only APIC lookup as the first acceptance scenario. Ask a platform operator to start on Map, find NetClaw, identify the tool and controller, and identify which source observed the response status. Ask a network operator to find the matching exporter records and explain whether the data establishes hop order. Record task completion, time to the right evidence and any mistaken attribution. An operator who reads the inventory result as a switch traversal has found a defect in the presentation.

The next scenario should use two different tools on the same controller and two deployments with the same agent name. It exercises identity isolation and whether operators can tell which dependency failed. Test a deliberately denied read using a test identity with a known policy and a retained client error span. Keep that exercise within the validated environment. A failure observed by the caller can originate from authorization, reachability or a tool error; only attribute a cause when its evidence is available.

Track precision and coverage separately. For a labeled set of transactions, divide correct displayed relationships by all displayed relationships for precision. Divide expected relationships that were displayed by all labeled expected relationships for coverage. Report both by edge type, including the number of ambiguous observations that Atlas suppressed. A higher count of edges alone gives no indication that the map improved. For deployment, separate success of the synthetic read check, collector delivery lag, time to render, search concurrency and failed enrichment searches so an empty graph has a diagnosable cause.
