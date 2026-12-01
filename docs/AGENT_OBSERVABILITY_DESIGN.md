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
