# AI Agent & MCP Protocols

On-demand protocol lens for MCP, A2A, and LLM API transport health plus
Instrumented vs Shadow AI egress. Searches stay idle until Investigate.

See [Agent Observability design](../AGENT_OBSERVABILITY_DESIGN.md) for the
allowlist, forbidden prompt fields, and fail-closed coverage rules. Setup
steps: [agent-observability](agent-observability.md).

## Sources

- `otel:traces` with `gen_ai.*` / `mcp.*` attributes
- `stream:http` / `stream:tcp` for LLM and MCP endpoints
- Cilium Hubble and firewall traffic for uninstrumented egress

Missing sources stay **Not covered**.

## Profile extra

- `sourceKind`: `auto` | `otel_traces` | `stream_http` | `hubble` | `firewall`
- `errorRateWarnPct`: 5xx/429 share that raises Attention
- `latencyWarnMs`: p95 transport latency that raises Attention

`auto` runs OTel traces plus Stream HTTP. Hubble and firewall stay
unbound: `sourceKind=hubble` and `sourceKind=firewall` report **Not
covered** until their field mappings are qualified, so Investigate never
silently searches the wrong index or non-existent fields.

## Shadow AI matrix

Rows are workloads (`service.name` or `k8s.pod.name`). Columns are AI
endpoints (`sni` / `server.address`). A cell is **Shadow AI** when wire
traffic exists and no matching `gen_ai.agent.name` span is present.

## Pivots

- Agents workspace when `gen_ai.agent.name` or `trace_id` is present
- Map / Device using exact service, cluster, namespace, and pod identity

## PseudoCo Live Validation

- **Observed (as `se_demo_readonly`, 2026-12-01):** `pages/protocol-agent_protocols.js`
  returns HTTP 200 on the installed app. Hub and Protocols views render
  without page errors. Live `otel:traces` has no `gen_ai.*` / `mcp.*`
  attributes and no LLM/MCP SNI on Stream/Hubble, so Investigate stays
  **None observed** / **Not covered** until those sources exist. See
  [AGENT_OBSERVABILITY.md](../validation/AGENT_OBSERVABILITY.md).
