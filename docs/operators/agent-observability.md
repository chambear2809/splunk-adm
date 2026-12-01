# Qualify Splunk Agent Observability

Optional path. Keep `agent_obs` unselected until the AO project, redacted
export schema, and one known agent have been qualified.

See [AGENT_OBSERVABILITY_DESIGN.md](../AGENT_OBSERVABILITY_DESIGN.md).

## Prerequisites

1. Dual-export OTel `gen_ai.*` spans to Splunk Platform (`otel:traces`) and
   Splunk Agent Observability. Never send prompt content by default.
2. Server-side exporter `tools/export_agent_obs.py` with
   `SPLUNK_AO_API_KEY` / `SPLUNK_AO_O11Y_TOKEN` from a secret manager.
3. Dedicated HEC token and index. Sourcetype `atlas:agent_obs`.
4. Verified `adm_observer_scope` row: `observer_kind=agent_obs_export`,
   `ao_project_id`, `organization_id`, `mapping_status=verified`.
5. Set `adm_index_agent_obs` and enable `adm_agent_obs_schema_qualified`
   only after readback.

## Privacy

Never index `gen_ai.input.messages`, `gen_ai.output.messages`,
`gen_ai.system_instructions`, or tool arguments/results. Export with
`redact=true` and `export_computed_metrics_only=true`.

## Dual-export collector

Point the Splunk Distribution of the OpenTelemetry Collector at both Splunk
Platform HEC (`otel:traces`) and Splunk Agent Observability. Keep the
`SplunkAOSpanProcessor` on the application runtime. Cisco AI Defense should
emit `gen_ai.security.event_id` (gateway) or `gen_ai.system=aidefense` (SDK).

## HEC bridge

```
export SPLUNK_AO_API_KEY from a secret manager
python3 tools/export_agent_obs.py --observer ao-prod --organization-id org \
  --ao-project-id prj --scope prod-east --cluster eks-prod-east \
  --environment production --api-origin https://api.example \
  --start 2026-12-01T00:00:00Z --end 2026-12-01T00:05:00Z \
  --output /var/atlas/agent-obs/capture.ndjson
python3 tools/capture_agent_obs.py --config /etc/atlas/agent-obs.json \
  --state-dir /var/atlas/agent-obs/state
python3 tools/hec_delivery.py
```

Capture state and the HEC spool must stay outside git checkouts. Tokens never
appear in files, argv logs, or Atlas UI.

## Qualification checklist

1. `adm_observer_scope` row is `verified` with `observer_kind=agent_obs_export`.
2. HEC readback of `atlas:agent_obs` includes `export_completion`.
3. `adm_index_agent_obs` points at the dedicated index.
4. Enable `adm_agent_obs_schema_qualified=1` only after the identity join
   `(service.name, environment, cluster, namespace)` matches OTel spans.
5. Confirm Agents and `agent_protocols` stay **Not covered** when the gate is `0`.

## PseudoCo Live Validation

- **Observed (as `se_demo_readonly`, 2026-12-01):** Atlas `0.10.0` build
  `1796106795` serves `views/agents` and `pages/agents.js`. Macros stay
  fail-closed (`adm_agent_obs_schema_qualified=0`,
  `adm_index_agent_obs=index=unconfigured_optional`). Live
  `index=otel_traces` still holds TeaStore `otel:traces` (`93859` / 24h)
  with **zero** `gen_ai.agent.name` / `mcp.method.name` spans and no
  `atlas:agent_obs` HEC events. Agents therefore remains **Not covered**
  until a redacted AO export is qualified. See
  [AGENT_OBSERVABILITY.md](../validation/AGENT_OBSERVABILITY.md).
