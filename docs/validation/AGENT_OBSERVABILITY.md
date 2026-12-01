# Agent Observability live validation

Checkpoint: **2026-12-01 06:35 UTC**. Application Atlas `0.10.0` build
`1796106795` (SHA-256
`2f474c736f55fd31ddc6d16bdf1ff3a647b6b17f067ac0b1520fed9f5016121c`) was
installed on PseudoCo as an in-place `splunk_adm` update. Existing lab
inputs, indexes, tokens, and apps were not changed. A remote rollback
tarball was staged before install and was not applied.

Private operator evidence is retained under
`~/.config/splunk-adm/environments/validation/protocol-lenses/deploy-agent-obs.json`.
Credentials, tokens, and raw captures are excluded from Git.

## What was verified

- **App install:** HTTP 200, version `0.10.0`, disabled `false`. Previous
  build `1795843223` remains available as a rollback archive.
- **REST objects:** `views/agents` and collection `adm_agent_profiles`
  return HTTP 200. Macro `adm_agent_obs_schema_qualified` is `0`. Macro
  `adm_index_agent_obs` is `index=unconfigured_optional`.
- **Fail-closed coverage:** Agent Observability stays **Not covered**
  until an administrator qualifies the redacted HEC schema. This is the
  intended live state on PseudoCo.
- **Existing OTel traffic:** `index=otel_traces sourcetype="otel:traces"`
  still returns `93859` events in 24h. No ingest path was disrupted.
- **GenAI / MCP spans:** `0` events with `gen_ai.agent.name` or
  `mcp.method.name` in 24h. TeaStore HTTP/MySQL traces continue; agent
  semantic conventions are not present on this collector.
- **`atlas:agent_obs`:** no indexed HEC bridge events. The AO export
  path is not configured here.
- **Shadow AI SNI:** no `api.openai.com` / `api.anthropic.com` /
  `api.groq.com` hits in Stream or Hubble in 24h.
- **Presenter RBAC (`se_demo_readonly`):** HTTP 200 for
  `pages/agents.js`, `pages/protocol-agent_protocols.js`,
  `pages/protocol-ai_fabric.js`, and Atlas views `agents`, `protocols`,
  `map`, and `help`. Role is viewer-only (not admin). Zero page errors.

## Honest coverage

| Surface | Live PseudoCo |
| --- | --- |
| Agents workspace (fail-closed Not covered) | verified |
| `agent_protocols` lens bundle + hub card | verified |
| Live `gen_ai.*` / `mcp.*` spans | none observed |
| `atlas:agent_obs` HEC bridge | not configured |
| Instrumented vs Shadow AI matrix | none observed |
| K8s/network Map identity | existing TeaStore traces remain; no agent identity to join |

Qualify a redacted AO project and dual-export `gen_ai.*` / `mcp.*` spans
before claiming live Agent Dependency Mapping on this environment. Until
then the UI must stay **Not covered** / **None observed**, never empty
success.
