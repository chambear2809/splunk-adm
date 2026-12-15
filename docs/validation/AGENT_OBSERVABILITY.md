# Agent Observability live validation

Checkpoint: **2026-12-01 15:38 UTC**. Application Atlas `0.10.0` build
`1796139399` (SHA-256
`89859fbdb9364543087496a864178f70b65c8c54d2e5b6cd788886a3b19c5b5b`, commit
`0a40502`) was installed on PseudoCo as an in-place `splunk_adm` update
(upgraded from `1796106795`). Existing lab inputs, indexes, tokens, and
apps were not changed. A remote rollback tarball was staged before
install and was not applied.

Private operator evidence is retained under
`~/.config/splunk-adm/environments/validation/protocol-lenses/deploy-agent-obs.json`.
Credentials, tokens, and raw captures are excluded from Git.

## What was verified

- **App install:** HTTP 200, version `0.10.0`, disabled `false`. Previous
  build `1796106795` remains available as a rollback archive.
- **REST objects:** `views/agents` and collection `adm_agent_profiles`
  return HTTP 200. Macro `adm_agent_obs_schema_qualified` is `0`. Macro
  `adm_index_agent_obs` is `index=unconfigured_optional`.
- **Fail-closed coverage:** Agent Observability stays **Not covered**
  until an administrator qualifies the redacted HEC schema. This is the
  intended live state on PseudoCo.
- **Existing OTel traffic:** `index=otel_traces sourcetype="otel:traces"`
  still returns `137454` events in 24h. No ingest path was disrupted.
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

## Cisco Validated Map replay

On December 7, 2026 (Eastern), an authenticated browser opened the deployed Map route in agent mode, ran an exact historical trace investigation, selected the ACI lookup tool and verified the HTTP outcome and matching-flow drilldown. Atlas 0.10.0 build 1796703826 was enabled on the target search head. Splunk Web required a static cache refresh before the browser served matching bundles.

The graph contained one agent, one named tool, one Kubernetes runtime and one controller listener. The client span reported HTTP 200 in 67 ms. An independent replay of the flow drilldown returned three directional groups across two exporters. The vSphere exporter recorded both directions and the ACI exporter recorded the outbound direction. The scoped path reader returned zero rows. The validation establishes client-observed dependencies and exporter observations; it leaves physical hop order unresolved.

The release archive check, lint, 2,835 frontend unit tests and six agent browser tests passed. Hosted private-app vetting reported zero failures, errors or manual checks and six warning categories previously present in the validated archive. The viewer-role matrix, steady-state pod networking, production load and recovery exercises remain open in the [production acceptance criteria](../AGENT_OBSERVABILITY_DESIGN.md#production-acceptance).

On December 8, 2026 (Eastern), a fresh lookup from the regular NetClaw deployment appeared in the deployed **Map → Agent dependencies** view. Trace `434fedcf97e64d52cf22ac738b5dea01` showed BridgeIT `gpt-5-nano` selecting `aci_query_class`, the runtime pod, and the APIC HTTPS listener. The client span at 04:26:57 UTC on December 9 recorded HTTP 200 in 101 ms. The inventory result identified leaf101. This check verified agent and tool telemetry. The earlier [Network Trace validation](../../README.md#cisco-validated-agent-dependency-mapping-december-8-2026) documents the separate forwarding evidence for its own connection.

### Additional Cisco Validated scenarios

| Scenario | Available evidence or prerequisite | Acceptance check |
| --- | --- | --- |
| Map the vSphere uplink to the ACI fabric | A two-hour Cloud search on December 9 UTC returned all five ACI classes: 192 `hvsAdj`, 768 `compHpNic`, 672 `compVNic`, 192 `isisAdjEp` and 528 `coopEpRec` events. | For the ESXi host running the tested pod's VM, resolve a vmnic and its LLDP/CDP neighbor against the same observation window. Show missing links as gaps. IS-IS adjacency identifies possible spine neighbors and cannot establish the selected per-flow spine. [Source fields](../operators/ACI_VMM_ADJACENCY_CLASSES.md) |
| Keep same-name agents separate after pod replacement | Requires two scoped test workloads with the same agent name, fresh ownership snapshots and a controlled pod replacement. | Each lookup resolves to the correct namespace and pod UID. A call in an ownership gap stays unresolved. |
| Distinguish an APIC authorization denial from a transport failure | Requires a dedicated test identity with a known denied read operation and APIC audit or response evidence. | The trace retains the model selection and tool failure. Traffic can still reach the APIC listener. Atlas attributes the denial only when the response establishes it. |

## December 14, 2026 — Cisco Validated without NAT collection

The regular NetClaw deployment used the read-only inventory tool on December 14 at 11:06:10 p.m. Eastern (December 15 at 04:06:10 UTC). Splunk Cloud was running Atlas **0.10.9 build 1797103714**. The 0.10.11 candidate was tested locally. Its upload was deferred during the Splunkbase incident.

| Evidence | What the run established |
| --- | --- |
| Agent | Cloud indexed two spans for the same trace, `select_tool gpt-5-nano` and `execute_tool aci_query_class`. The inventory query returned a leaf. Its name identifies an inventory object, not a forwarding hop. |
| Network | The map displayed five forward and three reverse Hubble records over 91 ms. The node's Hubble observer independently showed the TCP handshake and reply on pod port 50986 and APIC port 443. |
| NetFlow | Nine records from two exporters matched the node and APIC addresses and ports. The records are independent observations and may describe the same traffic. |
| Correlation limit | NAT collection was intentionally disabled. Atlas showed a partial path with three gaps. The matching port and time alone cannot establish the translation, ESXi uplink, ACI leaf or spine used by the pod. |

For a repeat run, select the tool span, open the Network map for its time window, and compare both traffic directions with the exporter observations. Keep the translation unconfirmed unless an authoritative source records it.

### Protocol cross-check on the installed build

The CV Protocols hub had seven configured lenses out of 22. **Check all** ran
over the installed hub’s default trailing 15 minutes. The hub ignored the shorter
window in the link. The 0.10.11 candidate corrects that behavior. These checks describe
the scope as a whole. They do not establish a cause for the NetClaw exchange.

| Lens | Installed Atlas result |
| --- | --- |
| Interface & Link Health | Attention on 117 of 136 interfaces, including an administratively up interface with an operationally down link. |
| QoS/DSCP & ICMP | The 142-flow sample was capped. DSCP markings were consistent in the sample. ICMP and fabric drops lacked coverage. |
| Blocked Traffic & Drops | One of two blocked flows had ACI attribution. |
| HTTP & DB Transactions | Four of eight services needed attention. One TeaStore service showed HTTP 5xx responses. |
| State-Change Timeline | 33 changes clustered on one device. |
| Endpoint Mobility & ARP | All 12 observed endpoints were steady. ARP spikes and port flaps lacked coverage. |
| TCP Health & TLS | NetFlow showed at least 48 pairs. The source could not establish TCP RTT or TLS posture. |

The AI Agent & MCP Protocols lens had no configured profile. The two NetClaw
spans were verified separately in Splunk Search. Fifteen lenses still need
live source qualification for this scope.
