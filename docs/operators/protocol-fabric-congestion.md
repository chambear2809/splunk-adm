# Operator Guide: Fabric Congestion & PFC/ECN (`fabric_congestion`)

Status: **Staged** (Arista LANZ `1918` path is **Unqualified**)

The **Fabric Congestion & PFC/ECN** lens monitors lossless fabric congestion, Priority Flow Control (PFC) pause storms, ECN markings, Fibre Channel buffer-to-buffer credit starvation (B2B-zero / `txWait`), and queue drops across strictly isolated data-center domains.

## 1. Domain Isolation

The lens never cross-joins sourcetypes across fabric domains. Each domain runs as its own bounded Splunk search and preserves its native `sourceKind`, fabric, switch, and subsystem identity:

| Domain (`sourceKind`)               | Sourcetype(s)                                                                                             | Primary Signals                                                                 | Qualification                                             |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | --------------------------------------------------------- |
| **ND Congestion** (`nd_congestion`) | `cisco:dc:nd:congestion`                                                                                  | `counterName`, `event_value`, `congestionScore`, PFC/ECN/pause/drop counters    | Grounded in `cisco-dc-networking_2010`                    |
| **ND Assurance** (`nd_anomalies`)   | `cisco:dc:nd:anomalies`, `cisco:dc:nd:advisories`                                                         | `anomalyScore`, `advisoryStr`/`anomalyStr`, `severity`, `nodeNames{}`           | Grounded in `cisco-dc-networking_2010`                    |
| **MSO / NDO** (`mso`)               | `cisco:dc:nd:mso`                                                                                         | `health_score`, `faults_count{}`, `faults_message{}`, `site`                    | Grounded in `cisco-dc-networking_2010`                    |
| **Hyperfabric** (`hyperfabric`)     | `cisco:dc:hyperfabric:inventory`, `cisco:dc:hyperfabric:performance`, `cisco:dc:hyperfabric:notification` | `fabric_name`, `node_name`, `vendor.*` counters, webhook `severity`/`signature` | `vendor.*` PFC/ECN subkeys pending live feed verification |
| **MDS SAN** (`mds`)                 | `cisco:dc:mds:congestion`, `cisco:dc:mds:san_analytics`, `cisco:dc:mds:alarm`, `cisco:dc:mds:performance` | `vsan`, `vendor.txWait` (B2B-zero), `vendor.creditLoss`, `resource_type`        | Grounded in `cisco-dc-networking_2010`                    |
| **Arista LANZ** (`arista_lanz`)     | `arista:lanz`, `arista:eos:lanz`, `arista:telemetry:lanz` (or custom `extra.sourcetype`)                  | `lanz_queue`, `lanz_latency`, `queue_drops`, `pfc_count`, `ecn_count`           | **Unqualified** — Splunkbase `1918` archive not extracted |

## 2. Profile Configuration (`adm_protocol_profiles`)

Configure isolated profiles per scope in `adm_protocol_profiles` (use `sourceKind` to lock a profile to one domain, or `"auto"` to dispatch parallel isolated searches per domain without cross-joining):

```json
{
  "version": 1,
  "profiles": [
    {
      "id": "fabric-congestion-nd-dc1",
      "source": "protocol_fabric_congestion",
      "lens": "fabric_congestion",
      "scope": "prod:dc1",
      "index": "cisco_dc",
      "observer": "nd-dc1",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "nd_congestion",
        "pfcWarnCount": 1,
        "ecnWarnCount": 1
      }
    },
    {
      "id": "fabric-congestion-mds-san",
      "source": "protocol_fabric_congestion",
      "lens": "fabric_congestion",
      "scope": "prod:san",
      "index": "cisco_mds",
      "observer": "mds-san-a",
      "validFrom": 1700000000,
      "validUntil": 1900000000,
      "extra": {
        "sourceKind": "mds",
        "b2bZeroWarnCount": 1
      }
    }
  ]
}
```

### Supported `extra` Keys (`validateFabricCongestionExtra`)

- `sourceKind`: `"auto" | "nd_congestion" | "nd_anomalies" | "mso" | "hyperfabric" | "mds" | "arista_lanz"` (default `"auto"`).
- `sourcetype`: optional explicit sourcetype override (1–80 chars, `[A-Za-z0-9:._-]`); requires an explicit non-`"auto"` `sourceKind`.
- `pfcWarnCount`: integer `1..1000000` (default `1`).
- `ecnWarnCount`: integer `1..1000000` (default `1`).
- `b2bZeroWarnCount`: integer `1..1000000` (default `1`).

## 3. Coverage & Missing Telemetry Semantics

- Subsystems that do not report congestion counters (for example, `cisco:dc:hyperfabric:inventory`, `cisco:dc:nd:mso`, or `arista_lanz` events without `lanz_queue`/`lanz_latency`/`queue_drops`) render **`Not covered`** rather than synthetic `0`.
- Counter samples missing an interface or queue identity skip window-delta computation and report **`Unknown`** rather than merging distinct entities into false counter resets or deltas.
- `blocked`, `unavailable`, or `capped` zero-row investigations return `unknown` coverage and never report `none_observed`.
- **Arista LANZ (`1918`)** remains **unqualified** until the Splunkbase `1918` archive (`Arista Networks Telemetry For Splunk`) is downloaded, extracted under `research/extracted/`, and verified against a live EOS LANZ feed.
