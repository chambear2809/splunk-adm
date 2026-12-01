# Operator Guide: AI Fabric & RDMA (`ai_fabric`)

> **Maturity & Qualification Status: UNQUALIFIED / lab-verified (not live-verified).**
> Cisco Hyperfabric nested `vendor.*` PFC watchdog / FEC keys, NX-OS PFC watchdog syslog mnemonics, GPU NIC RDMA Prometheus, NVIDIA UFM, SONiC/OpenConfig gNMI, and Cisco Streaming MDT (`yang_grpc`) remain **unverified against a live feed**. Schema flags in `frontend/src/protocols/lenses/ai_fabric/validate.ts` stay `false` until Splunk readback.

The **AI Fabric & RDMA** lens monitors RoCEv2/RDMA retransmits, PFC **watchdog** (queue-shut, not routine pause counts), uncorrected FEC, rail/plane skew, and InfiniBand/UFM credit waits. Routine lossless PFC/ECN queue congestion stays on [Fabric Congestion](protocol-fabric-congestion.md). Transceiver DOM stays on [Optics Hardware](protocol-optics-hardware.md).

## 1. Supported Data Sources

| `sourceKind`      | Telemetry Path                                                                                                                                                                            | Target Index                             | Coverage & Caveats                                                               |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------------- |
| `cisco_ai_fabric` | Hyperfabric TA (`cisco:dc:hyperfabric:performance` / `notification`) + SC4S QOS syslog (`cisco:ios`, `cisco:dc:nexus9k:syslog`). Optional `yang_grpc` metrics when the YANG flag is true. | `profile.index`                          | Events: TA-grounded, live unverified. `yang_grpc` is **Alpha / fail-closed**.    |
| `gpu_nic_rdma`    | OTel Prometheus scrape of `rdma_*` / InfiniBand `hw_counters`                                                                                                                             | `profile.index` (typically `netmetrics`) | **Unqualified.** Opt-in only; never dispatched from `auto`.                      |
| `nvidia_ufm`      | OTel Prometheus scrape of UFM Telemetry (`PortXmitWaitExtended`, VL15, symbol errors)                                                                                                     | `profile.index`                          | **Unqualified.** Exporter is last-sample-only; Splunk stores history.            |
| `sonic_gnmi`      | OTel `gnmi` / `gnmireverse` OpenConfig QoS/FEC                                                                                                                                            | `profile.index`                          | **Unqualified.** SONiC `PFC_WD_QUEUE_STATS_*` is not a standard OpenConfig path. |
| `third_party_ai`  | Arista EOS / Juniper QFX OpenConfig gNMI (same metric names as SONiC)                                                                                                                     | `profile.index`                          | **Unqualified.** Opt-in only.                                                    |
| `auto` (default)  | Cisco Hyperfabric + QOS syslog only                                                                                                                                                       | `profile.index`                          | Isolated event searches. Opt-in OTel kinds stay **Not covered**.                 |

Opt-in `| mstats` kinds enable **24h (`1d`) and 7d (`7d`)** window presets (`p_wmode=metrics`) when every active profile for the scope is metrics-only.

## 2. Hardened `splunk-otel-collector` Configuration

Always enforce mTLS/TLS, source CIDR `allowed_clients`, and `rate_limiting` on streaming receivers so unauthenticated hosts cannot inject spoofed fabric metrics or exhaust collector memory. Never set `tls.insecure` or `insecure_skip_verify` outside an isolated lab.

```yaml
receivers:
  yang_grpc:
    endpoint: 0.0.0.0:57500
    tls:
      cert_file: /etc/otelcol/certs/collector.crt
      key_file: /etc/otelcol/certs/collector.key
      client_ca_file: /etc/otelcol/certs/router-ca.crt
      min_version: "1.2"
    allowed_clients:
      - 10.255.0.0/16 # AI POD / spine loopback management subnet only
    rate_limiting:
      max_streams_per_client: 16
      max_messages_per_second: 5000
      max_bytes_per_second: 10485760
  gnmi:
    endpoint: 0.0.0.0:9339
    tls:
      cert_file: /etc/otelcol/certs/collector.crt
      key_file: /etc/otelcol/certs/collector.key
      client_ca_file: /etc/otelcol/certs/switch-ca.crt
      min_version: "1.2"
  prometheus/ai_fabric:
    config:
      scrape_configs:
        - job_name: rdma_exporter
          scrape_interval: 15s
          static_configs:
            - targets: ["gpu-n01.example:9877"]
        - job_name: ufm_telemetry
          scrape_interval: 30s
          static_configs:
            - targets: ["ufm.example:9000"]

processors:
  memory_limiter:
    check_interval: 2s
    limit_mib: 1024
    spike_limit_mib: 256
  batch:
    timeout: 5s
    send_batch_size: 1024

exporters:
  splunk_hec/metrics:
    token: "${env:SPLUNK_HEC_TOKEN}"
    endpoint: "https://splunk-hec.example:8088/services/collector"
    index: "netmetrics"
    source: "otel:ai_fabric"
    sourcetype: "otel:metrics"
    tls:
      ca_file: /etc/otelcol/certs/splunk-ca.crt
      insecure_skip_verify: false

service:
  pipelines:
    metrics/ai_fabric:
      receivers: [yang_grpc, gnmi, prometheus/ai_fabric]
      processors: [memory_limiter, batch]
      exporters: [splunk_hec/metrics]
```

> **Credential safety:** Supply `SPLUNK_HEC_TOKEN` via environment secret or Kubernetes Secret mount; never commit tokens, private keys, or device credentials in collector YAML or Splunk profiles.

## 3. Profile Configuration (`adm_protocol_profiles`)

```json
{
  "id": "ai-fabric-dc1",
  "source": "protocol_ai_fabric",
  "lens": "ai_fabric",
  "scope": "prod:dc1",
  "index": "cisco_dc",
  "observer": "hf-collector-01",
  "validFrom": 1700000000,
  "validUntil": 1900000000,
  "extra": {
    "sourceKind": "cisco_ai_fabric",
    "rdmaRetransmitWarnCount": 1,
    "pfcWatchdogWarnCount": 1,
    "fecUncorrectedWarnCount": 1,
    "railSkewWarnPct": 20
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key                       | Type                                                                                                | Default  | Allowed Range                                                      |
| ------------------------- | --------------------------------------------------------------------------------------------------- | -------- | ------------------------------------------------------------------ |
| `sourceKind`              | `"auto" \| "cisco_ai_fabric" \| "gpu_nic_rdma" \| "nvidia_ufm" \| "sonic_gnmi" \| "third_party_ai"` | `"auto"` | Exact enum only                                                    |
| `sourcetype`              | string                                                                                              | unset    | 1–80 chars `[A-Za-z0-9:._-]`; requires a non-`"auto"` `sourceKind` |
| `rdmaRetransmitWarnCount` | integer (pkts)                                                                                      | `1`      | `[1, 1000000]`                                                     |
| `pfcWatchdogWarnCount`    | integer (events)                                                                                    | `1`      | `[1, 1000000]`                                                     |
| `fecUncorrectedWarnCount` | integer (codewords)                                                                                 | `1`      | `[1, 1000000]`                                                     |
| `railSkewWarnPct`         | integer (%)                                                                                         | `20`     | `[1, 100]`                                                         |

## 4. Honest Coverage & Privacy Boundaries

- **Absent RDMA / UFM / gNMI / YANG telemetry:** Returns **Not covered** (`not_covered`), never synthetic `0` and never `none_observed`.
- **Blocked / unavailable index:** Returns **Unknown** (`unknown`), never `none_observed`.
- **Capped zero-row search:** Returns **Unknown**, never `none_observed`.
- **KPI contract:** Four tiles, one metric each — RDMA Retransmits (`pkts`), PFC Watchdogs (`events`), Uncorrected FEC (`codewords`), Rail Skew (`%`).
- **Privacy:** Never selects `_raw`, `src_user`, `dest_user`, cookies, SQL, SNMP communities, or credentials; every `| table` field and `| mstats` alias/dimension is pre-checked against `LENS_FIELD_ALLOWLISTS.ai_fabric`.
- **Isolation:** Hyperfabric, syslog, RDMA, UFM, and OpenConfig searches never `join` / `append` / `union` / `multisearch`.

## 5. Verification Checklist

1. Confirm Hyperfabric or QOS syslog in the profile index:
   ```spl
   search index=cisco_dc (sourcetype="cisco:dc:hyperfabric:performance" OR sourcetype="cisco:ios" (QOS OR PFCWD)) | head 10
   ```
2. Confirm opt-in metrics are **absent** until a live collector exists (honest **Not covered**):
   ```spl
   | mcatalog values(metric_name) WHERE index=netmetrics AND (metric_name=rdma_* OR metric_name=PortXmitWait* OR metric_name="openconfig.qos.interfaces.queue.dropped-pkts")
   ```
3. Open **Application Atlas → Protocols → AI Fabric & RDMA**. Zero searches run until **Investigate**.
4. Click any row to verify the Detail Drawer lists Status first, native details, and a literal Splunk drilldown link.

## 6. PseudoCo Live Validation

- **Scope:** `se_demo_readonly`, `pseudoco-dc1`.
- **Expected:** No GPU RDMA exporter, UFM, SONiC gNMI, or Hyperfabric tenant. Hub card and lens must load without searching until Investigate. SC4S `cisco:ios` / `cisco:dc:nexus9k:syslog` may contain QOS/PFCWD text; record hits. Absent domains stay **Not covered**.
- **Attempted (2026-12-01):** Search head `198.18.133.50:8089` was reachable. Available skill credentials target heavy forwarder `10.110.253.20:8089` (connection refused). Live Hyperfabric / PFCWD / `mcatalog` greps as `se_demo_readonly` remain deferred.
- **Notes:** See `docs/research/ai-fabric-telemetry.md` §8.
