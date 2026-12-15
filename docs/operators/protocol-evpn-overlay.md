# Operator Guide: EVPN Overlay & Streaming MDT (`evpn_overlay`)

> **Maturity & Qualification Status: UNQUALIFIED / lab-verified (not live-verified).**
> The `splunk-otel-collector` `yang_grpc` receiver is an **alpha / opt-in** streaming telemetry receiver. Exact metric names emitted by `Cisco-IOS-XE-*-oper`, `Cisco-NX-OS-device`, and OpenConfig EVPN models are YANG-derived and require verification against your live router MDT feed before production alerting.

The **EVPN Overlay** lens monitors VXLAN NVE tunnel peers, VNI-to-VRF bindings across VTEPs, BGP EVPN route scale surges, and BGP hold-time anomalies over a bounded `| mstats` window (up to 7 days with `p_wmode=metrics`).

## 1. Supported Data Sources

| `sourceKind` | Telemetry Path | Target Index | Coverage & Caveats |
| --- | --- | --- | --- |
| `yang_grpc` | Cisco IOS-XE (`Cisco-IOS-XE-nve-oper`, `evpn-oper`, `bgp-oper`) & NX-OS (`Cisco-NX-OS-device`) via OTel `yang_grpc` | `profile.index` (typically `netmetrics`) | **Alpha / Opt-in.** Dual-shape `\| mstats` (`summary` without `span=`, `trend` bounded to `<= 8` VTEPs and `<= 32` buckets). Absent metrics render **Not covered** (never `none_observed`). |
| `openconfig_evpn` | OpenConfig `network-instance` EVPN/BGP metrics (`openconfig.network-instance.*`) | `profile.index` (typically `netmetrics`) | **Unverified in live feed.** Surfacing VTEP NVE peer state, VNI oper state, EVPN prefix count, and negotiated hold time. |
| `auto` (default) | Both `yang_grpc` and `openconfig_evpn` on `profile.index` | `profile.index` | Runs each path independently without cross-joins. |

All `evpn_overlay` `sourceKind`s are `| mstats`-only, so **24h (`1d`) and 7d (`7d`)** window presets (`p_wmode=metrics`, `MAX_METRICS_WINDOW_SECONDS`) are enabled automatically when active profiles cover the scope.

## 2. Hardened `splunk-otel-collector` `yang_grpc` Configuration

Always enforce mTLS/TLS, source CIDR `allowed_clients`, and `rate_limiting` on the `yang_grpc` receiver so unauthenticated hosts cannot inject spoofed overlay state or exhaust collector memory:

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
      - 192.0.2.0/24 # Replace with the VTEP / spine loopback management subnet only
    rate_limiting:
      max_streams_per_client: 16
      max_messages_per_second: 5000
      max_bytes_per_second: 10485760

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
    source: "otel:yang_grpc"
    sourcetype: "otel:metrics"
    tls:
      ca_file: /etc/otelcol/certs/splunk-ca.crt
      insecure_skip_verify: false

service:
  pipelines:
    metrics/evpn_overlay:
      receivers: [yang_grpc]
      processors: [memory_limiter, batch]
      exporters: [splunk_hec/metrics]
```

> **Credential safety:** Supply `SPLUNK_HEC_TOKEN` via environment secret or Kubernetes Secret mount; never commit tokens, private keys, or router credentials in collector YAML or Splunk profiles.

## 3. Router Dial-Out MDT Example (IOS-XE)

Configure dial-out gRPC TLS subscriptions on VTEPs/spines targeting the collector's `yang_grpc` endpoint (`port 57500`) for NVE peer, EVPN VNI, and BGP neighbor operational subtrees (`Cisco-IOS-XE-nve-oper`, `Cisco-IOS-XE-evpn-oper`, `Cisco-IOS-XE-bgp-oper`), mapping router identity to `host` and overlay keys to `nve`, `nve_peer`, `vni`, `vrf`, and `bgp_peer`.

## 4. Profile Configuration (`adm_protocol_profiles`)

```json
{
  "id": "evpn-dc1-yang-grpc",
  "source": "protocol_evpn_overlay",
  "lens": "evpn_overlay",
  "scope": "prod:dc1",
  "index": "netmetrics",
  "observer": "otel-yang-grpc-01",
  "validFrom": 1700000000,
  "validUntil": 1900000000,
  "extra": {
    "sourceKind": "yang_grpc",
    "routeScaleWarnCount": 10000,
    "holdTimeMinSec": 30,
    "holdTimeMaxSec": 300
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourceKind` | `"auto" \| "yang_grpc" \| "openconfig_evpn"` | `"auto"` | Exact enum only |
| `routeScaleWarnCount` | integer (routes) | `10000` | `[1, 10000000]` |
| `holdTimeMinSec` | integer (seconds) | `30` | `[1, 3600]` (`< holdTimeMaxSec`) |
| `holdTimeMaxSec` | integer (seconds) | `300` | `[1, 3600]` (`> holdTimeMinSec`) |

## 5. Honest Coverage & Privacy Boundaries

- **Absent `yang_grpc` telemetry:** Returns **Not covered** (`not_covered`), never `none_observed`.
- **Blocked / unavailable index:** Returns **Unknown** (`unknown`), never `none_observed`.
- **Missing route scale or hold time:** Displays **Not covered** rather than fabricating `0`.
- **Privacy:** Never selects `_raw`, `src_user`, `dest_user`, or credentials; every `AS` alias and `BY` dimension is pre-checked against `LENS_FIELD_ALLOWLISTS.evpn_overlay`.

## 6. Verification Checklist

1. Confirm `yang_grpc` metrics arrive in `netmetrics` (note quoted hyphenated metric names, no wildcards):
   ```spl
   | mstats latest("Cisco-IOS-XE-nve-oper.nve-oper-data.nve-peer.peer-state") AS status WHERE index=netmetrics BY host nve nve_peer vni vrf | head 10
   ```
2. Open **Application Atlas → Protocols → EVPN Overlay**, verify `1d` and `7d` presets appear, and click **Investigate**.
3. Click any row to verify the Detail Drawer displays the **Alpha (Opt-in)** receiver notice and the literal `| mstats` Splunk drilldown link.
