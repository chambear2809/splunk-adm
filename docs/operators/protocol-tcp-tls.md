# Operator Guide: TCP Health & TLS (`tcp_tls`)

The **TCP Health & TLS** lens inspects TCP round-trip latency, duplicate/missing-packet retransmits, TCP resets (`tcp_status=1`, `canceled`, `refused`), TLS version/certificate posture, optional IPv6 Happy Eyeballs fallback, and opt-in OpenTelemetry synthetic TCP/TLS probes across a bounded UTC window.

## 1. Supported Data Sources

| Priority / Mode          | `sourceKind` / Sourcetype                    | Collector                                                       | Coverage                                                                                                                                                                                                                                            |
| ------------------------ | -------------------------------------------- | --------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Primary (Passive)        | `auto` / `stream_tcp` (`stream:tcp`)         | Splunk Stream (`Splunk_TA_stream` / `splunk_app_stream` 8.1.6+) | Full passive coverage: `client_rtt` / `server_rtt` (µs), `duplicate_packets_*`, `missing_packets_*`, `tcp_status`, `canceled`/`refused`, `ssl_version`, `ssl_cipher_name`, `ssl_subject`, `ssl_issuer`, `ssl_validity_end`, `ssl_cert_self_signed`. |
| Fallback (Passive)       | `auto` / `stream_netflow` (`stream:netflow`) | Splunk Stream NetFlow (`streamfwd` NetFlow receiver)            | Flow pair volume and ports only (`total_bytes`, `total_packets`, `dest_port`). RTT, retransmits, resets, and TLS posture explicitly report **Not covered** (never synthetic zeros or green OK).                                                     |
| Opt-in (Passive)         | `happy_eyeballs` (`stream:tcp`)              | Splunk Stream + IPv6/AAAA enrichment                            | Detects dual-stack Happy Eyeballs IPv4 fallback (`ip_version`, `ipv6`, `aaaa_attempt`, `happy_eyeballs`, `canceled`, `refused`, `tcp_status`). Missing AAAA/IPv6 fields report **Not covered**.                                                     |
| Opt-in (Synthetic Probe) | `tcp_check` (`\| mstats` metrics)            | OpenTelemetry Collector Contrib `tcpcheckreceiver`              | TAP-free synthetic TCP connect reachability & latency (`tcpcheck.duration` in `ms`, `tcpcheck.status` `1`/`0`). Badged **Synthetic Probe**; unverified live.                                                                                        |
| Opt-in (Synthetic Probe) | `tls_check` (`\| mstats` metrics)            | OpenTelemetry Collector Contrib `tlscheckreceiver`              | TAP-free proactive certificate expiry (`tlscheck.time_left` in `s`). Badged **Synthetic Probe**; unverified live.                                                                                                                                   |

## 2. Enabling `stream:tcp` (Estimate Mode vs. Enabled)

In Splunk App for Stream 8.1.6, `streams/tcp` ships with `enabled: true` and `statsOnly: true` (**Estimate mode**). In Estimate mode, Stream reports volume estimates into `_internal` (`sourcetype="stream:stats"`) but does **not** index `stream:tcp` events.

1. Confirm a capture interface (`sniffer.captures`) is attached to `streamfwd` on your tap/SPAN host or universal forwarder.
2. In Splunk App for Stream (**Configuration → Configure Streams → tcp**), switch `tcp` from **Estimate** (`statsOnly: true`) to **Enabled** (`statsOnly: false`) and select the target index (for example `netflow` or `stream`).
3. Leave payload capture fields (`src_content`, `dest_content`) disabled. Application Atlas blocks payload fields in both SPL construction (`| table ...`) and client-side row projection (`FORBIDDEN_SENSITIVE_FIELDS`).
4. Monitor daily Splunk license volume before enabling `stream:tcp` on high-throughput links; apply Stream content filters or host scoping if daily license utilization approaches 80%.

### On-Demand Estimate-Mode Check

Application Atlas never runs searches on page load. When an operator clicks **Investigate** and `stream:tcp` completes with 0 rows, or clicks **Check Stream mode** in the banner, Atlas inspects `index=_internal sourcetype="stream:stats"` (parsing `senders{}.streams{}.id` and `senders{}.streams{}.stats_only`) and tells you directly whether `tcp` is still in Estimate mode.

## 3. TAP-Free OpenTelemetry Probes (`tcp_check` / `tls_check`) & Synthetic vs. Passive Separation

When SPAN/TAP capture via Splunk Stream is unavailable across enclaves, configure opt-in profiles with `"sourceKind": "tcp_check"` or `"sourceKind": "tls_check"` pointing at a Splunk `datatype=metric` index fed by OpenTelemetry Collector Contrib `tcpcheck` / `tlscheck` receivers.

- **Strictly opt-in:** Profiles using `"auto"` (or omitting `sourceKind`) never dispatch `tcp_check` or `tls_check` queries.
- **Bounded `| mstats` contract (`metricsRunner.ts`):** Queries use explicit upstream OpenTelemetry Contrib metric names (no wildcards) grouped `BY host dest_ip dest_port` and bounded with `| head 257`:
  - `tcp_check`: `avg(tcpcheck.duration) AS client_rtt`, `latest(tcpcheck.status) AS probe_status`
  - `tls_check`: `min(tlscheck.time_left) AS ssl_cert_seconds_remaining` (explicitly converted from seconds to days; `tlscheckreceiver` does not emit handshake duration or pass/fail metrics)
- **Synthetic Probe vs. Passive Stream Separation:**
  - Every `tcp_check` and `tls_check` row carries an explicit **Synthetic Probe** badge in Overview, Matrix, and the Detail drawer, and never renders as observed wire traffic.
  - Synthetic Probe latency, probe failures, and proactive `tls_check` cert expiry **never** mix into passive `Server RTT p95`, `Max Retransmit`, `TCP Resets`, `TLS Issues`, `Server RTT p50 / p95` distribution bars, or passive wire pair counts.
  - Proactive cert expiry from `tls_check` runs alongside (never overwrites) passive `stream:tcp` X.509 cert inspection (`ssl_validity_end`, `ssl_subject`, `ssl_issuer`).
- **Metrics window presets:** The `24h` and `7d` window presets appear **only** when all active profiles in the scope are metrics-only (`tcp_check` and/or `tls_check`).
- **Unverified-live caveat:** Neither `Splunk_TA_otel_linux_x86_64_01620` nor `splunk-otel-collector-chart_01610` under `research/extracted/` bundles a `tcpcheck` or `tlscheck` receiver configuration; verify metric names and units (`ms` vs `s`) against your live OTel HEC metrics index before relying on alerts.

## 4. IPv6 / Dual-Stack Happy Eyeballs (`happy_eyeballs`)

Configuring a `stream:tcp` profile with `"sourceKind": "happy_eyeballs"` enables dual-stack fallback detection alongside passive RTT, retransmit, and TLS analysis:

- **Detection logic:** Flags `Attention` with reason `"Happy Eyeballs IPv4 fallback"` (`happy_eyeballs: true`) only when an observed AAAA/IPv6 SYN attempt (`ip_version=6` or `ipv6=true` or `aaaa_attempt=true`) is refused, canceled, or reset (`canceled`, `refused`, `tcp_status=1`) **and** a subsequent IPv4 SYN connection (`ip_version=4`) to the same destination (`dest_ip`, `sni`, or `ssl_subject`) succeeds within the selected UTC window.
- **Fail-closed boundaries:**
  - If AAAA/IPv6 fields (`ip_version`, `ipv6`, `aaaa_attempt`, `happy_eyeballs`) are missing on `stream:tcp` events, Happy Eyeballs status reports **Not covered** and fallback is never invented.
  - IPv6 is never marked broken without an observed failed IPv6 attempt in the window.

## 5. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "tcp_tls"` under a scope (for example `dc-east`):

```json
{
  "id": "tcp-tls-primary",
  "lens": "tcp_tls",
  "scope": "dc-east",
  "index": "netflow",
  "label": "Stream TCP (dc-east)",
  "extra": {
    "sourceKind": "auto",
    "sourcetype": "stream:tcp",
    "rttWarnMs": 50,
    "retransmitWarnPct": 2,
    "certExpiryWarnDays": 30
  }
}
```

Add an optional fallback profile with `"sourcetype": "stream:netflow"` under the same scope; it runs only when the primary `stream:tcp` profile returns zero events. For TAP-free synthetic checks, add separate profiles pointing at your metrics index with `"sourceKind": "tcp_check"` or `"sourceKind": "tls_check"`.

### Validated `extra` Keys (Fail-Closed)

| Key                  | Type                                                                                           | Default                | Allowed Range / Values                                                                                                                      |
| -------------------- | ---------------------------------------------------------------------------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `sourceKind`         | `"auto" \| "stream_tcp" \| "stream_netflow" \| "tcp_check" \| "tls_check" \| "happy_eyeballs"` | `"auto"` (when absent) | `"auto"` preserves `sourcetype`-driven `stream:tcp` + `stream:netflow` fallback; `tcp_check`, `tls_check`, and `happy_eyeballs` are opt-in. |
| `sourcetype`         | `"stream:tcp" \| "stream:netflow"`                                                             | `"stream:tcp"`         | Exact enum only                                                                                                                             |
| `rttWarnMs`          | number (ms)                                                                                    | `50`                   | `(0, 60000]`                                                                                                                                |
| `retransmitWarnPct`  | number (%)                                                                                     | `2`                    | `[0, 100]`                                                                                                                                  |
| `certExpiryWarnDays` | integer (days)                                                                                 | `30`                   | `[1, 365]`                                                                                                                                  |

Unknown keys or out-of-range values fail closed at profile validation time.

## 6. Field Grounding & Security Boundaries

- **TA source:** `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/tcp`
- **Units:** `client_rtt` and `server_rtt` from `stream:tcp` are in microseconds (µs); Atlas divides by `1000` to render milliseconds. Rows with `client_rtt=0` and `client_rtt_packets=0` (or `server_rtt=0` and `server_rtt_packets=0`) are treated as unmeasured rather than `0 ms`.
- **Resets:** `tcp_status=1` (RESET), `canceled=true`, or `refused=true` increments TCP reset count; `tcp_status=0` (OK) and `tcp_status=2` (IGNORED) do not.
- **Legacy TLS:** Flags `SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1` (never flags `TLSv1.2` or `TLSv1.3`).
- **Server-side projection:** All event searches emit `| head <maxRows + 1> | table <allowlisted fields>`, bounding rows at the indexers and dropping `_raw` before results leave Splunk. All metrics searches use `metricsRunner.ts` explicit `| mstats ... | head <maxRows + 1>` queries.
- **Role scoping:** Per `splunk_app/splunk_adm/metadata/default.meta`, the `adm_protocol_profiles` KV Store collection is readable by `adm_investigate`, `adm_viewer`, `admin`, and `sc_admin`, and writable only by `admin` and `sc_admin`.

## 7. Verification Checklist

1. Verify telemetry is landing in the configured index:
   - `stream:tcp`: `index=<index> sourcetype="stream:tcp" | head 5 | table _time src_ip dest_ip server_rtt duplicate_packets_in tcp_status ssl_version ssl_validity_end`
   - `tcp_check`: `| mstats avg("tcpcheck.duration") AS client_rtt latest("tcpcheck.status") AS probe_status WHERE index=<metrics_index> BY host dest_ip dest_port | head 5`
   - `tls_check`: `| mstats min("tlscheck.time_left") AS ssl_cert_seconds_remaining WHERE index=<metrics_index> BY host dest_ip dest_port | head 5`
2. Open **Application Atlas → Protocols → TCP Health & TLS**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm:
   - Flagged pairs sort to the top of Overview and highlight in Matrix.
   - Selecting any pair opens the Detail drawer with RTT p50/p95, retransmits/resets, TLS certificate details (or proactive probe details), and a bounded **Open raw events in Splunk** link.
   - If only `stream:netflow` is present, pairs display **Not covered** (never green `OK`) and flow volume / destination ports remain visible.
   - Any `tcp_check` / `tls_check` rows carry the **Synthetic Probe** badge and remain excluded from passive RTT/retransmit/handshake KPIs.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (`stream:tcp` primary + `stream:netflow` fallback); `tcp_check` / `tls_check` and `happy_eyeballs` remain **unverified live** pending OTel check receiver and IPv6 fixture feeds.
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** Scoped independent `streamfwd` capture (`atlas-streamfwd-wire.service` on `ens160`, BPF excluding NetFlow/syslog/HEC, payload fields disabled) feeds `stream:tcp` into `index=netflow` at ~`0.37 MiB/hr`: live `Server RTT p95`, `Client RTT p95`, TCP resets, and TLS posture (`TLS 1.2 · expired` on the 6 Nexus 9000 switches, `TLS 1.2 · 191d` on valid external endpoints, **Not covered** on cleartext `0.0` flows). Drawer **Focus flow** pivot (skipping ephemeral ports `> 32767`) isolates bidirectional pairs (`A↔B`) cleanly. NetFlow-only fallback mode also verified (`Source`/`Destination` headers, port truncation, **Not covered** RTT & TLS).
