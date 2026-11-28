# Operator Guide: QoS/DSCP & ICMP (`qos_icmp`)

**Status:** Staged (NetFlow DSCP + `stream:icmp` live verified on PseudoCo; Nexus Dashboard, OTel `icmp_check`, and OpenConfig QoS synthetic fixture-verified and not yet qualified against a live deployed feed)

The **QoS/DSCP & ICMP** lens correlates NetFlow ToS/DSCP markings across exporters, passive ICMP control/error events (including PMTUD candidates), Cisco Nexus Dashboard fabric packet drops, OpenConfig hardware QoS queue tail-drops, and opt-in OpenTelemetry `icmp_check` synthetic probes across a bounded UTC window.

## 1. Supported Data Sources

| Priority | Sourcetype / Metric Source | Collector | Coverage |
| --- | --- | --- | --- |
| Primary (QoS) | `stream:netflow` | Splunk Stream (`streamfwd` NetFlow receiver) | Per-exporter `tos` (`DSCP = (tos >> 2) & 0x3f`, `ECN = tos & 3`), `min_ttl`, 5-tuple, and `exporter_ip`. Detects DSCP remarking of the same 5-tuple across ≥ 2 exporters and unexpected DSCP codepoints. |
| Primary (ICMP) | `stream:icmp` | Splunk Stream (`Splunk_TA_stream` / `splunk_app_stream` 8.1.6+) | Numeric `type`/`code` (`icmp_type`/`icmp_code`), `src_ip`, `dest_ip`, `bytes`, `time_taken`. Flags Type 3 Code 4 (IPv4 Fragmentation Needed) and Type 2 (ICMPv6 Packet Too Big) as **PMTUD candidates**, plus TTL Exceeded and Destination Unreachable spikes. |
| Primary (Fabric Drops) | `cisco:dc:nd:flows` | Cisco DC Networking App (`cisco_dc_nd_collector.py`) | Flow 5-tuple (`srcIp`, `dstIp`, `srcPort`, `dstPort`, `protocolName`), `stats[].dropPktCount`, `stats[].dropReasons`, `stats[].nodeNames`, `fabricName`, `nd_host`. |
| Primary (Queue Drops, in `auto` & `oc_qos`) | `openconfig.qos.queue.dropped-pkts` (`| mstats`) | OTel Collector (`gnmi` / OpenConfig `openconfig-qos`) | Explicit `| mstats` query (no `*` wildcards) grouped by `host`, `interface`, `queue_name`, `qos_queue`. Flags hardware tail-drops when `oc_qos_queue_drops ≥ dropPktWarnCount`. Missing OpenConfig renders **Not covered**. |
| Opt-In (Synthetic Probe) | `icmp.check.rtt`, `icmp.check.loss`, `icmp.check.result` (`| mstats`) | OTel Collector Contrib (`icmpcheck` / `pingcheck` receiver) | TAP-free active ICMP RTT (sub-ms precision in `ms`) and packet loss per `(host, dest_ip)`. Always badged **Synthetic Probe** and strictly isolated from passive `stream:icmp` and NetFlow DSCP counts. |

## 2. Enabling `stream:icmp` (Estimate Mode vs. Enabled)

In Splunk App for Stream 8.1.6 (`default/streams/icmp`), `icmp` ships with `enabled: true` and `statsOnly: true` (**Estimate mode**). In Estimate mode, Stream writes volume estimates into `_internal` (`sourcetype="stream:stats"`) without indexing `stream:icmp` events.

1. Confirm a capture interface (`sniffer.captures`) is attached to `streamfwd` on your tap/SPAN host or universal forwarder.
2. In Splunk App for Stream (**Configuration → Configure Streams → icmp**), switch `icmp` from **Estimate** (`statsOnly: true`) to **Enabled** (`statsOnly: false`) and assign the target index (for example `netflow` or `stream`).
3. Leave `icmp.data` (`data`) disabled; Application Atlas only projects numeric `type`/`code`, addresses, counters, and timing.

### On-Demand Estimate-Mode Check

Application Atlas never runs searches on page load. When an operator clicks **Investigate** and `stream:icmp` completes with 0 rows, or clicks **Check Stream mode** in the banner, Atlas inspects `index=_internal sourcetype="stream:stats"` (`senders{}.streams{}.id` and `senders{}.streams{}.stats_only`) and reports whether `icmp` is still in Estimate mode.

## 3. NetFlow `tos` Export & Nexus Dashboard Flow Telemetry

- **NetFlow v9 / IPFIX (`stream:netflow`):** Ensure switches export the IP ToS / DSCP field (`tos`, `ip.tos`) and minimum TTL (`min_ttl`, optional) in their NetFlow v9 / IPFIX flow records so `streamfwd` populates `tos` and `exporter_ip`.
- **Cisco Nexus Dashboard (`cisco:dc:nd:flows`):** Enable the Nexus Dashboard **Flows** modular input in Cisco DC Networking App (`1.2.2` / `2.0.10+`). Nested JSON fields (`stats[].dropPktCount`, `stats[].dropReasons`, `stats[].nodeNames`) are extracted at search time with `| spath` after `| head` and projected into flat allowlisted fields (`dropPktCount`, `dropReasons`, `nodeName`).

## 4. TAP-Free OTel `icmp_check` Synthetic Probes (`Synthetic Probe` vs. `stream:icmp`)

For routed/WAN/leaf-gateway reachability where packet taps or `stream:icmp` are unavailable, deploy an OpenTelemetry Collector with the `icmpcheck` (or `pingcheck`) receiver exporting Splunk HEC metrics:

- **Opt-in only (`sourceKind: "icmp_check"`):** Synthetic probes are **never** dispatched under `sourceKind: "auto"` so active probe traffic never pollutes passive `stream:icmp` unreachable/TTL counts or NetFlow DSCP histograms.
- **Explicit metrics (no wildcards):**
  - `avg(icmp.check.rtt) AS probe_rtt_ms` — sub-millisecond floating-point precision preserved (`3` decimal places when `< 1 ms`, e.g. `0.425 ms`, never rounded to `0`).
  - `latest(icmp.check.loss) AS probe_loss_pct` — any loss `> 0%` flags `Attention`.
  - `latest(icmp.check.result) AS check_status` — failed check status (`0` / `fail`) flags `Attention`.
- **Dimensions:** `host`, `dest_ip`.
- **Window presets:** When all active profiles in a scope are metrics-only (`icmp_check` and/or `oc_qos`), the lens exposes `24h` and `7d` UTC window presets alongside `15m`, `30m`, and `60m`.
- **Schema grounding note:** If your OTel pipeline emits `ping.rtt` / `ping.loss.ratio`, map or normalize them to `icmp.check.rtt` / `icmp.check.loss` at ingest; live deployed OTel `icmp_check` feeds remain **not yet verified**.

## 5. OpenConfig QoS Queue Drops (`| mstats`, No Wildcards)

Hardware tail-drops from OpenConfig `/qos/interfaces/interface/output/queues/queue/state/dropped-pkts` run automatically in `auto` (on the profile index) and in dedicated `sourceKind: "oc_qos"` profiles:

- **Explicit metric query (no `*` wildcards):**
  `latest("openconfig.qos.queue.dropped-pkts") AS oc_qos_queue_drops` grouped `BY host interface queue_name qos_queue`.
  Wildcard metric expressions such as `openconfig.qos.interfaces.*.queues.*` are rejected by `METRIC_NAME_RE`.
- **Thresholds & missing state:** Queues with `oc_qos_queue_drops ≥ dropPktWarnCount` transition to **Attention**. If an index has no OpenConfig queue metrics, the lens marks OpenConfig coverage as **Not covered** (never synthetic `0`).
- **Schema grounding note:** OpenConfig metric names and `queue_name`/`qos_queue` dimension tags are pinned to the `openconfig-qos` model and remain **not yet verified against a live deployed feed**.

## 6. Profile Configuration (`adm_protocol_profiles`)

Configure one `auto` profile (runs `stream:netflow`, `stream:icmp`, `cisco:dc:nd:flows`, and isolated `oc_qos` `| mstats` on the same index) or separate source-scoped profiles under the same `scope` (for example, adding an opt-in `icmp_check` metrics profile):

```json
{
  "id": "qos-icmp-netflow",
  "source": "protocol_qos_icmp",
  "lens": "qos_icmp",
  "scope": "dc-east",
  "index": "netflow",
  "observer": "stream-fwd-01",
  "validFrom": 1764243000,
  "validUntil": 1764250200,
  "extra": {
    "sourceKind": "stream_netflow",
    "icmpUnreachableWarnCount": 5,
    "icmpTtlExceededWarnCount": 5,
    "dropPktWarnCount": 1,
    "unexpectedDscpValues": [8]
  }
}
```

Example opt-in synthetic probe profile (`icmp_check`, metrics index):

```json
{
  "id": "qos-icmp-probes",
  "source": "protocol_qos_icmp",
  "lens": "qos_icmp",
  "scope": "dc-east",
  "index": "netmetrics",
  "observer": "otel-probe-dc1-01",
  "validFrom": 1764243000,
  "validUntil": 1764250200,
  "extra": {
    "sourceKind": "icmp_check"
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourceKind` | `"stream_netflow" \| "stream_icmp" \| "nd_flows" \| "icmp_check" \| "oc_qos" \| "auto"` | `"auto"` | Exact enum only |
| `icmpUnreachableWarnCount` | integer | `5` | `[1, 100000]` |
| `icmpTtlExceededWarnCount` | integer | `5` | `[1, 100000]` |
| `dropPktWarnCount` | integer | `1` | `[1, 1000000]` |
| `unexpectedDscpValues` | `number[]` | `[]` | Up to 64 integers in `[0, 63]` |

Unknown keys or out-of-range values fail closed during profile parsing.

## 7. Evidence Semantics & Security Boundaries

- **PMTUD wording:** Type 3 Code 4 (`Fragmentation Needed`) and ICMPv6 Type 2 (`Packet Too Big`) are always reported as **PMTUD candidate** (never "MTU blackhole confirmed"), because observed ICMP error packets cannot prove downstream silent packet drops.
- **Synthetic vs. Passive isolation:** `icmp_check` rows carry a **Synthetic Probe** badge and never contribute to `stream:icmp` error/PMTUD counts or NetFlow DSCP matrices.
- **Not covered vs. None observed:** Missing sources render `<StatusChip status="not_covered" />` in table columns and KPI tiles rather than synthetic zeros.
- **Server-side projection:** Event searches emit `| head <maxRows + 1>` before `| table <allowlisted fields>`, bounding rows at the indexers and dropping `_raw` before results leave Splunk. Metric searches run bounded `| mstats` with explicit literal metric names (no `*` wildcards) and allowlisted dimensions.

## 8. Verification Checklist

1. Verify NetFlow `tos`, `stream:icmp`, `cisco:dc:nd:flows`, OTel `icmp_check`, and OpenConfig QoS metrics in Splunk:
   - `index=<netflow_index> sourcetype="stream:netflow" | head 5 | table _time exporter_ip src_ip dest_ip protoid tos min_ttl`
   - `index=<icmp_index> sourcetype="stream:icmp" | head 5 | table _time src_ip dest_ip type code bytes`
   - `index=<nd_index> sourcetype="cisco:dc:nd:flows" | head 5 | spath path=stats{}.dropPktCount output=_nd_drop_pkts | table _time srcIp dstIp protocolName _nd_drop_pkts`
   - `| mstats avg(icmp.check.rtt) AS probe_rtt_ms latest(icmp.check.loss) AS probe_loss_pct latest(icmp.check.result) AS check_status WHERE index=<metrics_index> BY host dest_ip | head 5`
   - `| mstats latest("openconfig.qos.queue.dropped-pkts") AS oc_qos_queue_drops WHERE index=<metrics_index> BY host interface queue_name qos_queue | head 5`
2. Open **Application Atlas → Protocols → QoS/DSCP & ICMP**, choose the scope and UTC window, and click **Investigate**.
3. Confirm remarked flows, PMTUD candidates, ND fabric drops, OpenConfig QoS queue tail-drops, and **Synthetic Probe** rows appear first in Overview, highlight in the Matrix, and open with `literal()`-quoted raw-event/metrics links in the Detail drawer.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (NetFlow DSCP + `stream:icmp`)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** `247` flows healthy across live `stream:netflow` (DSCP consistency) and scoped `stream:icmp` (`0` ICMP errors); ND fabric drops truthfully marked **Not covered**. Use the **Source**, **Dest**, **Port**, and **A↔B** bidirectional filters (or **Focus flow** in the drawer) to isolate a specific conversation below the row cap.
