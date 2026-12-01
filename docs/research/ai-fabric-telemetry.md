# AI Fabric & RDMA telemetry research

Research date: 2026-12-01. Status: **feasibility + field contract**. No live GPU cluster, UFM fabric, SONiC Spectrum-X, or Cisco Silicon One MDT feed was captured in this checkout. Metric names, YANG paths, and syslog mnemonics below are pinned to public vendor documentation and existing Splunk TA extracts. They remain **UNQUALIFIED** until live Splunk readback flips the per-domain schema flags in `frontend/src/protocols/lenses/ai_fabric/validate.ts`.

Lens: **AI Fabric & RDMA** (`ai_fabric`). Category: `fabric_qos`.

## 1. Product boundary

| Lens | Owns | Does not own |
| --- | --- | --- |
| `ai_fabric` | RoCEv2/RDMA transport health (NIC + switch), PFC **watchdog / deadlock** (queue-shut, not routine pause counts), rail/plane load skew and silent link-speed downshifts, pre-FEC BER and uncorrected FEC codewords, InfiniBand/UFM (`XmitWait`, symbol errors, link-downed, VL15 drops) | General DC/SAN lossless queue congestion, transceiver DOM dBm / PSU / chassis |
| `fabric_congestion` | ND congestion/anomalies/MSO, Hyperfabric **general** PFC/ECN/pause/drop counters, MDS B2B-zero, Arista LANZ | RDMA QP errors, PFC watchdog storms, FEC BER, InfiniBand credits |
| `optics_hardware` | Optical DOM (Rx/Tx dBm, bias, temperature), PSU, fans, chassis CPU/memory | Transport-layer RDMA / PFC watchdog |

Operators should not have to guess. Routine PFC pause increments stay on Fabric Congestion. A watchdog-triggered queue shut that stalls GPU collectives is `ai_fabric`.

## 2. Operator failure modes (why this lens exists)

1. **DCQCN feedback-loop breakdown.** Switch ECN marks rise without matching NIC CNP receipts (`np_cnp_sent` / `rp_cnp_handled`), or PFC pauses fire before ECN thresholds engage. Distinguishes switch WRED/ECN misconfig from genuine incast.
2. **PFC watchdog / deadlock.** A stuck lossless queue receives pause frames beyond `detection_time`; the watchdog shuts (drops) the queue. All-reduce / all-to-all collectives stall even when average fabric utilization looks healthy. Elevated above routine PFC counts.
3. **Collective straggler / rail-plane skew.** Rail-optimized Clos (NVIDIA Spectrum-X, Cisco AI POD, Broadcom) can look fine on average while one elephant-flow collision or a silent 400G→200G/100G downshift creates a straggler GPU.
4. **Pre-FEC BER / uncorrected FEC precursors.** 400G/800G PAM4 links accumulate uncorrected FEC codewords before CRC bursts or hard flaps. DOM Rx power can still look in-spec.
5. **RDMA transport faults.** ConnectX/BlueField `/sys/class/infiniband/*/ports/*/hw_counters`: `out_of_sequence`, `packet_seq_err`, `local_ack_timeout_err`, `rnr_nak_retry_err`, `out_of_buffer`.
6. **InfiniBand fabric degradation.** UFM high-frequency counters: `PortXmitWaitExtended` (credit starvation), `SymbolErrorCounterExtended`, `LinkDownedCounterExtended`, `VL15DroppedExtended`.
7. **UEC / Ultra Ethernet readiness.** Packet-spraying / receiver-driven transport telemetry is a forward-compatible slot. Fail closed to **Not covered** until a live feed exists.

## 3. Acquisition paths (Splunk TAs, Splunk Ecosystem, OTel Collector)

Prefer official unmodified Splunkbase TAs and the Splunk Distribution of OpenTelemetry Collector. Never invent sourcetypes. Never enable `tls.insecure` / `insecure_skip_verify` outside an isolated lab.

### 3.1 Splunk TAs and ecosystem

| Path | Package | What `ai_fabric` reads | Qualification |
| --- | --- | --- | --- |
| Cisco Hyperfabric inventory / performance / notifications | Cisco DC Networking Add-on 2.0.10 (Splunkbase `7777`) | `cisco:dc:hyperfabric:performance`, `cisco:dc:hyperfabric:notification` (`fabric_name`, `node_name`, `vendor.*`, `signature`, `severity`). Native Splunk HEC assertions are documented in `docs/research/hyperfabric-capabilities.md`. Nested `vendor.*` PFC watchdog / FEC / speed subkeys are **unverified in a live tenant**. | Grounded in `research/extracted/cisco-dc-networking_2010/.../default/props.conf`. Live Hyperfabric tenant: **UNQUALIFIED**. |
| NX-OS / IOS syslog (PFC watchdog) | **SC4S** (recommended) or DC Networking syslog | `cisco:ios`, `cisco:dc:nexus9k:syslog`. Search only QOS/PFCWD operational text. Never AUTH/AAA. | Mnemonics (`QOS-2-PFC_WATCHDOG_QUEUE_SHUT` and peers) are documented by Cisco PFCWD guides and **unverified against PseudoCo** until live grep. |
| SC4SNMP FEC / PFC MIBs | `splunk-connect-for-snmp` → `adm_index_netmetrics` | IEEE 802.3 FEC and PFC MIBs where gNMI/MDT is absent | Opt-in; missing scale/precision → **Not covered**, never `0`. |
| Splunk HEC metrics | `splunk_hec` exporter, `datatype=metric` | Unified landing zone (`adm_index_otel_metrics` / `adm_index_netmetrics`) with `atlas.scope` | Macros ship fail-closed as `index=unconfigured_optional`. |
| Splunk Stream / sFlow | Stream 8.1.6 | PHY FCS/symbol only; **never summed** with RDMA counters | Out of `ai_fabric` boundary (belongs to `interface_health`). |
| Arista Telemetry TA `1918` | Pending authenticated download | LANZ / EOS optics | **UNQUALIFIED**. Stay on `fabric_congestion` / `optics_hardware`. |

### 3.2 Splunk Distribution of OpenTelemetry Collector

| Receiver | Version | Pipeline | `ai_fabric` use |
| --- | --- | --- | --- |
| `yang_grpc` (Cisco Streaming MDT dial-out, mTLS) | `splunk-otel-collector` `0.163.1+` | metrics → Splunk HEC | Nexus 9K / Silicon One / IOS-XR QoS queues, PFC watchdog oper, ECN/WRED, FEC. **Alpha. Schema flag `AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED = false`.** |
| `gnmi` / `gnmireverse` (OpenConfig, mTLS) | same | metrics → Splunk HEC | SONiC (Spectrum-X, Tomahawk/Jericho, whitebox), Arista EOS, Juniper QFX/Apstra, Nokia SR Linux. Paths: `/qos/interfaces/.../queues/queue/state`, `/interfaces/interface/ethernet/...` FEC/speed. **Schema flag `AI_FABRIC_GNMI_SCHEMA_QUALIFIED = false`.** |
| `prometheus` (scrape) | same | metrics → Splunk HEC | GPU host `rdma_exporter` / node_exporter InfiniBand `hw_counters`; NVIDIA DCGM (GPU↔NIC rail correlation only, never GPU SM occupancy as a fabric verdict); NVIDIA UFM Telemetry `/metrics`. **Flags `AI_FABRIC_RDMA_SCHEMA_QUALIFIED` and `AI_FABRIC_UFM_SCHEMA_QUALIFIED` = false.** |
| `cisco_os` (`clusterReceiver`, SSH `key_file` only) | `0.164+` | metrics | Fallback when MDT/gNMI is absent. Stay fail-closed; do not enable in `auto`. |

Production TLS: TLS 1.2+/1.3 with mTLS. Never `tls.insecure: true`. Stamp `atlas.scope` before enabling `adm_index_otel_metrics`.

## 4. Isolated `sourceKind` domains

`validateAiFabricExtra` accepts only:

| `sourceKind` | Collector | Dispatch in `auto`? | Live flag |
| --- | --- | --- | --- |
| `cisco_ai_fabric` | Hyperfabric TA events + SC4S QOS syslog. Optional `yang_grpc` metrics when the YANG flag is true. | Yes (events only until YANG flag) | Events: TA-grounded, live unverified. YANG: false. |
| `gpu_nic_rdma` | OTel Prometheus scrape of `rdma_*` / InfiniBand `hw_counters` | No (opt-in) | false |
| `nvidia_ufm` | OTel Prometheus scrape of UFM Telemetry | No (opt-in) | false |
| `sonic_gnmi` | OTel `gnmi` / `gnmireverse` OpenConfig QoS/FEC | No (opt-in) | false |
| `third_party_ai` | Arista EOS / Juniper QFX OpenConfig gNMI | No (opt-in) | false |
| `auto` | Configured profiles, isolated, no cross-joins | Events from `cisco_ai_fabric` only | Opt-in OTel kinds stay **Not covered** |

Never cross-join sourcetypes or metric families. A blocked/unavailable search is **Unknown**, never **None observed**. Absent telemetry is **Not covered**, never synthetic `0`.

## 5. Pinned metric and field names (unverified in live feed)

Every `| mstats` metric must match `METRIC_NAME_RE` (`/^[A-Za-z][A-Za-z0-9._:-]{0,127}$/`, no `*`). Hyphenated names are double-quoted in SPL.

### 5.1 GPU NIC RDMA (Linux sysfs → Prometheus)

Grounded in NVIDIA *Understanding mlx5 Linux Counters and Status Parameters* (`/sys/class/infiniband/<dev>/ports/<n>/hw_counters`) and `rdma_exporter` (`rdma_<counter>_total`):

| Sysfs counter | Prometheus metric | Meaning |
| --- | --- | --- |
| `out_of_sequence` | `rdma_out_of_sequence_total` | Unexpected PSN |
| `packet_seq_err` | `rdma_packet_seq_err_total` | NAK sequence error (retry limit not exceeded) |
| `local_ack_timeout_err` | `rdma_local_ack_timeout_err_total` | RC/XRC ACK timer expired |
| `rnr_nak_retry_err` | `rdma_rnr_nak_retry_err_total` | RNR NAK retries |
| `np_cnp_sent` | `rdma_np_cnp_sent_total` | CNPs sent by Notification Point |
| `np_ecn_marked_roce_packets` | `rdma_np_ecn_marked_roce_packets_total` | RoCEv2 packets with ECN CE |
| `rp_cnp_handled` | `rdma_rp_cnp_handled_total` | CNPs handled by Reaction Point |
| `rp_cnp_ignored` | `rdma_rp_cnp_ignored_total` | CNPs ignored (DCQCN likely disabled) |

Dimensions: `host`, `device`, `port`. Splunk HEC may flatten these as metric dimensions; Atlas aliases them to allowlisted `host`, `device`, `port`, `rail`.

### 5.2 NVIDIA UFM / InfiniBand

Grounded in UFM Enterprise high-frequency telemetry fields (default 30s) and the UFM Telemetry Prometheus endpoint (last sample only — Atlas stores history in Splunk):

| UFM field | Meaning |
| --- | --- |
| `PortXmitWaitExtended` | Ticks the egress port had data but could not send (credits / arbitration) |
| `SymbolErrorCounterExtended` | PHY bits not corrected |
| `VL15DroppedExtended` | Incoming VL15 packets dropped for buffer/resource limits |
| `LinkDownedCounterExtended` | Link-training failed and downed the link |
| `PortRcvErrorsExtended` | Receive errors |

Labels: `node_guid`, `port_guid`, `port_num`. Atlas maps to `device`, `port`, `fabric`.

### 5.3 OpenConfig gNMI (SONiC / Arista / Juniper)

| OpenConfig path | Metric name used in `| mstats` | Alias |
| --- | --- | --- |
| `/qos/interfaces/interface/output/queues/queue/state/dropped-pkts` | `openconfig.qos.interfaces.queue.dropped-pkts` | `queue_drops` |
| `/qos/interfaces/interface/output/queues/queue/state/transmit-pkts` | `openconfig.qos.interfaces.queue.transmit-pkts` | `transmit_pkts` |
| `/qos/interfaces/interface/output/queues/queue/state/ecn-marked-pkts` | `openconfig.qos.interfaces.queue.ecn-marked-pkts` | `ecn_count` |
| Ethernet FEC uncorrectable words (vendor OpenConfig / SONiC FEC) | `openconfig.interfaces.ethernet.fec.uncorrected-words` | `fec_uncorrected` |
| Ethernet FEC corrected words | `openconfig.interfaces.ethernet.fec.corrected-words` | `fec_corrected` |
| Interface speed | `openconfig.interfaces.interface.speed` | `link_speed` |

SONiC PFC Watchdog (`PFC_WD_QUEUE_STATS_*` in SONiC CONFIG_DB / COUNTERS_DB) is **not** a standard OpenConfig path. Until a live SONiC gNMI dump maps `PFC_WD_QUEUE_STATS_STORM_DETECTED` onto a metric name, storm detection from SONiC stays **Not covered** unless SC4S syslog carries it.

### 5.4 Cisco Streaming MDT (`yang_grpc`)

YANG-derived identifiers, **unverified**:

| Intended oper subtree | Metric name | Alias |
| --- | --- | --- |
| NX-OS PFC watchdog count | `Cisco-NX-OS-device.System.qos-items.pfcwd-items.watchdogCount` | `pfc_watchdog` |
| NX-OS uncorrected FEC | `Cisco-NX-OS-device.System.intf-items.phys-items.fecUncorrected` | `fec_uncorrected` |
| NX-OS ECN marked | `Cisco-NX-OS-device.System.qos-items.queuing-items.ecnMarked` | `ecn_count` |

Do not dispatch these until `AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED` is true after live `| mstats` readback.

### 5.5 Cisco syslog (SC4S)

Search operational text only. Treat mnemonic qualification as false unless the row matches a documented `QOS-*-PFC_WATCHDOG*` / `PFCWD` pattern. Exclude AUTH/AAA/VSHD. Recommended collector: **SC4S**.

## 6. KPI contract (one metric per tile)

Default four tiles — never combine two signals in one tile:

| Tile | Metric | Unit | Attention when |
| --- | --- | --- | --- |
| RDMA Retransmits | `out_of_sequence` + `packet_seq_err` + `local_ack_timeout_err` rolled only after each is collected; display the **retransmit** count (`rdma_retransmits`) | `pkts` | ≥ `rdmaRetransmitWarnCount` (default 1) |
| PFC Watchdogs | `pfc_watchdog` | `events` | ≥ `pfcWatchdogWarnCount` (default 1) |
| Uncorrected FEC | `fec_uncorrected` | `codewords` | ≥ `fecUncorrectedWarnCount` (default 1) |
| Rail Skew | `rail_skew_pct` | `%` | ≥ `railSkewWarnPct` (default 20) |

Missing domain → tile status **Not covered**, value `—`, never `0`.

## 7. Honest coverage rules

- Unqualified OTel `sourceKind`s are skipped in `auto`. Explicit opt-in of an unqualified kind records a complete outcome with detail "unqualified until live readback" and **Not covered** rows — it never searches, never reports **None observed**, never **OK**.
- Counter-reset / single-sample rates stay undefined (**Not covered**), matching `metricsRunner.ts` `clampNonNegativeRate`.
- UFM Prometheus is last-sample-only at the exporter; Splunk history is the time series. Do not claim exporter-side range queries.
- Never project `_raw`, credentials, SNMP communities, SQL, cookies, `src_user`, `dest_user`.
- Do not sum RDMA, UFM, Hyperfabric, and OpenConfig counters into one "fabric drop" total.

## 8. PseudoCo validation intent

PseudoCo (`se_demo_readonly`, scope `pseudoco-dc1`) currently has NX-OS DME, ND, Stream, SC4S syslog, FTD, and TeaStore OTel traces. It is **not** expected to have GPU RDMA exporters, UFM, SONiC gNMI, or Hyperfabric. Live validation therefore:

1. Confirm the hub card and lens load without issuing searches until Investigate.
2. Grep SC4S `cisco:ios` / `cisco:dc:nexus9k:syslog` for PFC watchdog / FEC / RoCE text.
3. Grep metrics indexes (`mcatalog`) for `rdma_*`, `PortXmitWait*`, `openconfig.qos*`.
4. Record whatever is present. Absent domains stay **Not covered**. That is a successful honest result, not a product failure.

## 9. References

- NVIDIA mlx5 Linux counters: https://enterprise-support.nvidia.com/s/article/understanding-mlx5-linux-counters-and-status-parameters
- NVIDIA UFM high-frequency telemetry: https://networking-docs.nvidia.com/ufmenterpriseum/62320/high-frequency-primary-telemetry-fields
- NVIDIA UFM Prometheus endpoint: https://networking-docs.nvidia.com/ufmtelemetryum/1.27.1/prometheus-endpoint-support.md
- Cisco Nexus 9000 PFC watchdog: NX-OS QoS Configuration Guide 10.5(x) / 10.6(x)
- Cisco RoCE over NX-OS VXLAN: https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/roce-storage-implementation-over-nxos-vxlan-fabrics.html
- SONiC PFC Watchdog Design: https://github.com/sonic-net/SONiC/wiki/PFC-Watchdog-Design
- Hyperfabric API `/nodes/{id}/counters` PFC fields: `docs/research/hyperfabric-capabilities.md`
- Cisco DC Networking 2.0.10 Hyperfabric sourcetypes: `research/extracted/cisco-dc-networking_2010/.../default/props.conf`
- Atlas OTel streaming: `docs/operators/otel-streaming-telemetry.md`
- Atlas OTel network collectors: `docs/operators/otel-network-collectors.md`
