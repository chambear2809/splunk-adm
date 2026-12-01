# `ai_fabric` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/ai_fabric/` are strictly bounded to `LENS_FIELD_ALLOWLISTS.ai_fabric` (`frontend/src/protocols/shared/fields.ts`). Opt-in OTel `| mstats` paths stay **UNQUALIFIED** until live Splunk readback flips the schema flags in `frontend/src/protocols/lenses/ai_fabric/validate.ts`. Research contract: `docs/research/ai-fabric-telemetry.md`.

## 1. Cisco Hyperfabric (`hyperfabric_pfcwd.ndjson`)

- **Sourcetypes:** `cisco:dc:hyperfabric:performance`, `cisco:dc:hyperfabric:notification`.
- **Grounded in:** `research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf` (`[cisco:dc:hyperfabric:*]`), `bin/cisco_nexus_hyperfabric.py`, and `docs/research/hyperfabric-capabilities.md`.
- **Projected fields:** `fabric` / `fabric_name`, `device` / `node_name`, `interface`, `rail`, `subsystem`, `pfc_watchdog`, `fec_uncorrected`, `signature`, `descr`, `severity`, `sourceKind`.
- **Unverified in a live tenant:** nested `vendor.*` PFC watchdog / FEC / speed subkeys. Fixtures use flattened allowlisted names matching the adapter `| eval` projection, not invented nested keys.
- Inventory/notification rows without PFC watchdog or FEC counters remain **Not covered** for those signals.

## 2. NX-OS / IOS syslog (`nxos_pfcwd_syslog.ndjson`)

- **Sourcetypes:** `cisco:ios` (SC4S) and `cisco:dc:nexus9k:syslog` (lab UDP fallback).
- **Pinned mnemonic:** `QOS-2-PFC_WATCHDOG_QUEUE_SHUT` from Cisco Nexus 9000 PFC watchdog documentation. **Unverified against PseudoCo** until live grep.
- **Search text:** QOS / PFCWD / PFC_WATCHDOG / uncorrected FEC only. Never AUTH/AAA/VSHD.
- **Projected fields:** `device`, `switch`, `host`, `interface`, `rail`, `mnemonic` / `mnemonics`, `category`, `pfc_watchdog`, `syslog_msg`, `descr`.
- Link-up `ETHPORT-5-IF_UP` rows are operational noise and must not be treated as PFC watchdog coverage.

## 3. GPU NIC RDMA — UNQUALIFIED (`gpu_nic_rdma_unverified.ndjson`)

- **Qualification status:** **UNQUALIFIED.** `AI_FABRIC_RDMA_SCHEMA_QUALIFIED = false`.
- **Pinned vendor documentation:** NVIDIA mlx5 `/sys/class/infiniband/*/ports/*/hw_counters` (`out_of_sequence`, `packet_seq_err`, `local_ack_timeout_err`, `rnr_nak_retry_err`, `np_cnp_sent`, `np_ecn_marked_roce_packets`, `rp_cnp_handled`) and `rdma_exporter` `rdma_<counter>_total`.
- **`| mstats` metrics:** `rdma_out_of_sequence_total`, `rdma_packet_seq_err_total`, `rdma_local_ack_timeout_err_total`, `rdma_rnr_nak_retry_err_total`, `rdma_np_cnp_sent_total`, `rdma_np_ecn_marked_roce_packets_total`, `rdma_rp_cnp_handled_total`.
- **Dimensions:** `host`, `device`, `port`.
- Fail-closed: opt-in `sourceKind="gpu_nic_rdma"` records **Not covered** and never searches until live readback.

## 4. NVIDIA UFM / InfiniBand — UNQUALIFIED (`nvidia_ufm_unverified.ndjson`)

- **Qualification status:** **UNQUALIFIED.** `AI_FABRIC_UFM_SCHEMA_QUALIFIED = false`.
- **Pinned vendor documentation:** UFM Enterprise high-frequency telemetry and UFM Telemetry Prometheus endpoint (`PortXmitWaitExtended`, `SymbolErrorCounterExtended`, `VL15DroppedExtended`, `LinkDownedCounterExtended`, `PortRcvErrorsExtended`).
- The exporter is last-sample-only; Atlas stores history in Splunk and does not claim exporter-side range queries.

## 5. SONiC / OpenConfig gNMI — UNQUALIFIED (`sonic_gnmi_unverified.ndjson`)

- **Qualification status:** **UNQUALIFIED.** `AI_FABRIC_GNMI_SCHEMA_QUALIFIED = false`.
- **Pinned OpenConfig metric names used in `| mstats`:** `openconfig.qos.interfaces.queue.dropped-pkts`, `openconfig.qos.interfaces.queue.transmit-pkts`, `openconfig.qos.interfaces.queue.ecn-marked-pkts`, `openconfig.interfaces.ethernet.fec.uncorrected-words`, `openconfig.interfaces.ethernet.fec.corrected-words`, `openconfig.interfaces.interface.speed`.
- SONiC `PFC_WD_QUEUE_STATS_*` is **not** a standard OpenConfig path and stays **Not covered** until a live gNMI dump maps it.
- Third-party AI fabric (`third_party_ai`) reuses the same OpenConfig names and the same fail-closed flag.

## 6. Cisco Streaming MDT (`yang_grpc`) — UNQUALIFIED (no live fixture dump)

YANG-derived identifiers remain **unverified**: `Cisco-NX-OS-device.System.qos-items.pfcwd-items.watchdogCount`, `Cisco-NX-OS-device.System.intf-items.phys-items.fecUncorrected`, `Cisco-NX-OS-device.System.qos-items.queuing-items.ecnMarked`. Do not dispatch until `AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED` is true.

### Excluded Fields

`_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `payload`, `src_user`, `dest_user`, and credentials are never projected (`buildAllowedFieldsClause("ai_fabric", ...)` and `projectRowToLensAllowlist("ai_fabric", ...)`).
