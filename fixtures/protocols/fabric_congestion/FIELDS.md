# `fabric_congestion` Synthetic Fixture Field Grounding

All Cisco Nexus Dashboard, MSO/NDO, Hyperfabric, and MDS SAN fields in `fixtures/protocols/fabric_congestion/` are grounded in `research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf`, `default/savedsearches.conf`, `bin/cisco_dc_nd_managed.py`, `bin/cisco_nexus_hyperfabric.py`, `bin/cisco_mds_san.py`, `docs/research/hyperfabric-capabilities.md`, and `LENS_FIELD_ALLOWLISTS.fabric_congestion` (`frontend/src/protocols/shared/fields.ts`).

## 1. Nexus Dashboard Congestion, Anomalies, and MSO (`nd_congestion.ndjson`)

- **`cisco:dc:nd:congestion`**:
  - Grounded in `research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf` (`[cisco:dc:nd:congestion]`, line 240+) and `bin/cisco_dc_nd_managed.py`.
  - Fields: `nd_host`, `fabricName`, `switchName`, `interfaceName`, `counterName` (`congestionScore`, `pfcPauseCount`, `ecnMarkedCount`, etc.), `counterNameLabel`, `event_value`, `units`, `operStatus`, `nodeName`, `event_timestamp`.
  - Projected into allowlisted `fabric`, `switch`, `interface`, `subsystem`, `pfc_count`, `ecn_count`, `pause_frames`, `queue_drops`, `congestion`, `sourceKind`.
- **`cisco:dc:nd:anomalies` & `cisco:dc:nd:advisories`**:
  - Grounded in `props.conf`, `savedsearches.conf`, and `default/data/ui/views/anomalies.xml`.
  - Fields: `nd_host`, `fabricName`, `anomalyScore` / `advisoryScore`, `anomalyStr` / `advisoryStr`, `title`, `category`, `severity` (`nd_native_severity`), `nodeNames{}`, `entityName`, `cleared`.
  - PFC/ECN/B2B-zero counters are **not collected** by anomaly/advisory feeds and remain `Not covered`.
- **`cisco:dc:nd:mso`**:
  - Grounded in `props.conf` and `default/data/ui/views/mso_overview.xml`.
  - Fields: `mso_host`, `apic_host`, `mso_site_id`, `name`, `health_score`, `faults_count{}`, `faults_type{}`, `faults_message{}`, `templates_tenants`, `mso_api_endpoint`.
  - MSO health/fault records are strictly isolated from packet-drop or PFC counters (`Not covered`).

## 2. Hyperfabric & MDS SAN (`hyperfabric_mds.ndjson`)

- **Cisco Nexus Hyperfabric** (`cisco:dc:hyperfabric:inventory`, `cisco:dc:hyperfabric:performance`, `cisco:dc:hyperfabric:notification`):
  - Grounded in `props.conf` (`[cisco:dc:hyperfabric:*]`), `bin/cisco_nexus_hyperfabric.py`, and `docs/research/hyperfabric-capabilities.md`.
  - Fields: `fabric_name`, `fabric_id`, `node_name`, `device_id`, `resource_type`, `severity`, `type`, `signature`, `description`, `vendor.*`.
  - **Unverified in a deployed feed**: exact `vendor.*` nested subkeys for PFC pause and ECN marking counters in `/counters` payloads are inferred from `docs/research/hyperfabric-capabilities.md` (which documents PFC counters in `/counters`) and have not yet been verified against a live Hyperfabric tenant export. Inventory-only rows without counter subkeys render `Not covered`.
- **Cisco MDS 9000 SAN & SAN Analytics** (`cisco:dc:mds:congestion`, `cisco:dc:mds:san_analytics`, `cisco:dc:mds:alarm`, `cisco:dc:mds:performance`):
  - Grounded in `props.conf`, `savedsearches.conf` (line 1210: `vendor.txWait`, `vendor.creditLoss`), and `bin/cisco_mds_san.py` / `cisco_mds_san_model.py`.
  - Fields: `resource_type` (`congested_device`, `congested_isl`, `san_top_n_sample`, `san_alarm`, `san_pm_collection`), `fabric_db_id`, `resource_id`, `vendor.fabricName`, `vendor.switchName`, `vendor.interfaceName`, `vendor.vsan`, `vendor.txWait`, `vendor.creditLoss`, `vendor.alarmType`, `vendor.description`.
  - Strictly isolated from Ethernet PFC/ECN and ACI/ND (`sourceKind="mds"`); Ethernet `pfc_count` and `ecn_count` remain `Not covered` on MDS rows.

## 3. Arista Telemetry TA (`1918`) LANZ — UNQUALIFIED (`arista_lanz_unverified.ndjson`)

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `1918` (`Arista Networks Telemetry For Splunk`, target `2.0.2`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 1918: https://splunkbase.splunk.com/app/1918
  - Arista EOS Latency Analyzer (LANZ) documentation: https://www.arista.com/en/um-eos/eos-latency-analyzer-lanz
- **Fail-closed behavior**: The `arista_lanz` path only projects pre-allowlisted fields (`lanz_queue`, `lanz_latency`, `queue_drops`, `pfc_count`, `ecn_count`, `queue`, `switch`, `device`, `interface`, `port`, `fabricName`) and never invents ungrounded LANZ metric names. Events lacking those fields render `Not covered`.
- **Units (unverified against TA 1918):** public Arista LANZ documentation reports queue depth as buffer entries and latency in nanoseconds. Atlas labels those units in the drawer and does not convert or rescale the raw numbers.

### Excluded Fields

`_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `payload`, and row-expansion user identifiers are never projected (`buildAllowedFieldsClause("fabric_congestion", ...)` and `projectRowToLensAllowlist("fabric_congestion", ...)`).
