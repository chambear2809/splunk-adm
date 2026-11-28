# `optics_hardware` Synthetic Fixture Field Grounding

All SC4SNMP, Meraki, Catalyst Center, and Arista 1918 fields in `fixtures/protocols/optics_hardware/` are grounded in `LENS_FIELD_ALLOWLISTS.optics_hardware` (`frontend/src/protocols/shared/fields.ts`), RFC 3433 (`ENTITY-SENSOR-MIB`), `CISCO-ENTITY-SENSOR-MIB`, `CISCO-ENVMON-MIB`, `HOST-RESOURCES-MIB`, `research/extracted/cisco-meraki-add-on-for-splunk_350/Splunk_TA_cisco_meraki/`, `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/`, and `research/package-manifest.json`.

## 1. SC4SNMP Optical DOM & Chassis Sensors (`sc4snmp_optics.ndjson`)

- **Collector**: SC4SNMP (`splunk-connect-for-snmp`) writing to a Splunk metrics index (configured via `adm_index_netmetrics` / `profile.index`).
- **RFC 3433 `ENTITY-SENSOR-MIB` & `CISCO-ENTITY-SENSOR-MIB`**:
  - `sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue` / `sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorValue` -> `entPhySensorValue`
  - `sc4snmp.ENTITY-SENSOR-MIB.entPhySensorType` / `entSensorType` -> `entPhySensorType` (`6` = watts, `8` = celsius, `14` = dBm per `CISCO-ENTITY-SENSOR-MIB`, `3`/`4` = voltsAC/voltsDC)
  - `sc4snmp.ENTITY-SENSOR-MIB.entPhySensorScale` / `entSensorScale` -> `entPhySensorScale` (`1` = yocto `10^-24` ... `8` = milli `10^-3`, `9` = units `10^0` ... `17` = yotta `10^24`)
  - `sc4snmp.ENTITY-SENSOR-MIB.entPhySensorPrecision` / `entSensorPrecision` -> `entPhySensorPrecision` (`-8..9`)
  - `sc4snmp.ENTITY-SENSOR-MIB.entPhySensorOperStatus` / `entSensorStatus` -> `entPhySensorOperStatus` (`1` = ok, `2` = unavailable, `3` = nonoperational)
  - **Scaling formula**: `scaledValue = entPhySensorValue * 10^((entPhySensorScale - 9) * 3 - entPhySensorPrecision)` (for `watts(6)`, `dBm = 10 * log10(watts * 1000)`).
  - **Fail-closed guarantees**:
    - If `entPhySensorScale` OR `entPhySensorPrecision` is missing, the optical reading is **Not covered** (never synthetic `0 dBm` or `0°C`).
    - Standard `ENTITY-SENSOR-MIB` lacks optical alarm/warning threshold tables; when threshold MIBs are absent, non-faulted optical rows render **Not covered** (`status: "not_covered"`), never `ok`.
- **Chassis Health (`CISCO-ENVMON-MIB`, `HOST-RESOURCES-MIB`)**:
  - `sc4snmp.CISCO-ENVMON-MIB.ciscoEnvMonSupplyState` -> `psu_status` (`1` = normal, `2` = warning, `3` = critical, `4` = shutdown, `5` = notPresent, `6` = notFunctioning)
  - `sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad` -> `cpu_pct` (`0..100`)
  - `sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed` -> `mem_pct` (`0..100` when normalized, raw units otherwise without faking `%`)
- **Dimensions**: strictly allowlisted (`host`, `entPhysicalName`, `ifName`, `ifIndex`, `metric_name`, `transceiver`, `device`).

## 2. Cisco Meraki Transceivers & Power Modules (`meraki_optics.ndjson`)

- **Grounded in `research/extracted/cisco-meraki-add-on-for-splunk_350/Splunk_TA_cisco_meraki/`**:
  - `default/props.conf` lines 510–537: `[meraki:powermodulesstatusesbydevice]` and `[meraki:portstransceiversreadingshistorybyswitch]`, both `KV_MODE = JSON`.
  - `bin/cisco_meraki_power_modules_statuses_by_device.py` & `bin/cisco_meraki_connect.py:983–994`: calls `getOrganizationDevicesPowerModulesStatusesByDevice`.
  - `bin/cisco_meraki_switch_xcvr_readings_history.py` & `bin/cisco_meraki_rest_calls.py:8–10`: calls `/organizations/{organization_id}/switch/ports/transceivers/readings/history/bySwitch`.
- **Grounded top-level & Cisco Meraki Dashboard API v1 fields**:
  - Top-level: `serial`, `name`, `model`, `ts`, `network.id` (unverified nested), `port.portId` (unverified nested), `transceiver.{vendor,partNumber,serial}` (unverified nested), `readings[]{metric,value,unit,thresholds}` (unverified nested), `slots[]{slot,model,serial,status}` (unverified nested).
  - **Unverified in a deployed feed**: nested JSON keys (`slots{}.slot`, `slots{}.status`, `slots{}.model`, `port.portId`, `transceiver.*`, `readings{}.metric`, `readings{}.value`, `readings{}.thresholds`) are grounded in Meraki Dashboard API v1 specifications (`meraki_custom_endpoints.json:1235–1255,3253–3284`) and have not yet been observed in a live deployed Meraki feed.
  - Explicitly excluded: `meraki:wirelessdevicespacketlossbydevice` and `packet_loss` (owned by `wireless_rf`), and `http_url`.

## 3. Cisco Catalyst Center Device Health & Issues (`catalyst_health.ndjson`)

- **Grounded in `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/`**:
  - `default/props.conf` lines 370–418 (`[cisco:dnac:devicehealth]`, `INDEXED_EXTRACTIONS = JSON`), lines 456–496 (`[cisco:dnac:issue]`, `INDEXED_EXTRACTIONS = JSON`).
  - `bin/cisco_catalyst_dnac_devicehealth.py` lines 705–795: `DeviceName`, `IpAddress`, `SerialNumber`, `Reachability`, `OverallHealth`, `CPUUtilization`, `MemoryUtilization`, `LastUpdateTime`.
  - `bin/cisco_catalyst_dnac_issue.py` lines 764–780: `IssueID`, `IssueSpecificCategory`, `IssueSpecificName`, `IssueSpecificDescription`, `IssueSpecificSummary`, `IssueSpecificEntityValue`, `IssueSpecificSeverity`, `IssueSpecificPriority`, `IssueSpecificTimestamp`.
- **Coverage rule**: Catalyst `devicehealth` and `issue` events do not include optical Rx/Tx dBm readings; optical dBm remains **Not covered** on Catalyst-only rows unless the event explicitly carries DOM numbers in allowlisted fields.

## 4. Arista Telemetry TA (`1918`) Optical DOM & Table Scale — UNQUALIFIED (`arista_dom_unverified.ndjson`)

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `1918` (`Arista Networks Telemetry For Splunk`, target `2.0.2`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 1918: https://splunkbase.splunk.com/app/1918
  - Arista EOS Transceiver DOM documentation: https://www.arista.com/en/um-eos/eos-ethernet-ports-and-transceivers
- **Fail-closed behavior**: `arista_dom` uses conservative sourcetype `arista:eos:optics`, projects only pre-allowlisted fields (`dom_rx_power`, `dom_tx_power`, `dom_temp`, `dom_voltage`, `psu_status`, `fan_status`, `cpu_pct`, `mem_pct`, `transceiver`, `interface`, `ifName`, `serial`, `descr`), never invents ungrounded Arista 1918 field names, and marks missing DOM thresholds as **Not covered** (never `ok`).

### Excluded Fields

`_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `payload`, `http_url`, `packet_loss`, and row-expansion user identifiers are never projected (`buildAllowedFieldsClause("optics_hardware", ...)` and `projectRowToLensAllowlist("optics_hardware", ...)`).
