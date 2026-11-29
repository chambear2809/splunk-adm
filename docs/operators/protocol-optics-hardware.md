# Operator Guide: Optical DOM & Chassis Hardware (`optics_hardware`)

The **Optics & Hardware** lens surfaces transceiver digital optical monitoring (DOM Rx/Tx power in dBm, temperature, voltage), power supply unit (PSU) faults and redundancy loss, fan/thermal alerts, and chassis CPU/memory pressure per `(device, subsystem)` across a bounded UTC window.

## 1. Supported Data Sources

| `sourceKind`                         | Sourcetypes / Index                                                                                                                                                      | Collector                                      | Coverage & Caveats                                                                                                                                                                                                                                                                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sc4snmp_metrics` (primary)          | Metrics index (`adm_index_netmetrics`, `sc4snmp.ENTITY-SENSOR-MIB.*`, `sc4snmp.CISCO-ENTITY-SENSOR-MIB.*`, `sc4snmp.CISCO-ENVMON-MIB.*`, `sc4snmp.HOST-RESOURCES-MIB.*`) | SC4SNMP (`splunk-connect-for-snmp`)            | Uses dual-shape `                                                                                                                                                                                                                                                                                                                     | mstats`via`metricsRunner.ts`(enables`24h`and`7d`presets when all active profiles are`sc4snmp_metrics`). Applies RFC 3433 `entPhySensorScale` (`1..17`) and `entPhySensorPrecision`. Missing scale/precision or absent DOM threshold MIBs render **Not covered**, never synthetic `0 dBm`or green`OK`. |
| `meraki_optics`                      | `meraki:portstransceiversreadingshistorybyswitch`, `meraki:powermodulesstatusesbydevice`                                                                                 | Cisco Meraki Add-on (3.5.0)                    | `KV_MODE=JSON` transceiver DOM readings and per-slot PSU statuses (`powering`, `failed`, `disconnected`). Nested JSON keys (`slots{}.*`, `readings{}.*`, `port.portId`, `transceiver.*`) are grounded in Meraki TA & Dashboard API v1 docs and remain unverified in a live feed. Excludes `meraki:wirelessdevicespacketlossbydevice`. |
| `catalyst_health`                    | `cisco:dnac:devicehealth`, `cisco:dnac:issue`                                                                                                                            | Cisco Enterprise Networking Add-on (4.0.60)    | Surfaces `CPUUtilization`, `MemoryUtilization`, `OverallHealth`, `Reachability`, and PSU/thermal/optic assurance issues. Optical Rx/Tx dBm stays **Not covered** on Catalyst-only rows unless the event explicitly provides numeric DOM fields.                                                                                       |
| `arista_dom`                         | `arista:eos:optics` (Unqualified — Splunkbase 1918)                                                                                                                      | Arista Networks Telemetry TA (unextracted)     | **Fail-closed / UNQUALIFIED**: archive `1918` is `pending_authenticated_download` in `research/package-manifest.json`. Projects only pre-allowlisted fields without inventing proprietary metric names; missing DOM thresholds render **Not covered**.                                                                                |
| `gnmi_dom` (opt-in, **UNQUALIFIED**) | OpenConfig transceiver DOM                                                                                                                                               | `splunk-otel-collector` `gnmi` / `gnmireverse` | **Fail-closed `not_covered` until live readback.** Schema flag `GNMI_DOM_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. See [otel-streaming-telemetry](otel-streaming-telemetry.md).                                                                                                                                          |
| `auto` (default)                     | All configured kinds on `profile.index`                                                                                                                                  | Mixed                                          | Queries each configured domain independently in strict isolation without cross-joins. `gnmi_dom` stays opt-in.                                                                                                                                                                                                                        |

## 2. SC4SNMP Smart Profiles & RFC 3433 `entPhySensorScale`

1. **Recommended SC4SNMP Smart Profiles:** Enable SNMP polling for:
   - `ENTITY-SENSOR-MIB` (`entPhySensorValue`, `entPhySensorType`, `entPhySensorScale`, `entPhySensorPrecision`, `entPhySensorOperStatus`)
   - `CISCO-ENTITY-SENSOR-MIB` (`entSensorValue`, `entSensorType`, `entSensorScale`, `entSensorPrecision`, `entSensorStatus`)
   - `CISCO-ENVMON-MIB` (`ciscoEnvMonSupplyState`)
   - `HOST-RESOURCES-MIB` (`hrProcessorLoad`, `hrStorageUsed`, `hrStorageSize`, `hrStorageType` — memory percentage requires `hrStorageType == hrStorageRam` / `.1.3.6.1.2.1.25.2.1.2` and fails closed to `unknown` when `hrStorageType` is absent)
     Point `profile.index` at your SC4SNMP metrics index (configured via `adm_index_netmetrics` in `macros.conf`).
2. **RFC 3433 Exponent Conversion:** `scaledValue = entPhySensorValue * 10^((entPhySensorScale - 9) * 3 - entPhySensorPrecision)` where `scale` maps `1=yocto (10^-24)` … `8=milli (10^-3)` … `9=units (10^0)` … `17=yotta (10^24)`. Watts (`entPhySensorType=6`) convert to dBm via `10 * log10(watts * 1000)`.
3. **Honest Absence Rules:**
   - If `entPhySensorScale` OR `entPhySensorPrecision` is missing, the optical reading renders **Not covered** — never `0 dBm` or `0°C`.
   - Standard `ENTITY-SENSOR-MIB` does not carry optical threshold tables. When threshold MIBs are absent, non-faulted optical rows remain **Not covered** (`not_covered`) rather than green `OK`.
4. **Dual-Shape `| mstats` Queries:** Summary queries omit `span=` and rank before `| head 257`. Trend sparklines query at most 8 hosts with auto-scaled `span=` keeping at most 32 buckets.

## 3. Meraki & Catalyst Center Inputs

- **Meraki (`meraki_optics`):** Enable `cisco_meraki_switch_xcvr_readings_history` (`meraki:portstransceiversreadingshistorybyswitch`) and `cisco_meraki_power_modules_statuses_by_device` (`meraki:powermodulesstatusesbydevice`) in `Splunk_TA_cisco_meraki`. Nested keys (`slots{}.*`, `readings{}.*`, `port.portId`, `transceiver.*`) are projected into flat allowlisted fields (`psu_status`, `dom_rx_power`, `dom_tx_power`, `dom_temp`, `dom_voltage`, `ifName`, `serial`, `transceiver`). Never consume `meraki:wirelessdevicespacketlossbydevice` here.
- **Catalyst Center (`catalyst_health`):** Uses `cisco:dnac:devicehealth` and `cisco:dnac:issue` from `TA_cisco_catalyst` (`4.0.60`). Maps CPU/memory utilization and PSU/fan/optical issue descriptions onto allowlisted hardware fields; optical dBm remains **Not covered** unless explicitly reported.

## 4. Arista Telemetry TA (`1918`) Status

Splunkbase App `1918` (`Arista Networks Telemetry For Splunk`) is `pending_authenticated_download` in `research/package-manifest.json` and is **UNQUALIFIED**. The `arista_dom` adapter path fails closed: it uses conservative `arista:eos:optics`, projects only pre-allowlisted fields, never invents proprietary metric names, and marks missing DOM thresholds as **Not covered**.

## 5. Profile Configuration (`adm_protocol_profiles`)

```json
{
  "id": "optics-dc-sc4snmp",
  "lens": "optics_hardware",
  "scope": "dc-east",
  "index": "netmetrics",
  "label": "DC East SC4SNMP DOM & Chassis",
  "extra": {
    "sourceKind": "sc4snmp_metrics",
    "rxWarnDbm": -12,
    "txWarnDbm": -10,
    "tempWarnC": 70,
    "cpuWarnPct": 85,
    "memWarnPct": 85
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key          | Type                                                                                                | Default  | Allowed Range                                                              |
| ------------ | --------------------------------------------------------------------------------------------------- | -------- | -------------------------------------------------------------------------- |
| `sourceKind` | `"auto" \| "sc4snmp_metrics" \| "arista_dom" \| "meraki_optics" \| "catalyst_health" \| "gnmi_dom"` | `"auto"` | Exact enum only. `gnmi_dom` is opt-in and fail closed until live readback. |
| `rxWarnDbm`  | integer (dBm)                                                                                       | `-12`    | `[-40, 10]`                                                                |
| `txWarnDbm`  | integer (dBm)                                                                                       | `-10`    | `[-40, 10]`                                                                |
| `tempWarnC`  | integer (°C)                                                                                        | `70`     | `[1, 120]`                                                                 |
| `cpuWarnPct` | integer (%)                                                                                         | `85`     | `[1, 100]`                                                                 |
| `memWarnPct` | integer (%)                                                                                         | `85`     | `[1, 100]`                                                                 |

Unknown keys, non-integer thresholds, or out-of-range values fail closed at profile validation time.

## 6. Field Grounding & Security Boundaries

- **Field allowlist:** Strictly bounded to `LENS_FIELD_ALLOWLISTS.optics_hardware` (`frontend/src/protocols/shared/fields.ts`).
- **Server-side cap and projection:** All event searches emit `| head <maxRows + 1>` before `| table <allowlisted fields>`, dropping `_raw` and non-allowlisted fields server-side.
- **Sensitive field exclusion:** Never selects `_raw`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `http_url`, or `packet_loss`.

## 7. Verification Checklist

1. Verify telemetry lands in the target index:
   - SC4SNMP: `| mstats latest("sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue") AS entPhySensorValue latest("sc4snmp.ENTITY-SENSOR-MIB.entPhySensorScale") AS entPhySensorScale latest("sc4snmp.ENTITY-SENSOR-MIB.entPhySensorPrecision") AS entPhySensorPrecision WHERE index=netmetrics BY host entPhysicalName ifName | head 5`
   - Meraki: `index=<index> (sourcetype="meraki:portstransceiversreadingshistorybyswitch" OR sourcetype="meraki:powermodulesstatusesbydevice") | head 5`
   - Catalyst: `index=<index> (sourcetype="cisco:dnac:devicehealth" OR sourcetype="cisco:dnac:issue") | head 5`
2. Open **Application Atlas → Protocols → Optics & Hardware**, select the scope and UTC window, and click **Investigate**.
3. Verify `24h` / `7d` presets appear only when every active scoped profile uses `sc4snmp_metrics`, sensors missing scale/precision/thresholds show **Not covered**, and PSU redundancy loss cues appear in the detail drawer.
