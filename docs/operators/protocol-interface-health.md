# Operator Guide: Interface & Link Health (`interface_health`)

The **Interface & Link Health** lens surfaces switch and campus interface administrative/operational state mismatches (`admin=up` with `oper=down`), CRC/FCS/symbol/input/output errors, discards/drops, link utilization, and `ETHPORT` / `TRANSCEIVER` link-flap and optical DOM events per `(device, interface)` across a bounded UTC window.

## 1. Supported Data Sources

| `sourceKind` | Sourcetypes / Index | Collector | Coverage & Caveats |
| --- | --- | --- | --- |
| `auto` (default) / `dme` | `cisco:dc:nexus9k:dme`, `cisco:dc:nd:*` | Cisco DC Networking App (2.0.10+) | Full counter and state coverage (`l1PhysIf`, `ethpmPhysIf`, `rmonEtherStats`, `rmonIfIn`, `rmonIfOut`). Cumulative RMON counters compute window deltas across `>= 2` snapshots. |
| `auto` (default) / `syslog` | `cisco:ios`, `cisco:aci` (SC4S), `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog` | SC4S (recommended) or UDP syslog TA | Link flaps (`ETHPORT-5-IF_DOWN_*`, `ETHPORT-5-IF_UP`), interface errors (`ETHPORT-3-IF_ERROR_*`), and optical DOM warnings (`TRANSCEIVER-4-DOM_*`). Syslog-only rows never display fake zeros or green `ok`. |
| `aci_class` (opt-in) | `cisco:dc:aci:class`, `cisco:dc:aci:health` | Cisco DC Networking APIC inputs | Joins the latest `l1PhysIf` admin state and `ethpmPhysIf` operational state per controller, pod, node and interface within the requested window. Set the profile observer to the indexed `apic_host`. Missing counters remain uncovered. [Cisco Validated replay](../validation/CV_FABRIC_PROTOCOLS.md) |
| `sc4snmp_metrics` | `netmetrics` metrics index (`sc4snmp.IF-MIB.*`) | SC4SNMP (`splunk-connect-for-snmp`) | Dual-shape `| mstats` on `ifHCInOctets`, `ifHCOutOctets`, `ifHighSpeed`, `ifInErrors`, `ifOutErrors`, `ifInDiscards`, `ifOutDiscards`. Enables `24h` and `7d` metrics window presets. **Single-poll / counter-reset caveat:** `rate()` requires `>= 2` non-reset samples; negative counter-reset rates or missing directions render as **Not covered**, never synthetic `0%`, and missing-direction rows never mark `ok`. |
| `catalyst_interface` | `cisco:dnac:devicehealth:interface` | Cisco Enterprise Networking Add-on (4.0.60) | `DeviceName`, `InterfaceName`, `AdminStatus`, `InterfaceStatus`, `Speed`, `RxError`/`TxError`, `RxDiscards`/`TxDiscards`, `RxUtilization`/`TxUtilization`. Omits `RxRate`/`TxRate` due to unverified TA rate units. |
| `meraki_switch` | `meraki:switchportsbyswitch`, `meraki:switchportsoverview`, `meraki:wirelessdevicesethernetstatuses` | Cisco Meraki Add-on (3.5.0) | Port enable state (`enabled`), negotiated speed (`speedMbps`), optional `usage`, and wireless Ethernet/switchport overview status. Hardware error and discard counters are **Not covered**; config-only snapshots without operational status stay `not_covered`. |
| `sflow_phy` | `stream:sflow` | Splunk App for Stream (8.1.6) | Physical-layer IEEE 802.3 counters (`dot3_stats_fcs_errs`, `dot3_stats_symbol_errors`), interface input/output errors, and discards. Never selects `http_url`, `src_user`, or `dest_user`. |
| `arista_telemetry` | Unqualified (Splunkbase 1918) | Arista Networks Telemetry TA (unextracted) | **Fail-closed `not_covered`**: archive `1918` is `pending_authenticated_download` in `research/package-manifest.json`; no sourcetypes or fields are invented until archive extraction and live readback. |
| `cisco_os` (opt-in, **UNQUALIFIED**) | OTel `ciscoosreceiver` metrics | `splunk-otel-collector` v0.164+ (`clusterReceiver` only) | **Fail-closed `not_covered` until live readback.** Schema flag `CISCO_OS_INTERFACE_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. SSH `key_file` auth only. See [otel-network-collectors](otel-network-collectors.md). |
| `gnmi` (opt-in, **UNQUALIFIED**) | OpenConfig gNMI interface counters | `splunk-otel-collector` `gnmi` / `gnmireverse` | **Fail-closed `not_covered` until live multi-vendor readback.** Schema flag `GNMI_INTERFACE_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. See [otel-streaming-telemetry](otel-streaming-telemetry.md). |

## 2. SC4SNMP `| mstats` Dual-Shape Contract & `adm_ifmib_capacity`

When all active profiles in the scope use `sourceKind: "sc4snmp_metrics"`:

1. **Summary query (`runBoundedMetricsSummary`):** Emits `| mstats` with **no `span=`**, ranks by `ifInOctets_rate` (`| sort 0 - ifInOctets_rate | head 257`), and bounds up to 256 ports.
2. **Trend sparkline query (`runBoundedMetricsTrend`):** Selects up to 8 top-ranked entities (`<= 8` `entityValues`) and auto-scales `span=` to keep `<= 32` time buckets for KPI sparklines.
3. **64-bit Utilization Formula:** `(rate_bytes_per_sec * 8) / (ifHighSpeed_mbps * 1e6) * 100`, guarded by `clampNonNegativeRate`.
4. **Single-Poll Burst & Counter-Reset Caveat:** A single SC4SNMP poll inside a short UTC window cannot produce `rate()`, and an SNMP counter wrap/reboot yields a negative `rate()`. Both clamp to `undefined` and display **Not covered** instead of `0%`. Use the `24h` / `7d` metrics presets (enabled only for metrics-only scopes) when investigating long-interval capacity trends.
5. **Macro Reference:** Server-side IF-MIB capacity macro `adm_ifmib_capacity` (referencing `` `adm_index_netmetrics` `` in `macros.conf`) uses `rate("sc4snmp.IF-MIB.ifHCInOctets")` / `ifHCOutOctets` with `BY host,ifIndex,ifName` and no sourcetype filter. It stays fail-closed until `adm_index_netmetrics` is configured for your environment.

## 3. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "interface_health"` under a scope (for example `dc-east` or `campus-net`):

```json
{
  "id": "intf-campus-sc4snmp",
  "lens": "interface_health",
  "scope": "campus-net",
  "index": "netmetrics",
  "label": "Campus SC4SNMP IF-MIB",
  "extra": {
    "sourceKind": "sc4snmp_metrics",
    "errorWarnCount": 1,
    "discardWarnCount": 10,
    "utilizationWarnPct": 80
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourceKind` | `"dme" \| "syslog" \| "auto" \| "sc4snmp_metrics" \| "catalyst_interface" \| "meraki_switch" \| "arista_telemetry" \| "sflow_phy" \| "cisco_os" \| "gnmi"` | `"auto"` | Exact enum only. `cisco_os` and `gnmi` are opt-in and fail closed until live readback. |
| `errorWarnCount` | integer (errors) | `1` | `[1, 1000000]` |
| `discardWarnCount` | integer (discards) | `10` | `[1, 1000000]` |
| `flapWarnCount` | integer (flaps) | `2` | `[1, 1000]` |
| `utilizationWarnPct` | number (%) | `80` | `(0, 100]` |

Unknown keys or out-of-range values fail closed at profile validation time.

## 4. Field Grounding & Security Boundaries

- **TA Sources:** `research/extracted/cisco-dc-networking_2010/`, `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/`, `research/extracted/cisco-meraki-add-on-for-splunk_350/`, and `research/extracted/splunk-app-for-stream_816/`.
- **Server-side projection:** All event searches emit `| head <maxRows + 1>` before `| table <allowlisted fields>` (`LENS_FIELD_ALLOWLISTS.interface_health`), dropping `_raw` and non-allowlisted fields server-side.
- **Sensitive field exclusion:** `sflow_phy` never selects `http_url`, `src_user`, or `dest_user`; syslog searches exclude `AUTH`, `AUTHPRIV`, `AAA`, `VSHD_SYSLOG_CONFIG_I`, and `CFGLOG_LOGGEDCMD`.
- **Role scoping:** Per `splunk_app/splunk_adm/metadata/default.meta`, `adm_protocol_profiles` grants read access to `adm_investigate`, `adm_viewer`, `admin`, and `sc_admin`, and write access only to `admin` and `sc_admin`.

## 5. Verification Checklist

1. Verify telemetry is landing in the target index:
   - SC4SNMP: `| mstats rate("sc4snmp.IF-MIB.ifHCInOctets") AS ifInOctets_rate latest("sc4snmp.IF-MIB.ifHighSpeed") AS ifHighSpeed WHERE index=netmetrics BY host ifName ifIndex | head 5`
   - Catalyst: `index=<index> sourcetype="cisco:dnac:devicehealth:interface" | head 5 | table _time DeviceName InterfaceName AdminStatus InterfaceStatus RxUtilization TxUtilization RxError TxError`
   - Meraki: `index=<index> (sourcetype="meraki:switchportsbyswitch" OR sourcetype="meraki:wirelessdevicesethernetstatuses") | head 5`
   - sFlow PHY: `index=<index> sourcetype="stream:sflow" (dot3_stats_fcs_errs=* OR dot3_stats_symbol_errors=*) | head 5 | table _time host interface_name dot3_stats_fcs_errs dot3_stats_symbol_errors`
2. Open **Application Atlas → Protocols → Interface & Link Health**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm `24h`/`7d` window presets appear only for metrics-only (`sc4snmp_metrics`) scopes, missing directions display **Not covered**, and `arista_telemetry` reports `not_covered` while unqualified.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (Link state + RMON counters via Cisco DCN 2.0.10 DME); `sc4snmp_metrics`, `catalyst_interface`, `meraki_switch`, `sflow_phy`, `arista_telemetry`, `cisco_os`, and `gnmi` remain **unverified live**.
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** Bounded `_index_earliest`/`_index_latest` DME snapshot queries (`| head 2056` with earliest/latest edge dedupe for RMON counters plus bounded `dme_state` fallback for `l1PhysIf`/`ethpmPhysIf`) surface both admin/oper link state and RMON counters across all 6 Nexus switches (`206` interfaces inspected, real `admin up / oper down` mismatches flagged with natural interface sorting `eth1/1`..`eth1/9`, `eth1/10`..`eth1/20` in Overview and Matrix). Filtering by **Device** and **Interface** isolates a single port (`1 of 1`) below the row cap.
