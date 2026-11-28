# Multi-Vendor Firewall & Virtual-Fabric Flow TAs (`2847`, `5402`, `6805`, `7523`, `2846`)

**Status:** optional, on-demand supplemental evidence. **UNQUALIFIED** in this release: all five Splunkbase packages (`2847`, `5402`, `6805`, `7523`, `2846`) are recorded as `pending_authenticated_download` in `research/package-manifest.json` and are not extracted under `research/extracted/`.

Every index macro ships as `index=unconfigured_optional` and every schema flag ships as `0`, so Application Atlas fails closed and dispatches zero searches until an administrator installs the TA, verifies a live feed, and explicitly qualifies the deployment.

## Supported Sources & Compatibility Helpers

| Capability / Helper | Splunkbase TA | Target Version | Sourcetypes (`UNQUALIFIED`) | Index Macro | Schema Flag | Observer Kind |
| --- | --- | --- | --- | --- | --- | --- |
| `juniper_traffic` | [Splunk Add-on for Juniper (`2847`)](https://splunkbase.splunk.com/app/2847) | `1.7.0` | `juniper:junos:firewall`, `juniper:junos:firewall:structured`, `netscreen:firewall` | `adm_index_juniper` | `adm_juniper_traffic_schema_qualified` | `juniper_firewall` |
| `checkpoint_traffic` | [CCX Unified Splunk Add-on for Checkpoint (`5402`)](https://splunkbase.splunk.com/app/5402) | `2.1.3` | `cp_log` *(single documented sourcetype)* | `adm_index_checkpoint` | `adm_checkpoint_traffic_schema_qualified` | `checkpoint_firewall` |
| `nsx_dfw_traffic` | [VMware NSX add-on (`6805`)](https://splunkbase.splunk.com/app/6805) | `1.0.5` | `vmware:nsx:dfw` *(UNQUALIFIED placeholder)* | `adm_index_nsx` | `adm_nsx_dfw_traffic_schema_qualified` | `nsx_dfw` |
| `pan_traffic` v4.0 compat | [Splunk Add-on for Palo Alto Networks (`7523`)](https://splunkbase.splunk.com/app/7523) | `4.0.0` | `pan:traffic` *(alongside legacy `2757`)* | `adm_index_pan` | `adm_pan_traffic_schema_qualified` | `pan_firewall` |
| `fortigate_traffic` v1.6.10 compat | [Fortinet FortiGate Add-On for Splunk (`2846`)](https://splunkbase.splunk.com/app/2846) | `1.6.10` | `fortigate_traffic` (1.6+), `fgt_traffic` (1.5) | `adm_index_fortigate` | `adm_fortigate_traffic_schema_qualified` | `fortigate_firewall` |

## What Allow, Deny, and NAT Mean (Review Focus #2)

- **Single-enforcer verdict only:** One record represents one traffic or DFW log line from one enforcer. `allow` (`allow`, `allowed`, `permit`, `accept`, `PASS`) and `deny` (`deny`, `denied`, `drop`, `dropped`, `reject`, `rejected`, `block`, `blocked`, `DROP`, `REJECT`) reflect **that device's reported decision only**. They never prove application success or what any other firewall along a path decided.
- **No dependency edges, no cross-sensor sums:** Records are `attribution: "context_only"`. Searches run strictly isolated per vendor (`juniper_traffic`, `checkpoint_traffic`, `nsx_dfw_traffic`) without `join`, `append`, or `multisearch`. Bytes and packet counts stay per-record and are never summed across sensors or combined with NetFlow/sFlow/Hubble.
- **NAT stays same-event translation:** `src_translated_ip`/`src_translated_port` and `dest_translated_ip`/`dest_translated_port` (plus `trandisp` / `natFlag` where reported) are displayed beside the reported 5-tuple as same-event translation evidence. A translated address is **never** treated as an endpoint identity or as a separate network hop. Wildcard `0.0.0.0`, `::`, and port `0` are treated as "not reported".
- **PAN-OS `7523` v4.0 vs legacy `2757`:** `normalizePanV4TrafficRow()` accepts v4.0 CIM field aliases (`src`, `dest`, `dvc`, `action` = `allowed`/`blocked`/`dropped`) alongside legacy `2757` fields (`src_ip`, `dest_ip`, `dvc_name`, `vendor_action`) and projects them onto the same `fw_*` columns.
- **FortiGate `2846` v1.6.10 vs `1.5`:** `normalizeFortigateV16TrafficRow()` accepts both `fortigate_traffic` (1.6+) and `fgt_traffic` (1.5) and disambiguates FortiOS raw `transport` (numeric SNAT port when paired with `transip`) from CIM `transport` (L4 protocol string).

## Installation and Qualification Steps

1. **Install the vendor TA on Splunk:**
   - **Juniper (`2847`):** Install `Splunk Add-on for Juniper` on search heads and parsing tier; route SRX `RT_FLOW` traffic to `juniper:junos:firewall`, `juniper:junos:firewall:structured`, or `netscreen:firewall`.
   - **Check Point (`5402`):** Install `CCX Unified Splunk Add-on for Checkpoint` and configure Check Point Log Exporter to write firewall logs as `cp_log`.
   - **VMware NSX (`6805`):** Install `VMware NSX add-on` for DFW syslog/flow events (`vmware:nsx:dfw`). Note: NSX IPFIX via Splunk Stream uses the separate `vmware_nsx_ipfix` profile ([sFlow & NSX IPFIX](sflow-evidence.md)).
   - **Palo Alto (`7523` v4.0) / FortiGate (`2846` v1.6.10):** Install on search heads and verify CIM Network Traffic extractions.
2. **Configure macros in `local/macros.conf`:**
   - Replace `index=unconfigured_optional` in `adm_index_juniper`, `adm_index_checkpoint`, `adm_index_nsx`, `adm_index_pan`, or `adm_index_fortigate` with reviewed literal lowercase index names (for example `index=juniper`).
3. **Register verified observer mappings (`adm_observer_scope`):**
   - Add one row per exact lowercase Splunk `host` with `mapping_status = verified`, the target routing `scope`, and the matching `observer_kind` (`juniper_firewall`, `checkpoint_firewall`, `nsx_dfw`, `pan_firewall`, or `fortigate_firewall`).
4. **Verify live fields before enabling schema flags:**
   - Compare sample allow, deny, SNAT, and DNAT sessions in the vendor console against the indexed CIM fields (`src_ip`/`src`, `dest_ip`/`dest`, `src_translated_ip`, `dest_translated_ip`, `transport`/`protocol`, `vendor_action`/`action`).
   - Only after verification, set `adm_juniper_traffic_schema_qualified`, `adm_checkpoint_traffic_schema_qualified`, `adm_nsx_dfw_traffic_schema_qualified`, `adm_pan_traffic_schema_qualified`, or `adm_fortigate_traffic_schema_qualified` to `1`.

## Limitations & Excluded Fields

- **Caps and late logs:** Searches inspect `[selection.start, selection.end + 3600s]`, cap inputs at `10,001` rows (`EVIDENCE_LIMITS.input`) and display at most `64` rows (`EVIDENCE_LIMITS.records`). Absence of visible records never proves traffic was absent or allowed.
- **Excluded fields:** `_raw`, `user`, `src_user`, `dest_user`, `url`, `http_url`, `cookie`, credentials, tokens, SQL text, and SNMP communities/varbinds are never projected in SPL or read by normalizers.
