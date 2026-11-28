# `multi-vendor-flows` Synthetic Fixture Field Grounding

**Qualification status: UNQUALIFIED.** None of the five Splunk add-ons (`2847` Juniper, `5402` Check Point, `6805` VMware NSX, `7523` Palo Alto v4.0, `2846` Fortinet FortiGate v1.6.10) is extracted under `research/extracted/` in this checkout (`research/package-manifest.json` lists all five as `pending_authenticated_download`). Therefore, every sourcetype and field contract below is **UNQUALIFIED** and fails closed (`index=unconfigured_optional`, `adm_*_schema_qualified=0`) until an operator inspects a live feed and sets the schema flag to `1`.

All IP addresses are RFC 5737 documentation space (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 lab ranges (`10.50.0.0/16`, `10.60.0.0/16`, `10.70.0.0/16`). Hostnames, serials, rule names, session IDs, and byte/packet counters are synthetic.

## Primary-Source References

| Capability / Helper | Splunkbase TA (pending download) | Target Version | Sourcetypes (`UNQUALIFIED`) | Official Documentation |
| --- | --- | --- | --- | --- |
| `juniper_traffic` | [Splunk Add-on for Juniper (`2847`)](https://splunkbase.splunk.com/app/2847) | `1.7.0` | `juniper:junos:firewall`, `juniper:junos:firewall:structured`, `netscreen:firewall` | [Juniper SRX Security Traffic Logging](https://www.juniper.net/documentation/us/en/software/junos/security-logging/topics/concept/security-traffic-logging-overview.html) · [Splunk CIM Network Traffic](https://docs.splunk.com/Documentation/CIM/latest/User/NetworkTraffic) |
| `checkpoint_traffic` | [CCX Unified Splunk Add-on for Checkpoint (`5402`)](https://splunkbase.splunk.com/app/5402) | `2.1.3` | `cp_log` *(single documented sourcetype; no secondary sourcetype guessed)* | [Check Point Log Exporter](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_LoggingAndMonitoring_AdminGuide/Content/Topics-LMG/Log-Exporter.htm) · [Splunk CIM Network Traffic](https://docs.splunk.com/Documentation/CIM/latest/User/NetworkTraffic) |
| `nsx_dfw_traffic` | [VMware NSX add-on (`6805`)](https://splunkbase.splunk.com/app/6805) | `1.0.5` | `vmware:nsx:dfw` *(UNQUALIFIED placeholder pending `6805` extraction)* | [Broadcom VMware NSX DFW Logging](https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/security/distributed-firewall/dfw-logging.html) · [Splunk CIM Network Traffic](https://docs.splunk.com/Documentation/CIM/latest/User/NetworkTraffic) |
| `pan_traffic` v4.0 helper | [Splunk Add-on for Palo Alto Networks (`7523`)](https://splunkbase.splunk.com/app/7523) | `4.0.0` | `pan:traffic` *(alongside legacy `2757`)* | [PAN-OS 11.1 Traffic Log Fields](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields) · [Splunk CIM Network Traffic](https://docs.splunk.com/Documentation/CIM/latest/User/NetworkTraffic) |
| `fortigate_traffic` v1.6.10 helper | [Fortinet FortiGate Add-On for Splunk (`2846`)](https://splunkbase.splunk.com/app/2846) | `1.6.10` | `fortigate_traffic` (1.6+), `fgt_traffic` (1.5) | [FortiOS 7.6 LOG_ID_TRAFFIC_STAT](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/20/20-log-id-traffic-stat) · [Splunk CIM Network Traffic](https://docs.splunk.com/Documentation/CIM/latest/User/NetworkTraffic) |

## CIM-Mapped Projected Columns (`fw_*`)

Because none of the five packages is locally extracted, `juniper_traffic`, `checkpoint_traffic`, and `nsx_dfw_traffic` do not invent proprietary raw field names. Searches project only CIM Network Traffic allow/deny/NAT columns onto the `fw_*` allowlist shared with `firewallTrafficEvidence.ts`:

| Projected column | Source expression (`2847` / `5402` / `6805`) | Honesty boundary |
| --- | --- | --- |
| `fw_src_ip`, `fw_src_port`, `fw_dest_ip`, `fw_dest_port` | `coalesce(src_ip,src)`, `src_port`, `coalesce(dest_ip,dest)`, `dest_port` | Pre-NAT / reported tuple at this single enforcer |
| `fw_nat_src_ip`, `fw_nat_src_port`, `fw_nat_dest_ip`, `fw_nat_dest_port` | `src_translated_ip`, `src_translated_port`, `dest_translated_ip`, `dest_translated_port` | Same-event translation evidence only; `0.0.0.0`, `::`, and port `0` treated as not reported; never endpoint identity or a separate hop |
| `fw_protocol` | `coalesce(transport,protocol)` | IANA number or lowercase protocol token |
| `fw_action` | `coalesce(vendor_action,action)` | Single-device verdict (`allow`, `deny`, or `not_reported`); unknown actions rejected fail-closed |
| `fw_rule`, `fw_application`, `fw_device_name`, `fw_session_id` | `rule`, `app`, `dvc`, `session_id` | Single-record context |
| `fw_ingress_interface`, `fw_egress_interface`, `fw_src_zone`, `fw_dest_zone` | `src_interface`, `dest_interface`, `src_zone`, `dest_zone` | Single-record context |
| `fw_duration`, `fw_bytes*`, `fw_packets*` | `duration`, `bytes`, `bytes_out`, `bytes_in`, `packets`, `packets_out`, `packets_in` | Never summed across distinct sensors or observers |

### Vendor-Specific Notes

- **Check Point (`5402`):** Uses only `cp_log` rather than guessing secondary sourcetypes. If a deployment routes Check Point Log Exporter events to another sourcetype, it remains fail-closed until verified against the extracted add-on.
- **VMware NSX DFW (`6805`):** Covers distributed firewall allow/deny syslog/flow events (`vmware:nsx:dfw`, UNQUALIFIED) separately from `vmware_nsx_ipfix` (`stream:netflow`). NSX DFW is hypervisor vNIC enforcement and typically emits no NAT translation.
- **PAN-OS `7523` v4.0 helper:** Accepts `pan:traffic` rows carrying either v4 CIM aliases (`src`, `dest`, `dvc`, `action` = `allowed`/`blocked`/`dropped`) or legacy `2757` columns (`src_ip`, `dest_ip`, `dvc_name`, `vendor_action`). Marked `compatProfile: "pan_traffic_v4"` and `pan_ta_7523_v4_compat_unqualified`.
- **FortiGate `2846` v1.6.10 helper:** Accepts both `fortigate_traffic` (1.6+) and `fgt_traffic` (1.5). Explicitly disambiguates FortiOS raw `transport` (SNAT port when numeric alongside `transip`) from CIM `transport` (L4 protocol name when non-numeric).

## Fixture Files

- `juniper_traffic.ndjson`: `juniper:junos:firewall` (SNAT allow), `juniper:junos:firewall:structured` (deny), `netscreen:firewall` (DNAT allow).
- `checkpoint_traffic.ndjson`: `cp_log` events covering `accept` + SNAT, `drop`, and `accept` + DNAT.
- `nsx_dfw_traffic.ndjson`: `vmware:nsx:dfw` events covering `PASS` (`allow`) and `DROP` (`deny`).
- `pan_v4_compat.ndjson`: `pan:traffic` events using `7523` v4.0 CIM field names (`src`, `dest`, `dvc`, `action=allowed/blocked`, SNAT/DNAT).
- `fortigate_v16_compat.ndjson`: `fortigate_traffic` (1.6+) and `fgt_traffic` (1.5) events covering SNAT, DNAT, deny, and `client-rst` (`not_reported`).
- `negative_unqualified.ndjson`: missing `dest_ip`, unsupported action (`investigate`), guessed sourcetype (`checkpoint:guessed`), and forbidden `src_user`/`http_url` fields that SPL projection and normalizers must exclude or reject.

## Excluded Fields

`_raw`, `user`, `src_user`, `dest_user`, `url`, `http_url`, `cookie`, credentials, tokens, SQL text, and SNMP communities/varbinds are never projected in SPL or retained during normalization.
