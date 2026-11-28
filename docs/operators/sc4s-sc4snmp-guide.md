# SC4S and SC4SNMP collection for Application Atlas

**Status:** operator collection guide. Protocol lenses and ecosystem panels stay fail-closed until `adm_protocol_profiles` / optional index macros point at reviewed indexes. Unextracted Splunkbase TAs stay **UNQUALIFIED**.

Use **Splunk Connect for Syslog (SC4S)** for operational syslog and **Splunk Connect for SNMP (SC4SNMP)** for bounded `| mstats` and trap events. Do not terminate raw UDP syslog on Splunk Cloud indexers.

## SC4S (operational syslog)

Point NX-OS, IOS-XE, ASA/FTD, WLC, PAN-OS, FortiGate, Arista EOS, Juniper Junos, Infoblox, and ISE destinations at SC4S over TLS or RFC5424/3164. SC4S assigns the sourcetypes Atlas already allowlists (`cisco:ios`, `cisco:aci`, `cisco:ise:syslog`, `pan:system`, `fortigate_event` / `fgt_event`, `arista:eos`, `juniper:junos:structured`, `infoblox:dns`, `infoblox:dhcp`).

| Feed | SC4S sourcetype | Atlas consumer |
| --- | --- | --- |
| NX-OS / IOS / ACI operational syslog | `cisco:ios`, `cisco:aci` | `state_events`, `routing`, `l2_control`, `interface_health`, `endpoint_mobility`, `wireless_rf` (9800 WLC categories only) |
| Cisco ISE | `cisco:ise:syslog` | `network_access` (identity fields stay in single-row expansion) |
| Infoblox DDI | `infoblox:dns`, `infoblox:dhcp` | `dns_ops`, `l2_control` (**UNQUALIFIED** until TA `7473` is extracted) |
| PAN-OS / FortiGate operational | `pan:system`, `fortigate_event` | `state_events`, `wan_tunnels` (operational `logid` / subtype allowlists only) |
| Arista / Juniper / F5 / ASA-FTD operational | vendor SC4S sourcetypes | `state_events` via `multiVendorSyslog.ts` |

Keep AAA/login, config-change diffs, SNMP communities, and `_raw` out of lens tables. Direct `udp://5514` (`cisco:dc:nexus9k:syslog`) remains a lab fallback only.

## SC4SNMP (metrics and traps)

Index metrics as `datatype = metric` (`netmetrics` / `network_metrics` in the lab app). Trap events use `adm_index_snmp` / `sc4snmp:traps` and stay isolated from `| mstats`.

| MIB / feed | Metric or sourcetype | Atlas consumer |
| --- | --- | --- |
| `ENTITY-SENSOR-MIB`, `CISCO-ENTITY-SENSOR-MIB`, PSU/fan/CPU | `sc4snmp:metric` (`\| mstats`) | `optics_hardware` (RFC 3433 scale; missing scale/precision is **Not covered**, never `0 dBm`) |
| `IF-MIB` / `ifMtu` / PHY | `sc4snmp:metric` | `interface_health` metrics window (`p_wmode=metrics`, ≤ 7 days) |
| `BGP4-MIB` / `OSPF-MIB` | `sc4snmp:metric` | `routing` |
| `sc4snmp:traps` | trap events | `routing` (`sourceKind=sc4snmp_traps`); operational flaps only |
| `LLDP-MIB` / `BRIDGE-MIB` | `sc4snmp:metric` | `l2_control` neighbor/STP context. Path Trace still uses attested ACI `lldpAdjEp`; SC4SNMP LLDP is not a packet hop |
| `IP-MIB.ipNetToPhysicalTable` | `sc4snmp:metric` | `endpoint_mobility` (`sc4snmp_ndp`, context only) |
| `CISCO-FIREWALL-MIB` session gauges | `sc4snmp:metric` | `nat_saturation` (**UNQUALIFIED**) |

Enable SNMPv3 with a unique `securityEngineId` per poller. Atlas never projects community strings. Smart Profiles should poll only the MIBs above; wildcard metric names are rejected by `metricsRunner.ts`.

## Observer scope for hybrid cloud sensors

`adm_observer_scope` optional labelled context now includes `subscription_id`, `gcp_project_id`, and `transit_resource_id` alongside `account_id` / `region` / `vpc_id`. Cloud transit mismatch against those fields fails closed. They never become endpoint identity.

## Related guides

- [protocol-optics-hardware](protocol-optics-hardware.md) — DOM, PSU redundancy, chassis sensors
- [protocol-network-access](protocol-network-access.md) — ISE 802.1X / MAB
- [protocol-routing](protocol-routing.md) — BGP/OSPF metrics and `sc4snmp:traps`
- [protocol-l2-control](protocol-l2-control.md) — LLDP/BRIDGE-MIB, Infoblox/Windows DHCP
- [cloud-transit-evidence](cloud-transit-evidence.md)
- [nat-session-exhaustion](nat-session-exhaustion.md)
- [multi-vendor-flow-tas](multi-vendor-flow-tas.md)
