# `endpoint_mobility` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/endpoint_mobility/` are grounded in `fixtures/raw/FIELDS.md`, Splunk App for Stream 8.1.6 (`streams/arp`), Cisco DC Networking 1.2.2 / 2.0.10 (`cisco:dc:nd:endpoints`, `cisco:dc:aci:stats`, `cisco:dc:aci:class`, `cisco:dc:nexus9k:dme`), and the shared SC4S / NX-OS / ACI syslog contract (`frontend/src/protocols/shared/adapters/nxosSyslog.ts`).

## 1. Splunk Stream ARP (`stream_arp.ndjson`, `sourcetype="stream:arp"`)

| Field | Grounding | Meaning in `endpoint_mobility` |
| --- | --- | --- |
| `_time` | epoch seconds | Event timestamp |
| `host` | string | Stream forwarder host (`stream-fwd-01`) |
| `sourcetype` | `stream:arp` | Splunk Stream ARP sourcetype |
| `src_ip`, `dest_ip` | `flow.c-ip`, `flow.s-ip` | Ethernet/ARP peer IPv4/IPv6 addresses |
| `src_mac`, `dest_mac` | `flow.c-mac`, `flow.s-mac` | Ethernet frame source/destination MAC addresses |
| `sender_ip`, `sender_mac` | `arp.sender-ip` / `arp_src_ip`, `arp.sender-mac` / `arp_src_mac` | ARP sender protocol/hardware address (coalesced in SPL) |
| `target_ip`, `target_mac` | `arp.target-ip` / `arp_dest_ip`, `arp.target-mac` / `arp_dest_mac` | ARP target protocol/hardware address (coalesced in SPL) |
| `arp_opcode`, `operation` | `arp.opcode` / `opcode` | ARP operation (`1`/request, `2`/reply; coalesced in SPL) |
| `vlan`, `vlan_id` | `flow.vlan-id` | 802.1Q VLAN ID |
| `vni` | `flow.vxlan-id` | VXLAN Network Identifier (coalesced from `vxlan_id` in SPL) |

## 2. Cisco Nexus Dashboard Endpoints (`nd_endpoints_mobility.ndjson`, `sourcetype="cisco:dc:nd:endpoints"`)

Grounded in `fixtures/raw/FIELDS.md` and `fixtures/raw/nd_endpoints.ndjson`:

| Field | Grounding | Meaning in `endpoint_mobility` |
| --- | --- | --- |
| `_time` | epoch seconds | Collection / observation timestamp |
| `host`, `nd_host`, `fabricName` | `cisco_dc_nd_collector.py` | Collector host, ND controller host, fabric name |
| `endpointId`, `mac`, `ip` | ND endpoint payload (`ip` may be string or array) | Endpoint ID, MAC address, and associated IP(s) |
| `nodeName`, `displayInterface` | ND attachment (`displayInterface` may be string or array) | Leaf/switch node and attached interface |
| `modType`, `createTime`, `anomalyScore` | ND endpoint change record | Change type (`creation`, `deletion`, `modification`, `move`), creation time, anomaly score |
| `tenant`, `displayBd`, `displayEpg`, `encap` | ND tenant/BD/EPG context | Tenant, Bridge Domain, EPG, and encapsulation (`vlan-1040`, `vxlan-...`) |

## 3. Cisco ACI `fvCEp`, Nexus 9K DME & Syslog (`aci_nxos_mobility.ndjson`)

- **ACI `fvCEp`** (`cisco:dc:aci:stats`, `cisco:dc:aci:class`): `component="fvCEp"` filtered before `| head`, projecting `dn`, `mac`, `ip`, `addr`, `encap`, `tDn` (`topology/pod-1/paths-201/pathep-[eth1/5]`), `modTs`, `status`, `lcC`, `apic_host`.
- **Nexus 9K DME** (`cisco:dc:nexus9k:dme`): `(component="epmMacEp" OR component="l2MacAddressEntry" OR dn="sys/eps/*" OR dn="sys/bd/*")` filtered before `| head`, projecting `dn`, `mac`, `ip`, `addr`, `interface`, `vlan`, `vni`, `encap`, `switch`, `leaf`, `port`, `move_count`, `status`, `modTs`.
- **NX-OS / ACI Syslog**: `cisco:ios`, `cisco:dc:nexus9k:syslog`, `cisco:aci`, `cisco:dc:aci:syslog` via `buildSyslogStateSearch` (`MOBILITY_SYSLOG_CATEGORIES` in `adapter.ts`), including RA Guard (`RA_GUARD` / `RAGUARD`) and IPv6 NDP conflict (`DUP_V6` / `NDP_DUP` / `DAD_CONFLICT`) mnemonics within existing mobility categories (`ARP`, `DAI`, `SW_DAI`, `L2FM`, `MATM`, `EPM`, `ETHPORT`, `LINK`, etc. — AAA categories remain excluded).

## 4. Splunk Stream IPv6 NDP (`ipv6_ndp.ndjson`, `sourcetype="stream:icmp"`)

Splunk App for Stream 8.1.6 does not ship a dedicated `ndp` or `icmpv6` stream definition (`research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/icmp` uses `sourcetype: "stream:icmp"` and extracts `type` / `type_string` from `icmp.type` / `icmp.type-string`, alongside `src_ip`, `dest_ip`, `src_mac`, `dest_mac`, `vlan_id`, `vxlan_id`). `buildMobilityIpv6NdpSearch` queries `sourcetype="stream:icmp"`, maps ICMPv6 NDP types `133`–`137` (`RS`, `RA`, `NS`, `NA`, `Redirect`) into allowlisted `icmpv6_type` / `ndp_type` after `| head`, and projects only allowlisted fields:

| Field | Grounding | Meaning in `endpoint_mobility` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `stream:icmp` | Event timestamp, Stream forwarder / switch host, `stream:icmp` |
| `src_ip`, `dest_ip`, `src_mac`, `dest_mac` | `flow.c-ip`, `flow.s-ip`, `flow.c-mac`, `flow.s-mac` | IPv6 source/destination and L2 MAC addresses |
| `ndp_type`, `icmpv6_type` | `icmp.type` (`133`–`137`) / `icmp.type-string` | Normalized NDP message type (`RS`, `RA`, `NS`, `NA`, `Redirect`) |
| `ra_guard` | Switch / sensor RA Guard tag | RA Guard enforcement status (non-benign values such as `dropped`/`blocked`/`violation` trigger Attention) |
| `neighbor` | Target / neighbor IPv6 address | Solicited or advertised IPv6 neighbor address |
| `vlan`, `vlan_id`, `vni` | `flow.vlan-id`, `flow.vxlan-id` | VLAN / VXLAN context (`vxlan_id` coalesced to `vni` after `| head`) |

## 5. SC4SNMP `IP-MIB.ipNetToPhysicalTable` (`sc4snmp_ndp.ndjson`, metrics index)

Opt-in `sc4snmp_ndp` queries Splunk metrics via `| mstats` (`metricsRunner.ts`), projecting only allowlisted metrics and dimensions:

| Metric / Dimension | Grounding | Meaning in `endpoint_mobility` |
| --- | --- | --- |
| `sc4snmp.IP-MIB.ipNetToPhysicalPhysAddress` (`ipNetToPhysicalPhysAddress`) | RFC 4293 `IP-MIB::ipNetToPhysicalPhysAddress` | Latest neighbor MAC address observed in SNMP neighbor table (context only; presence ≠ duplicate) |
| `sc4snmp.IP-MIB.ipNetToPhysicalNetAddress` (`ipNetToPhysicalNetAddress`) | RFC 4293 `IP-MIB::ipNetToPhysicalNetAddress` | Latest neighbor IPv4/IPv6 address observed in SNMP neighbor table |
| `host`, `neighbor`, `interface` | SC4SNMP `BY` dimensions | Device host, neighbor IP dimension, and L2/L3 interface |

### Excluded Sensitive Fields

`_raw`, `src_content`, `dest_content`, `cookie`, `form_data`, `uri_query`, `login`, `password`, and AAA/auth syslog categories (`AUTH`, `AUTHPRIV`, `AAA`, `VSHD`, `SEC_LOGIN`, `SSH`) are excluded by `FORBIDDEN_SENSITIVE_FIELDS`, `buildAllowedFieldsClause("endpoint_mobility", ...)`, and `nxosSyslog.ts`.
