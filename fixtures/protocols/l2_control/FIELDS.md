# `l2_control` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/l2_control/` are grounded in the extracted Splunk Stream 8.1.6 stream definitions (`research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/dhcp` and `streams/arp`) and Cisco DC Networking 2.0.10 / SC4S syslog contracts (`research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf` and `frontend/src/protocols/shared/adapters/nxosSyslog.ts`).

## `stream:dhcp` (`stream_dhcp.ndjson`)

Verified directly against `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/dhcp` (where Stream ships with `enabled: true`, `statsOnly: true` / Estimate mode by default):

| Field | TA Type / Term | Meaning in `l2_control` |
| --- | --- | --- |
| `_time` | epoch seconds | Event timestamp |
| `host` | string | Stream forwarder or sensor host |
| `sourcetype` | string (`stream:dhcp`) | Splunk Stream DHCP sourcetype |
| `src_ip`, `dest_ip` | string (`flow.c-ip`, `flow.s-ip`) | Client / relay / DHCP server IP addresses |
| `src_mac`, `dest_mac` | string (`flow.c-mac`, `flow.s-mac`) | Ethernet frame MAC addresses |
| `chaddr` | string (`dhcp.client-mac`) | Client hardware MAC address (coalesced into allowlisted `client_mac` in SPL) |
| `opcode` | string (`dhcp.message-type`) | DHCP message type (`DISCOVER`, `OFFER`, `REQUEST`, `ACK`, `NAK`; coalesced into allowlisted `dhcp_message_type` in SPL) |
| `yiaddr` | string (`dhcp.new-client-ip`) | IP address offered or assigned to the client |
| `ip_lease_time` | integer (`dhcp.lease-time`) | Lease duration in seconds (coalesced into allowlisted `lease_time` in SPL) |
| `vlan_id` | integer (`flow.vlan-id`) | Optional 802.1Q VLAN ID (disabled by default in Stream `streams/dhcp`) |
| `vxlan_id` | integer (`flow.vxlan-id`) | Optional VXLAN VNI (coalesced into allowlisted `vni` in SPL) |
| `transaction_id` | string (`dhcp.transaction-id`) | DHCP transaction identifier (retained only as context in raw events, not projected in `| table`) |

### `stream:arp` (`streams/arp`) Compatibility

When `sourceKind` is `"auto"`, `buildL2StreamSearch` also queries `sourcetype="stream:arp"`, coalescing `arp_src_mac` / `src_mac` -> `client_mac`, `opcode` (`1`=Request, `2`=Response) -> `dhcp_message_type` (`message_type`), and `vxlan_id` -> `vni` so Stream `arp` rows stay within `LENS_FIELD_ALLOWLISTS.l2_control`.

## NX-OS / ACI Syslog (`nxos_l2_syslog.ndjson`)

Grounded in `frontend/src/protocols/shared/adapters/nxosSyslog.ts` and `cisco-dc-networking_2010/default/props.conf`:

| Sourcetype | Collector | Fields |
| --- | --- | --- |
| `cisco:ios`, `cisco:aci` | SC4S (primary recommended) | `_time`, `host`, `sourcetype`, `syslog_msg` containing `%FACILITY-SEV-MNEMONIC: message` (parsed via `rex` in `buildSyslogStateSearch` and `normalizeSyslogRow`) |
| `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog` | Cisco DC Networking 2.0.10 TA (UDP fallback) | `_time`, `host`, `sourcetype`, `category`, `severity_id`, `mnemonics`, `syslog_msg`, `interface`, `dn`, `descr` |

### Excluded Sensitive Fields

`src_content`, `dest_content`, `option_value`, `login`, `password`, `src_user`, `dest_user`, `user`, `user_name`, and `_raw` are strictly excluded by `FORBIDDEN_SENSITIVE_FIELDS` and `buildAllowedFieldsClause("l2_control", ...)` (`| table ...`). Authentication categories (`AUTH`, `AUTHPRIV`, `AAA`, `VSHD`, `SEC_LOGIN`, `SSH`) and config-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CFGLOG_LOGGEDCMD`, etc.) are filtered out both in SPL and by `nxosSyslog.ts` / `multiVendorSyslog.ts`.

## SC4SNMP LLDP-MIB / BRIDGE-MIB (`sc4snmp_lldp.ndjson`)

Queried via `| mstats fillnull_value="-"` (`buildL2Sc4snmpSummaryOptions`) using numeric `sc4snmp.BRIDGE-MIB.dot1dBasePort` and allowlisted string dimensions (`host`, `interface`, `vlan`, `dot1dBasePortIfIndex`, `lldpRemSysName`, `lldpRemPortId`):

| Metric / Dimension | Allowlisted Alias / Dim | Meaning in `l2_control` |
| --- | --- | --- |
| `sc4snmp.BRIDGE-MIB.dot1dBasePort` | `dot1dBasePort` (`latest`) | Numeric BRIDGE-MIB base port index |
| `lldpRemSysName`, `lldpRemPortId` | `BY` dimensions | Remote LLDP neighbor system name and port identifier (string dimensions, not numeric metrics) |
| `host`, `interface`, `vlan`, `dot1dBasePortIfIndex` | `BY` dimensions | Switch host, local interface, VLAN, and BRIDGE-MIB port ifIndex (`ifName` is intentionally omitted — not on `l2_control` allowlist) |

Missing BRIDGE-MIB STP topology (`stp_root`, `port_state`) renders as `Not covered`; `dot1dBasePort` alone never fabricates a root bridge.

## Multi-Vendor SC4S L2 Syslog (`multi_vendor_l2_syslog.ndjson`)

Grounded in `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts` (`buildMultiVendorSyslogSearches`):

- `arista:eos`: Explicit allowlisted categories (`MLAG`, `LACP`, `STP`, `MSTP`, `SPANTREE`, `LINEPROTO`, `ETH`, `ETHPORT`) excluding `CONFIG_*` and AAA/login categories.
- `juniper:junos:structured`: Explicit allowlisted daemons (`l2ald`, `chassisd`, `mib2d`, `rpd`, `bfdd`) mapped into `L2Subsystem` (`STP`, `LACP`, `ARP`, `LLDP`, `DHCP`).

## Infoblox DHCP (`infoblox_dhcp_unverified.ndjson`) — UNQUALIFIED

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `7473` (`Infoblox App for Splunk`, target `2.0.0`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 7473: https://splunkbase.splunk.com/app/7473
  - SC4S Infoblox documentation (`infoblox:dhcp`): https://splunk.github.io/splunk-connect-for-syslog/main/sources/vendor/Infoblox/nios/
- **Fail-closed behavior**: Opt-in only (`sourceKind: "infoblox_dhcp"`; excluded from `auto`). Projects only pre-allowlisted fields (`_time`, `host`, `sourcetype`, `src_ip`, `dest_ip`, `src_mac`, `client_mac`, `dhcp_message_type`, `message_type`, `yiaddr`, `lease_time`, `infoblox_dhcp`, `syslog_msg`, `descr`) and never projects `_raw` or invents pool-percent fields. Missing lease counters render as `Not covered`, never `0`.

## Windows DHCP / DHCPv6 (`win_dhcp_unverified.ndjson`) — UNQUALIFIED

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `742` (`Splunk Add-on for Microsoft Windows`, target `12.0.0`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 742: https://splunkbase.splunk.com/app/742
  - Splunk Add-on for Microsoft Windows DHCP logs (`DhcpSrvLog` / `Dhcpv6SrvLog`): https://docs.splunk.com/Documentation/AddOns/released/Windows/ConfigureDHCPlogs
- **Fail-closed behavior**: Opt-in only (`sourceKind: "win_dhcp"`; excluded from `auto`). Projects only pre-allowlisted fields (`_time`, `host`, `sourcetype`, `dhcp_type`, `duid`, `iaaddr`, `lease_end`, `src_mac`, `src_ip`, `dest_ip`, `dhcp_message_type`, `message_type`, `syslog_msg`, `descr`). Never invents Windows Event XML fields and never selects user identifiers (`src_user`, `dest_user`, `login`, `user`, `user_name`).

