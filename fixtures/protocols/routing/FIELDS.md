# `routing` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/routing/` are grounded in Cisco DC Networking 2.0.10 (`research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf`, `default/transforms.conf`, `bin/cisco_nexus_9k.py`, `bin/cisco_dc_n9k_custom.py`) and the shared SC4S / NX-OS operational syslog contract in `frontend/src/protocols/shared/adapters/nxosSyslog.ts`.

## `nxos_routing_syslog.ndjson` (SC4S `cisco:ios` / `cisco:aci` & DCN TA `cisco:dc:nexus9k:syslog`)

| Field | Grounding | Meaning in `routing` |
| --- | --- | --- |
| `_time` | epoch seconds | Event timestamp |
| `host` | `props.conf` (`EVAL-dest`, `EVAL-dvc`) | Reporting switch hostname or management IP |
| `sourcetype` | SC4S (`cisco:ios`, `cisco:aci`) or DCN TA (`cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog`) | Syslog source type |
| `category` | `props.conf` `EXTRACT-fields` (`cisco:dc:nexus9k:syslog`) / `nxosSyslog.ts` `| rex` (`cisco:ios`) | Cisco facility (`BGP`, `OSPF`, `OSPFV3`, `BFD`, `ISIS`, `HSRP`, `VRRP`) |
| `severity_id` | `props.conf` `EXTRACT-fields` / `nxosSyslog.ts` `| rex` | Syslog severity `0`–`7` |
| `mnemonics` | `props.conf` `EXTRACT-fields` / `nxosSyslog.ts` `| rex` | Operational mnemonic (`ADJCHANGE`, `ADJCHG`, `SESSION_STATE_DOWN`, `SESSION_STATE_UP`, `NBR_RESET`) |
| `syslog_msg` | `props.conf` `EXTRACT-fields` / SC4S message body | Message body parsed for peer IP, VRF, local ASN, interface, and transition state |
| `interface` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional egress interface (`Ethernet1/1`, `eth1/49`) |
| `neighbor_ip` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional neighbor IP when extracted at search time |
| `vrf` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional routing VRF (`default` when omitted) |

### Excluded Syslog Categories & Mnemonics

Authentication/AAA categories (`AUTH`, `AUTHPRIV`, `AAA`, `DAEMON`, `VSHD`, `SEC_LOGIN`, `SSH`) and configuration-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CONFIG_I`, `USER_CONFIG`, `SYSTEM_CONFIG`, `COPY_RUNNING_STARTUP`, `CFGLOG_LOGGEDCMD`) are excluded both in SPL (`buildSyslogStateSearch`) and client-side (`normalizeSyslogRow`).

## `dcn_bgp_dme.ndjson` (Cisco DC Networking `cisco:dc:nexus9k:dme`)

Verified against `cisco_nexus_9k.py` (`cisco:dc:nexus9k:dme`, `Row_info` DME attributes for `bgpPeerEntry` / `bgpPeer`, `ospfAdjEp`, and `bfdSess` listed in `cisco_dc_n9k_custom.py:71-72`), projected into `LENS_FIELD_ALLOWLISTS.routing` by `buildRoutingDmeSearch`:

| Projected Field | DME / ND Source | Meaning in `routing` |
| --- | --- | --- |
| `_time` | epoch seconds | Poll timestamp |
| `host` | `device` / `host` (`props.conf:1020-1022`) | Switch hostname or management address |
| `sourcetype` | `cisco:dc:nexus9k:dme` (or `cisco:dc:nd:*`) | DME/ND state sourcetype |
| `dn` | `Row_info.dn` | DME distinguished name (e.g. `sys/bgp/inst/dom-default/peer-[10.255.0.2]/ent-[10.255.0.2]`) |
| `vrf`, `vrf_name` | `Row_info.vrfName` / `dom-<vrf>` in `dn` | VRF name |
| `peer_ip` | `Row_info.addr` / `Row_info.peerIp` / `Row_info.destAddr` | BGP/OSPF/BFD neighbor IP |
| `peer_asn`, `local_asn` | `Row_info.asn`, `Row_info.localAsn` | Remote and local BGP AS numbers |
| `operSt`, `oper_state`, `state` | `Row_info.operSt` / `operStatus` | Operational session state (`established`, `active`, `idle`, `full`, `up`, `down`) |
| `prefixes_received` | `Row_info.rcvPfx` / `Row_info.pfxRcvd` | Received BGP prefixes (explicitly `Not covered` when syslog-only) |
| `flap_count` | `Row_info.flapCnt` / `Row_info.flapCount` | Cumulative peer flap counter |
| `uptime` | `Row_info.upTs` / `Row_info.uptime` | Session uptime or last-flap timestamp |
| `protocol` | `component` (`bgpPeerEntry`, `ospfAdjEp`, `bfdSess`) / `protocol` | Routing protocol |
| `area` | `Row_info.area` | OSPF area ID |
| `interface` | `Row_info.ifId` / `Row_info.ifName` | Interface associated with adjacency |

### Excluded Sensitive Fields

BGP peer `password` fields, `_raw`, and all global `FORBIDDEN_SENSITIVE_FIELDS` are never projected by `buildRoutingDmeSearch` (`| head ... | eval ... | table ...`) and are stripped client-side by `projectRowToLensAllowlist("routing", ...)`.

## `sc4snmp_routing_metrics.ndjson` (SC4SNMP BGP4-MIB & OSPF-MIB `| mstats`)

| Field | MIB / Metric Source | Meaning in `routing` |
| --- | --- | --- |
| `host` | SC4SNMP agent dimension (`<host>` or `<ip>:161`) | Reporting router or switch |
| `peer_ip` | BGP4-MIB peer dimension (mapped from `bgpPeerRemoteAddr` at ingest/Smart Profile) | BGP neighbor IP |
| `neighbor_ip` | OSPF-MIB neighbor dimension | OSPF neighbor IP |
| `bgpPeerState` | `sc4snmp.BGP4-MIB.bgpPeerState` (`latest()`) | RFC 4273 state (`1` Idle, `2` Connect, `3` Active, `4` OpenSent, `5` OpenConfirm, `6` Established) |
| `bgpPeerRemoteAs` | `sc4snmp.BGP4-MIB.bgpPeerRemoteAs` (`latest()`) | Remote BGP AS number |
| `ospfNbrState` | `sc4snmp.OSPF-MIB.ospfNbrState` (`latest()`) | RFC 4750 state (`1` Down..`7` Loading, `8` Full) |

**Coverage & Grounding Note:** `sc4snmp.BGP4-MIB.*` and `sc4snmp.OSPF-MIB.*` metric names and `peer_ip`/`neighbor_ip` dimension mappings are grounded in RFC 4273 / RFC 4750 and SC4SNMP Smart Profile conventions, **not yet verified in a deployed live SC4SNMP metrics feed**. Prefix counts (`prefixes_received`) are not collected by SNMP peer-state polls and stay **Not covered** (`undefined`).

## `sc4snmp_routing_traps.ndjson` (SC4SNMP `sc4snmp:traps` / `sc4snmp:event`)

| Field | Grounding | Meaning in `routing` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `sc4snmp:traps` / `sc4snmp:event` | Trap arrival epoch, agent host, sourcetype |
| `trap_name` | Allowlisted trap identifier | `bgpBackwardTransition` or `ospfNbrStateChange` |
| `peer_ip`, `neighbor_ip` | Trap varbind projection | BGP/OSPF neighbor IP |
| `bgpPeerState`, `bgpPeerRemoteAs`, `ospfNbrState` | RFC 4273 / RFC 4750 varbind values | Reported FSM state / remote AS at trap emission |
| `descr`, `syslog_msg` | Optional operational summary | Trap description |

**Excluded Sensitive Fields:** `community`, `value_raw`, `varbind_list`, and `_raw` are never selected, projected, or included in fixtures. Live `sc4snmp:traps` / `sc4snmp:event` varbind extraction remains **not yet verified in a deployed feed**.

## `multi_vendor_routing_syslog.ndjson` (SC4S Multi-Vendor Operational Syslog)

Grounded in `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts` (`buildMultiVendorSyslogSearches`, `normalizeMultiVendorSyslogRow`):
- `arista:eos` (`ARISTA_OPERATIONAL_CATEGORIES`; excludes `SYS` / `CONFIG_E`)
- `juniper:junos:structured` (`rpd`, `bfdd`, `chassisd`, `l2ald`, `mib2d`; excludes `mgd`/`sshd`)
- `pan:system` (`subtype` in `routing`, `ha`, `vpn`; excludes `subtype=general` logins/commits)
- `fortigate_event` / `fgt_event` (operational `logid` prefixes `01000203*` etc.; excludes admin/VPN login logids)

Routing normalization retains only routing domains (`BGP`, `OSPF`, `BFD`, `ISIS`, `HSRP`, `VRRP`). Prefix counts and `peer_asn` remain **Not covered** unless `peer_asn` is explicitly present. Live emission against deployed vendor SC4S feeds remains **not yet verified**.

## `sflow_bgp_context.ndjson` (`stream:sflow` AS-Path Context)

Grounded in `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow` and `frontend/src/data/sflowProfile.ts`:
- Projects only allowlisted fields: `_time`, `host`, `sourcetype`, `exporter_ip`, `src_ip`, `dest_ip`, `as_path`, `dest_path_as_nums`, `next_hop_address`, `bytes`, `packets`.
- Strictly excludes `http_url`, `src_user`, `dest_user`, and `_raw`.
- Represents **AS-path / next-hop context only**, never BGP session health (`stateStatus` and `status` remain `not_covered`). Live `stream:sflow` AS-path population (`dest_path_as_nums`, `next_hop_address`) remains **not yet verified in a deployed feed**.

