# `interface_health` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/interface_health/` are grounded in extracted vendor TAs (`research/extracted/`) and the shared adapters (`frontend/src/protocols/shared/adapters/nxosSyslog.ts`, `frontend/src/data/sflowProfile.ts`).

## `dcn_interface_dme.ndjson` (`cisco:dc:nexus9k:dme` / `cisco:dc:nd:*`)

Grounded in Cisco DC Networking 2.0.10 (`research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/props.conf`, `bin/cisco_nexus_9k.py`, `bin/cisco_dc_n9k_custom.py`):

| Field | Grounding / Alias | Meaning in `interface_health` |
| --- | --- | --- |
| `_time` | epoch seconds | DME poll timestamp |
| `host` | `props.conf:1022` (`dvc`/`dest`) | Switch hostname or management IP |
| `sourcetype` | `props.conf:1005` (`cisco:dc:nexus9k:dme`) or `cisco:dc:nd:protocols` | DME / Nexus Dashboard sourcetype |
| `dn` | DME distinguished name (`sys/intf/phys-[eth1/1]`) | Fallback interface selector when `interface` is absent |
| `interface`, `interface_name` | `props.conf:910` / `interfaceName` | Interface display name (e.g. `Ethernet1/1`) |
| `descr` | `props.conf:841` / `interfaceDescription` | Interface description |
| `admin_state`, `adminSt` | `props.conf:827` / `l1PhysIf.adminSt` | Administrative port state (`up` / `down`) |
| `oper_state`, `operSt` | `ethpmPhysIf.operSt` / `operStatus` | Operational port state (`up` / `down` / `err-disabled`) |
| `speed` | `l1PhysIf.speed` / `props.conf:902` (`eth_speed`) / `portSpeed` | Port speed (e.g. `25G`, `100G`, `10000`) |
| `mtu` | `l1PhysIf.mtu` / `props.conf:884` (`eth_mtu`) | Configured MTU bytes |
| `crc_errors` | `rmonEtherStats` / `props.conf:852` (`eth_crc`) | CRC alignment errors |
| `in_errors`, `out_errors` | `rmonIfIn` / `rmonIfOut` / `props.conf:869,890` | Input and output packet error counters |
| `in_discards`, `out_discards`, `rx_drops`, `tx_drops` | `rmonIfIn` / `rmonIfOut` / `props.conf:868,889` | Ingress and egress discard/drop counters |
| `in_octets`, `out_octets`, `rx_bytes`, `tx_bytes` | `rmonIfIn` / `rmonIfOut` / `props.conf:867,888` | Cumulative RX and TX byte/octet counters |
| `utilization_pct` | `cisco:dc:nd:protocols` `interfaceRateIngress` / derived utilization | Interface utilization percentage `(0..100]` |
| `flap_count` | `props.conf:879` (`eth_link_flapped`) | Link flap counter when reported by DME |

Note: Cumulative RMON counter objects (`/dbgIfIn`, `/dbgIfOut`, `/dbgEtherStats`) compute window deltas (`latest - earliest`, clamped `>= 0` on counter reset) when `>= 2` snapshots exist, leaving a single RMON snapshot `not_covered`.

## `nxos_interface_syslog.ndjson` (`cisco:ios`, `cisco:aci`, `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog`)

Grounded in `default/props.conf:1045-1085`, `default/transforms.conf:109-111,277-279`, and `frontend/src/protocols/shared/adapters/nxosSyslog.ts`:

| Field | Grounding | Meaning in `interface_health` |
| --- | --- | --- |
| `_time` | epoch seconds | Syslog event timestamp |
| `host` | Syslog sender host | Switch hostname or IP |
| `sourcetype` | SC4S (`cisco:ios`, `cisco:aci`) or DCN TA (`cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog`) | Syslog sourcetype |
| `category` | `props.conf:1071` or SC4S `rex` | Facility category (`ETHPORT`, `LINK`, `LINEPROTO`, `TRANSCEIVER`) |
| `severity_id` | `props.conf:1071` or SC4S `rex` | Syslog severity `0..7` |
| `mnemonics` | `props.conf:1071` or SC4S `rex` | Operational mnemonic (`IF_DOWN_*`, `IF_UP`, `IF_ERROR_*`, `DOM_*`) |
| `syslog_msg` | `props.conf:1071` or SC4S `rex` | Stripped operational syslog message (no auth/AAA or config commands) |
| `interface` | `transforms.conf:278` or extracted from `syslog_msg` / `dn` | Interface identifier |

## `sc4snmp_ifmib_metrics.ndjson` (`sc4snmp_metrics` on `netmetrics`)

Grounded in SC4SNMP `IF-MIB` metrics schema and `frontend/src/protocols/shared/metricsRunner.ts`:

| Metric / Dimension | Alias | Meaning in `interface_health` |
| --- | --- | --- |
| `sc4snmp.IF-MIB.ifHCInOctets` | `ifInOctets_rate` (`rate()`) | Ingress octet rate (bytes/sec), clamped `>= 0` via `clampNonNegativeRate` |
| `sc4snmp.IF-MIB.ifHCOutOctets` | `ifOutOctets_rate` (`rate()`) | Egress octet rate (bytes/sec), clamped `>= 0` via `clampNonNegativeRate` |
| `sc4snmp.IF-MIB.ifHighSpeed` | `ifHighSpeed` (`latest()`) | Nominal speed in Mbps (`(rate * 8) / (ifHighSpeed * 1e6) * 100`) |
| `sc4snmp.IF-MIB.ifInErrors` / `ifOutErrors` | `ifInErrors_rate` / `ifOutErrors_rate` | Input/output packet error rates (errors/sec) |
| `sc4snmp.IF-MIB.ifInDiscards` / `ifOutDiscards` | `ifInDiscards_rate` / `ifOutDiscards_rate` | Input/output discard rates (packets/sec) |
| `host`, `ifName`, `ifIndex` | `BY` dimensions | Switch host, interface name, and SNMP `ifIndex` |

Caveats: `| mstats rate()` requires `>= 2` non-reset counter samples in the UTC window. Counter resets (negative `rate()`) and single-poll windows yield `undefined` (`Not covered`), never synthetic `0%`, and interfaces with any missing direction never report `ok`.

## `catalyst_interface.ndjson` (`cisco:dnac:devicehealth:interface`)

Grounded in Cisco Enterprise Networking Add-on 4.0.60 (`research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/bin/cisco_catalyst_dnac_devicehealth.py:845-922`, `default/props.conf:420-455`):

| Raw TA Field | Projected Allowlist Alias | Meaning in `interface_health` |
| --- | --- | --- |
| `Timestamp` | `_time` | Epoch ms timestamp (`%s%3N`) |
| `DeviceName` | `host` | Managed switch/device hostname |
| `InterfaceName` | `interface`, `interface_name` | Interface name (e.g. `GigabitEthernet1/0/1`) |
| `InterfaceIfIndex` | `ifIndex` | SNMP interface index |
| `Description` | `descr` | Interface description |
| `AdminStatus`, `InterfaceStatus` | `admin_state`, `oper_state` | Administrative and operational link state |
| `Speed` | `speed` | Port speed string |
| `RxError`, `TxError` | `in_errors`, `out_errors` | Ingress and egress error counts |
| `RxDiscards`, `TxDiscards` | `in_discards`, `out_discards` | Ingress and egress discard counts |
| `RxUtilization`, `TxUtilization` | `util_in_pct`, `util_out_pct` | Directional utilization percentage (note: `RxRate`/`TxRate` are omitted because TA `props.conf:447` marks their units unverified) |

## `meraki_switch.ndjson` (`meraki:switchportsbyswitch`, `meraki:switchportsoverview`, `meraki:wirelessdevicesethernetstatuses`)

Grounded in Cisco Meraki Add-on 3.5.0 (`research/extracted/cisco-meraki-add-on-for-splunk_350/Splunk_TA_cisco_meraki/default/props.conf`, `meraki_custom_endpoints.json:4606`, `wireless_devices_ethernet_statuses.xml:35`, `switch_port_overview.xml:61-67`):

| Raw TA Field | Projected Allowlist Alias | Meaning in `interface_health` |
| --- | --- | --- |
| `host`, `name`, `serial` | `host`, `deviceSerial`, `switchSerial` | Meraki switch/AP hostname or serial |
| `portId`, `ports{}.portId`, `ports{}.name` | `portId`, `interface`, `interface_name` | Switchport ID or AP Ethernet port name |
| `enabled`, `ports{}.enabled` | `enabled`, `admin_state` | Administrative port enable state |
| `oper_state`, `status`, `counts.byStatus.inactive.total` | `oper_state` | Operational link status when emitted (`meraki:switchportsbyswitch` config-only snapshots without `oper_state` stay `not_covered`) |
| `speedMbps`, `ports{}.linkNegotiation.speed` | `speedMbps`, `speed` | Negotiated link speed in Mbps |
| `usage` | `usage` | Port usage percentage when available |

Note: These Meraki sourcetypes do not carry hardware CRC/FCS error or discard counters; error/discard fields explicitly report **Not covered**.

## `sflow_phy.ndjson` (`stream:sflow`)

Grounded in Splunk App for Stream 8.1.6 (`research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow`):

| Raw Stream Field | Projected Allowlist Alias | Meaning in `interface_health` |
| --- | --- | --- |
| `host`, `exporter_ip` | `host` | sFlow exporter hostname or IP |
| `interface_name`, `interface_index`, `input_snmpidx`, `sflow_input_itf_index` | `interface`, `interface_name`, `ifIndex` | Interface name or SNMP `ifIndex` |
| `interface_speed`, `interface_status` | `speed`, `oper_state` | Interface speed and link status |
| `dot3_stats_fcs_errs` | `dot3_stats_fcs_errs`, `fcs_errors` | IEEE 802.3 FCS frame check errors |
| `dot3_stats_symbol_errors` | `dot3_stats_symbol_errors`, `symbol_errors` | IEEE 802.3 physical-layer symbol errors |
| `interface_input_errors`, `interface_output_errors` | `in_errors`, `out_errors` | Interface input/output error counters |
| `interface_input_discard_pkts`, `interface_output_discard_pkts` | `in_discards`, `out_discards` | Interface input/output discard counters |

Security boundary: `http_url`, `src_user`, `dest_user`, and all `FORBIDDEN_SENSITIVE_FIELDS` are strictly excluded from `sflow_phy` SPL projections.

## `arista_telemetry` (Splunkbase 1918 — Unqualified)

Per `research/package-manifest.json` (`status: "pending_authenticated_download"`) and `frontend/src/data/sflowProfile.ts` (`ARISTA_1918_SCHEMA_QUALIFIED = false`), the Arista Networks Telemetry TA (1918) archive is not extracted and its sourcetypes/fields are unverified. Profiles configured with `sourceKind: "arista_telemetry"` fail closed as `not_covered` without issuing invented SPL searches.
