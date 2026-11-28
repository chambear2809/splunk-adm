# `wan_tunnels` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/wan_tunnels/` are grounded in `LENS_FIELD_ALLOWLISTS.wan_tunnels` (`frontend/src/protocols/shared/fields.ts`), `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts`, `fixtures/raw/FIELDS.md`, and the extracted vendor TAs (`cisco-enterprise-networking-add-on-for-splunk_4060`, `cisco-meraki-add-on-for-splunk_350`).

All IP addresses are documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) or RFC 1918 synthetic system IPs (`10.255.0.0/16`); hostnames and serial numbers are synthetic.

## `catalyst_sdwan.ndjson` (`cisco:sdwan:tunnelhealth`, `cisco:sdwan:linkhealth`)

Grounded in `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/default/props.conf` (`[cisco:sdwan:tunnelhealth]`, `[cisco:sdwan:linkhealth]`, `[cisco:sdwan:sitehealth]`, `[cisco:sdwan:ssetunnelhealth]`, `[cisco:sdwan:ssetunnels]`) and `default/savedsearches.conf`:

| Field                                                                                           | Grounding                                                                                                                               | Meaning in `wan_tunnels`                        |
| ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `_time`                                                                                         | `lastUpdated` / `lastupdated` / `lastModified` (`props.conf:1842,1869,1928,1949`)                                                       | Observation timestamp                           |
| `host`, `vdevice_name`, `vdevice_host_name`                                                     | `TA_cisco_catalyst` `props.conf`                                                                                                        | Reporting SD-WAN edge identity                  |
| `sourcetype`                                                                                    | `cisco:sdwan:tunnelhealth`, `cisco:sdwan:linkhealth`, `cisco:sdwan:sitehealth`, `cisco:sdwan:ssetunnelhealth`, `cisco:sdwan:ssetunnels` | Catalyst SD-WAN health sourcetype               |
| `site_id`, `site`                                                                               | `TA_cisco_catalyst` `site-id` / `site_id` (`props.conf:2262`)                                                                           | SD-WAN site identifier                          |
| `local_system_ip`, `remote_system_ip`                                                           | `props.conf:1853-1854` (`FIELDALIAS-src_ip`, `FIELDALIAS-dest_ip`)                                                                      | Tunnel local and remote system IPs              |
| `color`, `transport`                                                                            | Tunnel transport color (`biz-internet`, `mpls`)                                                                                         | Transport/color dimension                       |
| `name`, `tunnel_name`                                                                           | `props.conf:1852`, `savedsearches.conf:244`                                                                                             | Tunnel name                                     |
| `state`, `status`                                                                               | Tunnel or link operational state (`up`, `down`)                                                                                         | Operational state                               |
| `loss_percentage`, `latency`, `jitter`                                                          | `savedsearches.conf:244` (`avg(loss_percentage)`, `avg(latency)`)                                                                       | Primary SLA metrics (`%`, `ms`, `ms`)           |
| `tx_octets`, `rx_octets`, `tx-packets`, `rx-packets`, `device-packets-in`, `device-packets-out` | `props.conf:1850-1851,1879-1884,1915-1916`                                                                                              | Aggregated into allowlisted `bytes` / `packets` |

**Unverified live fields:** `cisco:sdwan:linkhealth`, `cisco:sdwan:sitehealth`, `cisco:sdwan:ssetunnelhealth`, and `cisco:sdwan:ssetunnels` have not been verified against a live Catalyst SD-WAN feed in the Splunk lab; `linkhealth` events without SLA metrics intentionally surface as **Not covered** (`not_covered`).

**Explicitly excluded:** SD-WAN TLOC option fields (`tloc`, `tloc_*`, `preference`, `weight`) and TLOC option-to-flow correlation are never selected or inferred.

## `meraki_wan.ndjson` (`meraki:devicesuplinkslossandlatency`, `meraki:appliancesdwanstatistics`, `meraki:appliancesdwanstatuses`)

Grounded in `research/extracted/cisco-meraki-add-on-for-splunk_350/Splunk_TA_cisco_meraki/default/props.conf` and `default/data/ui/views/appliance_data.xml`, `appliance_vpn_stats.xml`, `appliance_vpn_statuses.xml`:

| Field                                                                 | Grounding                                                                          | Meaning in `wan_tunnels`                                            |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `_time`                                                               | Envelope `time` (`DATETIME_CONFIG = NONE` snapshot sourcetypes)                    | Poll timestamp                                                      |
| `networkId`, `networkName`, `serial`, `deviceSerial`                  | `appliance_data.xml:422,450`, `props.conf`                                         | Site / appliance identity                                           |
| `uplink`, `uplinks{}.interface`                                       | `meraki_custom_endpoints.json:4201`, `appliance_data.xml:450`                      | WAN uplink (`wan1`, `wan2`, `cellular`)                             |
| `ip`                                                                  | `meraki/api/organizations.py:4560` (`getOrganizationDevicesUplinksLossAndLatency`) | Probe destination IP (`remoteSystemIp` / `dst`)                     |
| `uplinks{}.publicIp`                                                  | `meraki_wan.ndjson` / `meraki:appliancesdwanstatuses`                              | Uplink local public IP (`localSystemIp` / `src`)                    |
| `lossPercent`, `latencyMs`                                            | `getOrganizationDevicesUplinksLossAndLatency` `timeSeries[]`                       | Uplink packet loss (`%`) and latency (`ms`)                         |
| `merakiVpnPeers{}` (`avgLossPercentage`, `avgLatencyMs`, `avgJitter`) | `appliance_data.xml:408-429`                                                       | AutoVPN peer SLA summaries                                          |
| `deviceStatus`, `uplinks{}.status`                                    | `appliance_vpn_statuses.xml:34`                                                    | Status-only fallback (no SLA numbers -> `not_covered` when healthy) |

**Unverified live fields:** `meraki:devicesuplinkslossandlatency`, `meraki:appliancesdwanstatistics`, and `meraki:appliancesdwanstatuses` have not been verified against a live Meraki dashboard feed in the Splunk lab.

## `pan_fortigate_wan.ndjson` (`pan:system`, `fortigate_event`, `fgt_event`)

Grounded in `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts`:

- **PAN-OS (`pan:system`)**: Only operational `subtype="vpn"` is queried (`buildPanVpnSearch`) and normalized in `wan_tunnels`; `"routing"`, `"ha"`, `"general"`, and AAA/config events are excluded in SPL and normalizer.
- **FortiGate (`fortigate_event`, `fgt_event`)**: Only `logid` prefixes `"01010371"` (IPsec tunnel up/down) and `"01130229"` (SD-WAN SLA health-check) are queried (`FORTIGATE_WAN_LOGID_PREFIXES`); `msg` is **never** projected in SPL or read in normalization (`logdesc` only) so embedded usernames can never leak. Admin login `logid="0100032001"` is included in the fixture as a negative test case to prove rejection.

## HPE Aruba EdgeConnect SD-WAN (`6302`) — UNQUALIFIED (`aruba_edgeconnect_unverified.ndjson`)

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `6302` (`HPE Aruba Networking EdgeConnect SD-WAN Security App for Splunk`, target `1.1.2`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 6302: https://splunkbase.splunk.com/app/6302
- **Fail-closed behavior**: `sourceKind: "aruba_edgeconnect"` is **opt-in only** (excluded from `sourceKind: "auto"`) and uses one conservative sourcetype (`aruba:sdwan:tunnel`), strictly isolated from `cisco:sdwan:*`, `meraki:*`, `pan:*`, `fortigate_*`, and `aruba:syslog`. It maps SLA/state telemetry via `eval` strictly onto pre-allowlisted `wan_tunnels` fields (`site`, `site_id`, `device`, `serial`, `local_system_ip`, `remote_system_ip`, `transport`, `tunnel_name`, `state`, `loss_pct`, `latency_ms`, `jitter_ms`, `flaps`, `bytes`, `packets`, `descr`). Status-only events without SLA metrics remain **Not covered** (`not_covered`) rather than synthetic `0%` or `"ok"`.

## HPE Aruba Networks Add-on (`4668`) WAN Stub — UNQUALIFIED (`aruba_wan_unverified.ndjson`)

- **Qualification status**: **UNQUALIFIED**.
- Per `research/package-manifest.json`, Splunkbase `4668` (`Aruba Networks Add-on for Splunk`, target `1.1.2`) is `pending_authenticated_download` and has **not** been extracted under `research/extracted/`.
- **Pinned vendor documentation**:
  - Splunkbase App 4668: https://splunkbase.splunk.com/app/4668
- **Opt-in & Wi-Fi RF boundary**: Because Splunkbase `4668` primarily carries Aruba Wi-Fi controller and campus logs (which belong to `wireless_rf`), `sourceKind: "aruba_wan"` is **opt-in only** and excluded from `sourceKind: "auto"`. When opted in, it queries `sourcetype="aruba:syslog"` with strict WAN/uplink/VPN/tunnel filtering, drops Wi-Fi RF fields (`rssi`, `snr`, `ssid`, `wlan`, `dot11`, `802.11`), projects only allowlisted `wan_tunnels` fields, and marks up/status-only rows **Not covered** (`not_covered`) when primary SLA metrics are absent.

### Excluded Fields

`_raw`, `msg` (FortiGate), `tloc` / TLOC option fields, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `src_user`, `dest_user`, `src_content`, `dest_content`, and row-expansion user identifiers are never projected.
