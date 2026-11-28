# Operator Guide: Network State-Change Timeline (`state_events`)

The **State-Change Timeline** lens answers *"what changed on the network in this window?"* by correlating operational state transitions across link, routing (`BGP`, `OSPF`, `IS-IS`, `BFD`), L2 (`STP`, `LACP`/port-channel, `MLAG`), first-hop redundancy and HA failover (`HSRP`, `VRRP`, firewall/ADC HA), multicast (`PIM`), multi-vendor SC4S operational syslog, and Cisco ACI `faultInst` / `eventRecord` telemetry onto one chronological swimlane per device.

## 1. Supported Data Sources

| Priority | Sourcetype | Collector | Coverage |
| --- | --- | --- | --- |
| Primary (Cisco Syslog) | `cisco:ios`, `cisco:aci` | **SC4S (Splunk Connect for Syslog)** | **Recommended production syslog collector.** Routes NX-OS, IOS/IOS-XE, and ACI syslog messages into Splunk over TCP/TLS or UDP without a heavy-forwarder UDP listener. Extracts facility, severity, mnemonic, and message body via `buildSyslogStateSearch`. |
| Primary (Multi-Vendor Syslog) | `arista:eos` | **SC4S** (`arista_eos` parser) | Arista EOS operational facilities (`LINEPROTO`, `ETH`, `ETHPORT`, `BGP`, `OSPF`, `OSPFV3`, `ISIS`, `BFD`, `MLAG`, `LACP`, `STP`, `MSTP`, `SPANTREE`, `TRANSCEIVER`, `DOM`, `PIM`, `IGMP`, `HSRP`, `VRRP`). |
| Primary (Multi-Vendor Syslog) | `juniper:junos:structured` | **SC4S** (`juniper_junos` parser) | Juniper Junos operational daemons (`rpd`, `chassisd`, `l2ald`, `mib2d`, `bfdd`) in both RFC 5424 structured and legacy BSD syslog formats. (`juniper:junos:firewall` SRX RT_FLOW belongs to `drops`, not `state_events`.) |
| Primary (Multi-Vendor Syslog) | `pan:system` | **SC4S** (`pan_system` / `Splunk_TA_paloalto`) | Palo Alto PAN-OS system operational subtypes (`routing`, `ha`, `vpn`). `subtype=general` is strictly excluded. |
| Primary (Multi-Vendor Syslog) | `fortigate_event`, `fgt_event` | **SC4S** (`fortinet_fortios` / FortiGate TA) | Fortinet FortiGate operational `logid` prefixes (`01000200` link, `01000203` BGP/OSPF, `01000370` HA failover, `01010371` IPsec tunnel, `01130229` SD-WAN SLA). |
| Primary (Multi-Vendor Syslog) | `f5:bigip:syslog` | **SC4S** (`f5_bigip` parser) | F5 BIG-IP explicit operational `mcpd`/`sod`/`tmm` codes (`01070638`, `01070727`, `01070640`, `01070728`, `01071681`, `01071682`, `010c0018`, `010c0019`, `010c0052`–`010c0054`, `01010029`). |
| Primary (Multi-Vendor Syslog) | `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog` | **SC4S** (`cisco_asa` / `cisco_ftd`) | Cisco ASA/FTD explicit 6-digit operational IDs (`104001`–`104004`, `105003`–`105009`, `318001`–`318003`, `411001`–`411004`, `713049`, `713050`, `713120`). |
| Lab / Fallback (Syslog) | `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog` | Splunk `udp://5514` + Cisco DC Networking TA 2.0.10 | Lab fallback when SC4S is not deployed. Relies on TA `props.conf` / `transforms.conf` extractions (`category`, `severity_id`, `mnemonics`, `syslog_msg`, `interface`, `neighbor_ip`, `vrf`). |
| ACI Faults & Events | `cisco:dc:aci:fault`, `cisco:dc:aci:event`, `cisco:dc:aci:class` (`faultInst`, `eventRecord`) | Cisco DC Networking App for Splunk (`cisco_nexus_aci` classInfo / fault inputs) | Captures APIC `faultInst` and `eventRecord` records (`code`, `severity`, `domain`, `cause`, `lifecycle`, `affected`, `dn`, `descr`, `created`, `lastTransition`). Unrelated `cisco:dc:aci:class` inventory classes (such as `topSystem`) are ignored. |
| Redacted Change Overlay | `pan:config` (PAN TA `7523`), `snow:change_request` (ServiceNow TA `1928`), `cisco:dnac:audit:logs`, `cisco:sdwan:audit:logs`, `cisco:dc:aci:class` (`aaaModLR`) | Separate bounded overlay searches (when `includeChangeMarkers` is `true`, default) | Overlays redacted *"Config commit / change window"* timeline markers (`kind: "info" \| "neutral"`) using only `_time`, `host`, `sourcetype`, `change_source`, `change_id`, `change_window`, and safe ticket `lifecycle`. Never promotes change markers to operational faults and never replaces SC4S as the primary operational syslog path. |
| Opt-in (`k8s_events`, **UNQUALIFIED**) | OTel `k8s_events` (`NetworkNotReady`, CNI IPAM) | `splunk-otel-collector` k8s objects / events | **Fail-closed `not_covered` until live readback.** Schema flag `K8S_EVENTS_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. See [otel-network-collectors](otel-network-collectors.md). |

## 2. Collector Setup

### Primary Production Syslog Collector: SC4S (Splunk Connect for Syslog)

1. Deploy **SC4S** on your syslog collection tier and configure network devices (NX-OS `logging server <sc4s-vip> 5 use-vrf management`, IOS/IOS-XE, APIC, Arista EOS, Juniper Junos, Palo Alto PAN-OS, Fortinet FortiGate, F5 BIG-IP, Cisco ASA/FTD) to send RFC 3164 or RFC 5424 syslog over TCP/TLS (or UDP) to SC4S.
2. SC4S automatically assigns vendor sourcetypes (`cisco:ios`, `cisco:aci`, `arista:eos`, `juniper:junos:structured`, `pan:system`, `fortigate_event`/`fgt_event`, `f5:bigip:syslog`, `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog`).
3. Ensure switches log operational state changes at Notice (`5`) or higher:
   - NX-OS interfaces & port-channels: `logging level ethpm 5`, `logging level lacp 5`
   - Routing & BFD: `logging level bgp 5`, `logging level ospf 5`, `logging level bfd 5`, `logging level isis 5`
   - L2 & FHRP / Multicast: `logging level stp 5`, `logging level hsrp 5`, `logging level vrrp 5`, `logging level pim 5`

### Lab Fallback Syslog Collector (`udp://5514`)

When SC4S is unavailable in an isolated lab, configure a Splunk `udp://5514` input on a Heavy Forwarder running the Cisco DC Networking TA with `sourcetype = cisco:dc:nexus9k:syslog` (or `cisco:dc:aci:syslog`). Avoid terminating raw unauthenticated UDP syslog directly on Splunk Cloud indexers.

### ACI `faultInst` and `eventRecord` Collection

1. Enable `faultInst` and `eventRecord` polling in your Cisco DC Networking ACI modular input (`cisco:dc:aci:fault`, `cisco:dc:aci:event`, or `cisco:dc:aci:class` with `component="faultInst"` / `"eventRecord"`).
2. Send ACI fault/event records to the same scope index (for `"sourceKind": "auto"`, `"includeAci": true`) or configure a dedicated profile with `"sourceKind": "aci_faults"`.
3. To query syslog only without ACI, set `"includeAci": false` (or `"sourceKind": "syslog"` with `"includeAci": false`).

### Qualification Note: HSRP & VRRP

HSRP and VRRP state transitions stay on the **syslog** collection path (`%HSRP-*` / `%VRRP-*`). NX-OS DME HSRP/VRRP classes are not qualified in the TA schema and are not queried.

## 3. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "state_events"` under a scope (for example `prod:dc1`):

```json
{
  "id": "state-events-dc1",
  "lens": "state_events",
  "scope": "prod:dc1",
  "index": "cisco_dc",
  "observer": "sc4s-dc1",
  "validFrom": 1700000000,
  "validUntil": 1900000000,
  "extra": {
    "sourceKind": "auto",
    "burstWarnCount": 5,
    "maxSeverityAttention": 3,
    "includeAci": true
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range / Values |
| --- | --- | --- | --- |
| `sourceKind` | `"auto" \| "syslog" \| "aci_faults" \| "arista_eos" \| "juniper_junos" \| "pan_system" \| "fortigate_event" \| "f5_syslog" \| "cisco_asa_ftd" \| "k8s_events"` | `"auto"` | `"auto"` runs Cisco operational syslog, ACI `faultInst`/`eventRecord` (when `includeAci` is `true`), and all six multi-vendor SC4S operational syslog searches as sequential bounded jobs (one per-source optional job at a time). `k8s_events` is opt-in and fail closed until live readback. |
| `burstWarnCount` | integer | `5` | `[1, 1000]` — devices with `eventCount ≥ burstWarnCount` are flagged `Attention`. |
| `maxSeverityAttention` | integer | `3` | `[0, 7]` — syslog or ACI events with numeric severity `≤ maxSeverityAttention` (`3` = Error or worse: Emergency `0`, Alert `1`, Critical `2`, Error `3`) flag the device `Attention`. |
| `includeAci` | boolean | `true` | Exact boolean. When `false`, excludes ACI syslog (`cisco:aci`, `cisco:dc:aci:syslog`) and skips ACI `faultInst`/`eventRecord` (and ACI `aaaModLR` overlay) queries. Contradictory `{ "sourceKind": "aci_faults", "includeAci": false }` fails validation. |
| `includeChangeMarkers` | boolean | `true` | Exact boolean. When `true` (default), runs bounded redacted overlay searches for `pan:config`, overlapping `snow:change_request` windows, and safe change-correlation audit markers. Set to `false` to skip all overlay searches. |

Unknown keys or out-of-range values fail closed during profile validation.

## 4. Security Boundaries, Provenance Limits & Evidence Honesty

- **Config-Change, AAA/Auth, CLI-Audit & VPN-User Exclusion:** Both SPL builders (`buildSyslogStateSearch`, `buildStateSyslogSearch`, and the Wave 0 `multiVendorSyslog.ts` builders) and client-side normalizers (`normalizeSyslogRow`, `normalizeStateSyslogRow`, `normalizeStateMultiVendorRow`, `normalizeAciFaultEventRow`) enforce allowlists and exclusions before `| head`:
  - **Cisco IOS/NX-OS/ACI:** Excludes config-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CONFIG_I`, `USER_CONFIG`, `SYSTEM_CONFIG`, `COPY_RUNNING_STARTUP`, `CFGLOG_LOGGEDCMD`), AAA/auth categories (`AUTH`, `AUTHPRIV`, `AAA`, `DAEMON`, `VSHD`, `SEC_LOGIN`, `SSH`), and ACI audit/session categories (`AUDIT`, `SESSION`, `LOGIN`).
  - **Arista EOS:** Allowlists operational categories only, blocking `%SYS-5-CONFIG_E`, `CONFIG_*`, `AAA`, `CLI`, and `SECURITY` messages.
  - **Juniper Junos:** Allowlists `rpd`, `chassisd`, `l2ald`, `mib2d`, `bfdd`, blocking `mgd` commit audit and `sshd` login events.
  - **Palo Alto PAN-OS:** Allowlists `subtype` in `routing`, `ha`, `vpn`, blocking `subtype=general` admin logins and config commits.
  - **Fortinet FortiGate:** Allowlists operational `logid` prefixes (`01000200`, `01000203`, `01000370`, `01010371`, `01130229`), blocking admin login (`0100032001`) and SSL-VPN user (`0101039424`) events.
  - **F5 BIG-IP:** Allowlists explicit operational `mcpd`/`sod`/`tmm` (including numbered `tmm<N>`) codes and drops `AUDIT` messages, blocking `01070417` (`AUDIT`) and `01220002` (iRule free-form HTTP text).
  - **Cisco ASA/FTD:** Allowlists explicit 6-digit operational IDs and blocks `Username\s*=`, excluding remote-access VPN user messages such as `%ASA-6-713228`.
- **Redacted Config-Change & Change-Window Overlay Privacy:** When `includeChangeMarkers` is `true` (default), separate bounded searches overlay `"info"` / `"neutral"` timeline markers without mixing them into operational device rows, KPIs, or fault verdicts:
  - **`pan:config` (PAN TA 7523):** `buildPanConfigChangeSearch` projects only `_time`, `host`, `sourcetype`, `change_source="pan_config"`, `change_id` (from `seqno` / `change_id`), and `subtype`. It never selects or projects `cmd`, `command`, `diff`, `xpath`, `user`, `username`, `admin`, `login`, or `_raw`.
  - **`snow:change_request` (ServiceNow TA 1928):** `buildSnowChangeWindowSearch` projects only ticket `number` (`change_id` matching `^[A-Za-z]{2,10}[0-9]{1,16}$`), `dv_state`/`state` (`lifecycle`), and overlapping `work_start..work_end` / `start_date..end_date` (`change_window`). `short_description`, `description`, and user identities are never selected.
  - **Change-Correlation Audit Sources (`docs/change-correlation/`):** `buildChangeCorrelationOverlaySearch` projects only timestamp, host, and opaque identifiers (`txId`/`instanceId`/`logid`) from `cisco:dc:aci:class` (`aaaModLR`), `cisco:dnac:audit:logs`, and `cisco:sdwan:audit:logs`, omitting actors, diffs, and nested detail blobs.
  - **Skip Command-Only Sources (`not_covered`):** Any source or event that carries only raw CLI command text without a timestamp, host/ticket, and opaque change identifier is skipped (`changeOverlayCoverage: "not_covered"`) rather than redacted in place. Device config-change syslog (`VSHD_SYSLOG_CONFIG_I`, `CFGLOG_LOGGEDCMD`, `CONFIG_E`, `UI_COMMIT`, `pan:system` `subtype=general`, `01070417`) remains strictly excluded from operational rows, and **SC4S remains the primary collector for operational syslog**.
- **Server-Side Projection & Row Caps:** Every search emits `| head <maxRows + 1>` before `| table <allowlisted fields>` (strictly within `LENS_FIELD_ALLOWLISTS.state_events`), dropping `_raw` and all sensitive fields server-side with no post-`| head` `| where` filtering.
- **Provenance Limits:** SC4S `cisco:ios` and Cisco NX-OS DME `faultInst` have been live-verified against PseudoCo (`se_demo_readonly`). Multi-vendor SC4S sourcetypes (`arista:eos`, `juniper:junos:structured`, `pan:system`, `fortigate_event`/`fgt_event`, `f5:bigip:syslog`, `cisco:asa`/`cisco:ftd`/`cisco:ftd:syslog`) and redacted change-overlay sourcetypes (`pan:config`, `snow:change_request`, `cisco:dnac:audit:logs`, `cisco:sdwan:audit:logs`, `aaaModLR`) are grounded in SC4S/TA schemas and vendor documentation and verified against synthetic fixtures, but remain **unverified against live deployed feeds**.
- **Degraded Coverage:** If any source returns `blocked`, `unavailable`, or hits the row cap (`partial`), 0-event runs report `Unknown` (never `None observed`), and Matrix cells without observed events switch from `None observed` to `Unknown`.

## 5. Verification Checklist

1. Verify SC4S or DCN TA events exist in the target index:
   `index=<index> (sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog" OR sourcetype="cisco:aci" OR sourcetype="cisco:dc:aci:fault") | head 5 | table _time host sourcetype category mnemonics code severity descr syslog_msg`
2. Open **Application Atlas → Protocols → State-Change Timeline**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm:
   - Overview shows a single-sentence verdict, up to 4 KPI tiles, flagged-first device rows with `Show all (N)`, the chronological **Device timeline** (`SwimlaneTimeline`), and the **Operational domains** distribution bar.
   - Matrix shows **Device × operational domain** (`HeatMatrix`) with `None observed` when uncapped and `Unknown` when capped or partial.
   - Clicking any device row, timeline dot, or matrix cell opens the detail drawer with Status first, transition history, the HSRP/VRRP syslog qualification note, and a `literal()`-quoted **Open raw events in Splunk** link.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (NX-OS DME `faultInst` + SC4S `cisco:ios` & `udp://5514` syslog)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** `3` deduplicated NX-OS DME `faultInst` records (`F1680` across `198.18.131.3` and `198.18.131.4`, deduplicated server-side by `(device, dn, code, lifecycle)` while keeping ACI `faultInst`/`eventRecord` distinct via `_cd|splunk_server|index`). SC4S 3.49.0 (`atlas-sc4s.service`, UDP/TCP `5515` → HEC `atlas-sc4s-syslog`) verified end-to-end routing NX-OS syslog into `index=cisco_dc` with `sourcetype="cisco:ios"` alongside existing `udp://5514` (`cisco:dc:nexus9k:syslog`).

