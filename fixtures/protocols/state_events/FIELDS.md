# `state_events` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/state_events/` are grounded in the shared SC4S / NX-OS / ACI operational syslog contract (`frontend/src/protocols/shared/adapters/nxosSyslog.ts`), Cisco DC Networking TA (`cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog`, `cisco:dc:aci:fault`, `cisco:dc:aci:event`, `cisco:dc:aci:class`), and `LENS_FIELD_ALLOWLISTS.state_events` (`frontend/src/protocols/shared/fields.ts`).

## `nxos_state_syslog.ndjson` (SC4S `cisco:ios` / `cisco:aci` & DCN TA `cisco:dc:nexus9k:syslog` / `cisco:dc:aci:syslog`)

| Field | Grounding | Meaning in `state_events` |
| --- | --- | --- |
| `_time` | epoch seconds | Event timestamp |
| `host` | `props.conf` (`EVAL-dest`, `EVAL-dvc`) | Reporting switch hostname or management IP (`192.0.2.11` preserved intact; `leaf-01.dc1.local` shortened to `leaf-01`) |
| `sourcetype` | SC4S (`cisco:ios`, `cisco:aci`) or DCN TA (`cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog`) | Syslog source type |
| `category` | `props.conf` `EXTRACT-fields` / `nxosSyslog.ts` `| rex` | Cisco facility (`ETHPORT`, `LINK`, `BGP`, `OSPF`, `ISIS`, `BFD`, `STP`, `ETH_PORT_CHANNEL`, `HSRP`, `VRRP`, `PIM`) |
| `severity_id` | `props.conf` `EXTRACT-fields` / `nxosSyslog.ts` `| rex` | Syslog severity `0`–`7` |
| `mnemonics` | `props.conf` `EXTRACT-fields` / `nxosSyslog.ts` `| rex` | Operational mnemonic |
| `syslog_msg` | `props.conf` `EXTRACT-fields` / SC4S message body | Operational transition message |
| `interface` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional affected interface |
| `neighbor_ip` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional routing neighbor IP |
| `vrf` | `nxosSyslog.ts` / `SYSLOG_OP_FIELDS` | Optional VRF context |

### Qualification Note (HSRP/VRRP & Exclusions)

- **HSRP/VRRP:** Collected on the syslog path (`cisco:ios`, `cisco:dc:nexus9k:syslog`); NX-OS DME HSRP/VRRP classes are not qualified in the TA schema.
- **Excluded Categories & Mnemonics:** AAA/auth categories (`AUTH`, `AUTHPRIV`, `AAA`, `DAEMON`, `VSHD`, `SEC_LOGIN`, `SSH`) and config-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CONFIG_I`, `USER_CONFIG`, `SYSTEM_CONFIG`, `COPY_RUNNING_STARTUP`, `CFGLOG_LOGGEDCMD`) are excluded both in SPL (`buildSyslogStateSearch`) and client-side (`normalizeSyslogRow`, `normalizeStateSyslogRow`).

## `aci_fault_event.ndjson` (Cisco DC Networking ACI `faultInst` & `eventRecord`)

Grounded in `docs/change-correlation/sources/aci.md`, `docs/FEATURE_SOURCE_OBSERVATIONS.md` (`faultRecord`, `eventRecord`, `faultInst` classInfo collector), and `LENS_FIELD_ALLOWLISTS.state_events`:

| Field | Grounding | Meaning in `state_events` |
| --- | --- | --- |
| `_time` | epoch seconds | Indexed timestamp (falls back to `lastTransition` or `created`) |
| `host`, `apic_host` | `cisco_nexus_aci.py` (`apic_host`) | Reporting APIC controller host |
| `sourcetype` | `cisco:dc:aci:fault`, `cisco:dc:aci:event`, or `cisco:dc:aci:class` | ACI fault/event source type |
| `component` | `cisco_nexus_aci.py` (`component`) | Must be `faultInst` or `eventRecord` when reading `cisco:dc:aci:class` (other classes like `topSystem` are ignored) |
| `dn`, `affected` | APIC `faultInst` / `eventRecord` attributes | Managed-object DN (`topology/pod-<p>/node-<n>/...` attributes to `pod-<p>/node-<n>`) |
| `code`, `rule` | APIC `faultInst` / `eventRecord` attributes | Fault or event code (e.g. `F0546`, `F1296`, `E4204936`) |
| `descr`, `cause`, `subject`, `type`, `lifecycle` | APIC `faultInst` / `eventRecord` attributes | Fault/event description and lifecycle state (`raised`, `soaking`, `cleared`, `created`) |
| `severity` | APIC fault severity (`critical`, `major`, `minor`, `warning`, `info`, `cleared`) | Mapped to numeric syslog-aligned scale `0`–`7` (`critical=2`, `major=3`, `minor/warning=4`, `info/cleared=6`) |
| `domain` | APIC fault domain (`infra`, `access`, `tenant`, etc.) | Operational ACI domain (AAA/auth domains excluded) |
| `created`, `lastTransition` | APIC ISO-8601 timestamps | Source creation and transition timestamps |

## `multi_vendor_state_syslog.ndjson` & `multi_vendor_excluded_leaks.ndjson` (SC4S Multi-Vendor Operational Syslog)

Grounded in `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts`, SC4S vendor parser sourcetypes, and `LENS_FIELD_ALLOWLISTS.state_events`:

| Vendor Sourcetype | Operational Allowlist / Fields | Excluded Leak-Attempt Coverage |
| --- | --- | --- |
| `arista:eos` | `category` in `ARISTA_OPERATIONAL_CATEGORIES` (`BGP`, `LINEPROTO`, `OSPF`, `MLAG`, `LACP`, `STP`, etc.); `mnemonics`, `severity_id`, `syslog_msg`, `interface`, `neighbor_ip`, `vrf` | Excludes `%SYS-5-CONFIG_E`, `CONFIG_*`, `AAA`, `CLI`, `SECURITY` |
| `juniper:junos:structured` | `category` / `daemon` in `rpd`, `chassisd`, `l2ald`, `mib2d`, `bfdd`; `mnemonics`, `syslog_msg`, `interface`, `neighbor_ip`, plus `severity_id` only when an RFC `<PRI>` header is present (`juniper:junos:firewall` SRX RT_FLOW belongs to `drops`, not `state_events`) | Excludes `mgd` (`UI_COMMIT`), `sshd` (`SSHD_LOGIN_FAILED`), and non-operational daemons |
| `pan:system` | `subtype` in `routing`, `ha`, `vpn`; `eventid`, `severity` (`critical`/`high`/`medium`/`low`/`informational`, derived into `severity_id`), `syslog_msg`, `neighbor_ip`, `vrf` | Excludes `subtype=general` (admin logins and config commits) |
| `fortigate_event`, `fgt_event` | `logid` starting with `01000200`, `01000203`, `01000370`, `01010371`, `01130229`; `subtype`, `level` (`emergency`..`debug`, derived into `severity_id`), `logdesc`, `syslog_msg`, `interface`, `neighbor_ip` | Excludes admin login (`0100032001`) and SSL-VPN user (`0101039424`) log IDs |
| `f5:bigip:syslog` | `code` in `F5_OPERATIONAL_CODES` (`01070638`, `010c0018`, etc.); `category` (`mcpd`, `sod`, `tmm`, `tmm<N>`), `severity_id`, `syslog_msg` | Excludes `01070417` (`AUDIT`) and `01220002` (iRule free-form text) |
| `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog` | `mnemonics` (6-digit ID) in `ASA_OPERATIONAL_IDS` (`104001`, `105003`, `318003`, `411001`, `713049`, `713050`, `713120`, etc.); `interface`, `neighbor_ip` | Excludes `713228` and any message matching `Username\s*=` |

## `change_overlay.ndjson` (Redacted Config-Commit & Change-Window Overlay)

Grounded in `LENS_FIELD_ALLOWLISTS.state_events` (`change_window`, `change_source`, `change_id`), `frontend/src/changeVerification/serviceNow.ts` (`snow:change_request`, Splunkbase 1928), Palo Alto Networks TA (`7523`, `pan:config`), and `docs/change-correlation/` (`aci.md`, `catalyst.md`, `sdwan.md`):

| Source | Projected / Allowlisted Fields | Privacy / Omitted Fields |
| --- | --- | --- |
| `pan:config` (PAN TA 7523) | `_time`, `host`, `sourcetype`, `change_source="pan_config"`, `change_id` (from `seqno` / `change_id`), `subtype` | Never selects or projects `cmd`, `command`, `diff`, `xpath`, `user`, `username`, `admin`, `login`, or `_raw`. Events without an opaque `change_id`/`seqno` are skipped (`not_covered`). |
| `snow:change_request` (ServiceNow 1928) | `_time`, `host`, `sourcetype`, `change_source="snow"`, `change_id` (`number` matching `^[A-Za-z]{2,10}[0-9]{1,16}$`), `change_window` (`work_start..work_end` or `start_date..end_date`), `lifecycle` (`dv_state`/`state`) | Never selects or projects `short_description`, `description`, `assigned_to`, `requested_by`, or user fields. Non-overlapping windows are excluded. |
| `cisco:dc:aci:class` (`component="aaaModLR"`), `cisco:dnac:audit:logs`, `cisco:sdwan:audit:logs` | `_time`, `host`/`apic_host`, `sourcetype`, `change_source` (`aci_audit`/`catalyst_audit`/`sdwan_audit`), `change_id` (`txId`/`instanceId`/`logid`), `code`, `affected`, `domain`, `type` | Never selects or projects `user`, `userId`, `loguser`, `descr`, `changeSet`, `details`, `additionalDetails`, `auditdetails`, or `logmessage`. |

### Fields Not Yet Verified in a Deployed Feed

The synthetic `cisco:dc:aci:fault` / `cisco:dc:aci:event` / `cisco:dc:aci:class` (`faultInst`, `eventRecord`) fault attributes (`rule`, `lifecycle`, `lastTransition`), SC4S `cisco:ios` / `cisco:aci` HSRP/VRRP/STP/PIM syslog payloads, all multi-vendor SC4S operational sourcetypes (`arista:eos`, `juniper:junos:structured`, `pan:system`, `fortigate_event`, `fgt_event`, `f5:bigip:syslog`, `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog`) and their extracted fields (`subtype`, `eventid`, `logid`, `logdesc`, `daemon`, `code`, `mnemonics`), and the redacted change-marker overlay sourcetypes (`pan:config`, `snow:change_request`, `cisco:dnac:audit:logs`, `cisco:sdwan:audit:logs`, `aaaModLR`) with `change_window`, `change_source`, and `change_id` are grounded in SC4S parser definitions, vendor documentation, and TA extracts; live emission against deployed feeds remains to be verified per environment.
