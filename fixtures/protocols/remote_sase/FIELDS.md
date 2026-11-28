# `remote_sase` Synthetic Fixture Field Grounding

All Remote Access & SASE fields in `fixtures/protocols/remote_sase/` are grounded in `LENS_FIELD_ALLOWLISTS.remote_sase` and `LENS_ROW_EXPANSION_ONLY_FIELDS.remote_sase` (`frontend/src/protocols/shared/fields.ts`), `research/package-manifest.json`, and extracted vendor configuration in `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/`.

## 1. Qualification Status & Pinned References

| Source (`extra.sourceKind`) | Splunkbase / TA                                                                                                                            | Version  | Qualification                                                   | Sourcetype(s)                                                                                                                                                                 | Pinned References                                                                                                                                                                                                                                 |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | -------- | --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `umbrella`                  | [Cisco Secure Access Add-on (`7569`)](https://splunkbase.splunk.com/app/7569)                                                              | `1.0.57` | **UNQUALIFIED** (pending archive)                               | `cisco:secure:access`, `cisco:secure:access:dns`, `cisco:secure:access:proxy`, `cisco:secure:access:firewall`, `cisco:umbrella`, `cisco:umbrella:dns`, `cisco:umbrella:proxy` | [Splunkbase 7569](https://splunkbase.splunk.com/app/7569) · [Cisco Secure Access Log Formats](https://docs.sse.cisco.com/sse-user-guide/docs/manage-logs)                                                                                         |
| `zscaler`                   | [Zscaler TA (`3865`)](https://splunkbase.splunk.com/app/3865) / [App (`3866`)](https://splunkbase.splunk.com/app/3866)                     | `3.0.22` | **UNQUALIFIED** (pending archive)                               | `zscaler:zscalernss`, `zscaler:zia`, `zscaler:zpa`, `zscalernss-web`, `zscalernss-tunnel`, `zscalernss-fw`, `zscalernss-dns`                                                  | [Splunkbase 3865](https://splunkbase.splunk.com/app/3865) · [Splunkbase 3866](https://splunkbase.splunk.com/app/3866) · [Zscaler NSS Feed Output](https://help.zscaler.com/zia/about-nanolog-streaming-service)                                   |
| `asa_vpn`                   | [Splunk Add-on for Cisco ASA (`1620`)](https://splunkbase.splunk.com/app/1620) _(plus CiscoSecurityCloud `3.7.2` `[cisco:asa]` reference)_ | `6.1.2`  | **UNQUALIFIED** (TA `1620` pending archive)                     | `cisco:asa` (AnyConnect / IKEv2 / SVC VPN session & tunnel IDs only)                                                                                                          | [Splunkbase 1620](https://splunkbase.splunk.com/app/1620) · `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/default/props.conf` (lines 1085–1160) & `default/eventtypes.conf` (lines 85–95)                                       |
| `globalprotect`             | [Splunk Add-on for Palo Alto Networks (`7523`)](https://splunkbase.splunk.com/app/7523)                                                    | `4.0.0`  | **UNQUALIFIED** (pending archive)                               | `pan:globalprotect`, `pan:system` (`subtype="vpn"`)                                                                                                                           | [Splunkbase 7523](https://splunkbase.splunk.com/app/7523) · [PAN-OS GlobalProtect Log Fields](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/globalprotect-log-fields) |
| `nvm`                       | [Cisco Security Cloud (`7404`)](https://splunkbase.splunk.com/app/7404) (`CiscoSecurityCloud 3.7.2`)                                       | `3.7.2`  | **TA-extracted** (synthetic fixture only; live feed unverified) | `cisco:nvm:flowdata:v2`                                                                                                                                                       | `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/default/props.conf` (lines 1–81) · `lookups/cisco_nvm_flowdata_fields_lookup.csv`                                                                                                 |

## 2. Field Mapping Onto `LENS_FIELD_ALLOWLISTS.remote_sase`

### Cisco Secure Access / Umbrella (`umbrella` — UNQUALIFIED)

- Projected allowlisted fields: `_time`, `host`, `sourcetype`, `device`, `gateway`, `tunnel`, `vpn`, `action`, `status`, `reason`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `private_ip`, `public_ip`, `org`, `location`, `bytes`, `duration` (latency when present; otherwise `Not covered`).
- Never projects `url`, `uri_query`, `cookie`, `Identities`, or user identifiers in Overview/Matrix.

### Zscaler (`zscaler` — UNQUALIFIED)

- Projected allowlisted fields: `_time`, `host`, `sourcetype`, `device`, `gateway`, `tunnel`, `vpn`, `action`, `status`, `reason`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `private_ip`, `public_ip`, `org`, `location`, `bytes`, `duration` (tunnel/request latency when present; otherwise `Not covered`).
- Never projects `url`, `uri_query`, `cookie`, or user identifiers in Overview/Matrix.

### Cisco ASA AnyConnect VPN (`asa_vpn` — UNQUALIFIED)

- Uses explicit session/tunnel state message IDs documented in `CiscoSecurityCloud/default/eventtypes.conf` (`[cisco_vpn]`, `[cisco_vpn_start]`, `[cisco_vpn_end]`, `[cisco_asa_network_sessions]`, `[cisco_authentication]`):
  `113019`, `113039`, `602303`, `602304`, `713049`, `713050`, `713120`, `713228`, `716001`, `716002`, `716038`, `716039`, `722022`, `722023`, `722028`, `722029`, `722030`, `722031`, `722033`, `722034`, `722037`, `722051`, `751025`.
- Never uses `IN ("LOGIN")`.
- Extracts `mnemonics` (`message_id`), `gateway` (`host`/`dvc`), `tunnel` (`Group`/`tunnel_group`/`signature`), `vpn` (`app`/`signature`/`AnyConnect`), `action`, `status`, `reason`, `src_ip`, `dest_ip`, `private_ip` (`assigned_ipv4`), `bytes`, `duration` (session duration in seconds; request latency remains `Not covered`).
- Overview SPL never selects `user`, `Username`, `user_name`, `username`, `src_user_name`, `src_user`, or raw `syslog_msg` containing `Username = ...`.

### Palo Alto GlobalProtect (`globalprotect` — UNQUALIFIED)

- Queries `sourcetype="pan:globalprotect"` or `sourcetype="pan:system"` with `subtype="vpn"` (never `subtype="general"`).
- Projects `gateway`, `tunnel`, `vpn`, `action`, `status`, `reason`, `src_ip`, `dest_ip`, `private_ip`, `public_ip`, `location`, `device`, `bytes`, `duration` (session duration in seconds), `descr` (`latency_ms` when present; otherwise `Not covered`).

### Cisco NVM (`cisco:nvm:flowdata:v2` — TA-extracted)

- Grounded in `CiscoSecurityCloud/default/props.conf` lines 1–81:
  - `sa` / `sa6` -> `src_ip`
  - `da` / `da6` -> `dest_ip`
  - `sp` -> `src_port`, `dp` -> `dest_port`
  - `obc` + `ibc` -> `bytes`
  - `fet - fst` -> `duration` (flow duration in seconds; network latency remains `Not covered`)
  - `dh` (`dest_hostname`) -> `gateway`
  - `iid` (`src_interface`) / `ds` (`flow_dns_suffix`) -> `tunnel`
  - `fsg` (`flow_report_stage`) -> `status`
  - `pn` (`process_name`) -> sanitized basename only mapped onto `descr` / `reason` (`"Process: <basename>"`). Any value containing cmdline flags, paths, quotes, or shell metacharacters (`/`, `\`, `=`, `;`, `|`, `&`, ` -`) is dropped.
- **Excluded NVM fields:** `parg` (`process_arguments`), `pparg` (`parent_process_arguments`), `ppath`, `pppath`, `process`, `parent_process`, `ht` (`uri_path`), `hh` (`http_host`), and overview identity aliases `pa` (`user`), `liuid` (`logged_in_user`), `liuidp`, `aliul`, `ppa`, `pap`.

## 3. Privacy Boundary & Row-Expansion-Only Fields

- **Overview & Matrix:** `buildAllowedFieldsClause("remote_sase", fields)` WITHOUT `includeRowExpansion`. Identity fields never appear in Overview/Matrix SPL or table cells.
- **Row-expansion-only allowlist (`LENS_ROW_EXPANSION_ONLY_FIELDS.remote_sase`):** strictly `user`, `user_name`, `username`, `src_user_name` — queried ONLY after explicit click on **Expand row identity** in the detail drawer (`includeRowExpansion: true`).
- **Globally forbidden (never projected even in expansion):** `src_user`, `dest_user`, `_raw`, `cookie`, `form_data`, `uri_query`, `login`, `password`, `passwd`, `authorization`, `payload`, `content`.

## 4. Fields Not Verified in a Deployed Live Feed

- All `umbrella` (`7569`), `zscaler` (`3865`/`3866`), `asa_vpn` (`1620`), and `globalprotect` (`7523`) sourcetypes and field aliases remain **UNQUALIFIED** synthetic fixtures pending authenticated Splunkbase archive download and live feed verification.
- `cisco:nvm:flowdata:v2` field aliases are extracted from `CiscoSecurityCloud 3.7.2` (`props.conf:1-81`) and verified synthetically only; live NVM collector emission (`fst`/`fet`, `pn`, `dh`, `iid`, `pa`) remains to be verified against a deployed feed.
