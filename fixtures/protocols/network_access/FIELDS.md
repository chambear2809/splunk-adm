# `network_access` Synthetic Fixture Field Grounding

All Cisco ISE syslog, Monitoring REST, and pxGrid fields in `fixtures/protocols/network_access/` are grounded in `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/default/props.conf`, `default/transforms.conf`, `default/inputs.conf`, `lookups/cisco_ise_message_catalog_420.csv`, `bin/ise/ise_monitoring_resources.json`, `bin/ise/ise_pxgrid_services.json`, and `LENS_FIELD_ALLOWLISTS.network_access` (`frontend/src/protocols/shared/fields.ts`).

## 1. Cisco ISE Syslog (`cisco:ise:syslog`) — Primary Collector: SC4S

- **Grounding:** `TA_cisco_catalyst/default/props.conf` (`[cisco:ise:syslog]`, lines 2372–2478), `transforms.conf` (lines 138–261), and `cisco_ise_message_catalog_420.csv`.
- **SC4S production collector:** SC4S `netauth` / `cisco_ise` parser aggregates multi-line ISE syslog messages and sets `sourcetype="cisco:ise:syslog"`.
- **Operational fields used in Overview & Matrix (no user or MAC identity):**
  - `_time`, `host`, `sourcetype`
  - `MESSAGE_CODE` → `message_code` (`5200` Passed-Authentication; `5231` Guest Authentication Passed; `5232` DACL Download Succeeded; `5233` TrustSec Data Download Succeeded; `5236` Authorize-Only succeeded; `5400` Authentication failed; `5405` RADIUS Request dropped; `5411` Supplicant stopped responding; `5417` Dynamic Authorization failed; `5434` Repeated endpoint failures; `5435` NAS unknown AAA client; `5440` Endpoint abandoned EAP; `11213` Dynamic Authorization timeout; `11504` Prepared EAP-Failure; `11520` Prepared EAP-Failure for inner EAP method; `12508` EAP-TLS handshake failed; `12514` EAP-TLS unknown CA; `12516` EAP-TLS expired certificate; `12552` OCSP failure; `12561` OCSP connection failed). Intermediate EAP steps (`11507` Extracted EAP-Response/Identity, `11521` Prepared EAP-Request/Identity for inner EAP, `11522` Extracted EAP-Response/Identity for inner EAP, `12500` Prepared EAP-Request proposing EAP-TLS with challenge) are intentionally excluded from `ISE_PASSED_CODES` and `ISE_AUTH_MESSAGE_CODES` per `cisco_ise_message_catalog_420.csv` so intermediate exchanges do not inflate pass counts (`11520` is likewise excluded from passes as an inner-EAP failure step).
  - `log_type` / `MESSAGE_CLASS` → `ise_event` (`Passed_Authentications`, `Failed_Attempts`, `RADIUS-Failed-Attempt`)
  - `Device_IP_Address` / `NAS_IP_Address` → `nas_ip`
  - `NetworkDeviceName` / `Device_Name` → `switch` / `device`
  - `NAS_Port_Id` (`FIELDALIAS-cisco-ise-src_int = NAS_Port_Id AS src_int`) / `NAS_Port` → `nas_port_id`, `interface`, `nas_port`
  - `FailureReason` (`FIELDALIAS-reason = FailureReason AS reason`) / `OpenSSLErrorMessage` → `failure_reason`
  - `AuthenticationMethod` / `EapAuthentication` → `auth_protocol` (`dot1x`, `mab`, `EAP-TLS`, `PEAP`)
  - `AuthorizationPolicyMatchedRule` / `SelectedAuthorizationProfiles` → `policy`
  - `Tunnel_Private_Group_ID` (`[cisco-ise-tunnel-private-group-id]`) → `vlan`
  - `security_group_tag` (`[cisco-ise-security-group-tag]`) / `CTS_Security_Group` → `sgt`
  - `Airespace_ACL_Name` / `Filter_Id` → `dacl`
  - `SSID` → `ssid`
  - `action` / `AuthenticationStatus` / `MESSAGE_CODE` classification → `status` (`success` | `failure`)

## 2. Optional Cisco ISE Monitoring / pxGrid (`cisco:ise:monitoring`, `cisco:ise:pxgrid`)

- **Grounding:** `TA_cisco_catalyst/default/props.conf` (lines 2792–2820), `default/inputs.conf` (`[cisco_catalyst_ise_monitoring]`, `[cisco_catalyst_ise_pxgrid]`), `bin/ise/ise_monitoring_resources.json`, `bin/ise/ise_pxgrid_services.json`.
- **Operational fields:** `ise_dataset`, `ise_host`, `nas_ip_address` / `nasIpAddress`, `nas_port_id` / `nasPortId`, `network_device_name` / `networkDeviceName`, `authentication_method` / `authProtocol`, `failure_reason` / `failureReason`, `code`, `selected_azn_profiles`, `passed`, `failed`.
- **Excluded ISE inputs:** `cisco:ise:guest`, `cisco:ise:vulnerability`, `cisco:ise:threat`, `cisco:ise:dataconnect`, and audit/config-change payloads (`ConfigChangeData`, `OpenApiResponse`, `MESSAGE_CODE` `52001`).

## 3. Privacy Boundary & Row-Expansion-Only Identity Fields

- **Overview & Matrix:** Strictly forbid all identity fields in `LENS_ROW_EXPANSION_ONLY_FIELDS.network_access` (`user`, `user_name`, `user-name`, `src_user_name`, `x_user`, `username`, `originalusername`, `admin`, `adminname`, `portaluser`, `src_mac`, `src_ip`) and `ROW_EXPANSION_ONLY_FIELDS` (`calling_station_id`, `user_id`). Overview SPL uses `buildAllowedFieldsClause("network_access", fields)` without `includeRowExpansion`.
- **Single-row opt-in expansion:** Only after the operator selects a single row and clicks the expansion button in the detail drawer does `fetchNetworkAccessRowExpansion` query `includeRowExpansion: true` for that single NAS switch/port/reason.
- **Globally forbidden fields (never projected even in expansion):** `src_user` (TA `EVAL-src_user` exists in `props.conf:2448` and is intentionally never selected), `dest_user`, `_raw`, `cookie`, `form_data`, `uri_query`, `login`, `password`, `authorization`, `ConfigChangeData`, `OpenApiResponse`.

## 4. Fields Not Verified in a Deployed Live Feed

All fixtures in `fixtures/protocols/network_access/` are TA-grounded synthetic records (`ise_syslog_auth.ndjson`, `ise_privacy_leak_negative.ndjson`, `ise_monitoring.ndjson`). The following field spellings have not been verified against a live deployed ISE feed in this repository:

- `cisco:ise:syslog` live SC4S multi-line folded key/value extractions for `OpenSSLErrorMessage`, `Airespace_ACL_Name`, `AuthorizationPolicyMatchedRule`, and `SelectedAuthorizationProfiles` across ISE 3.1–3.5 builds.
- `cisco:ise:monitoring` XML-to-JSON flattened keys (`authStatus.*`, `activeSession.*`, `failureReason.*`) and `cisco:ise:pxgrid` `pxgrid_radius_failures` (`nasIpAddress`, `nasPortId`, `failureReason`, `authProtocol`, `networkDeviceName`) against a live ISE MnT / pxGrid feed.
