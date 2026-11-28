# Certificate Blast-Radius Fixtures & Schema Provenance

All synthetic events in `fixtures/cert-blast-radius/` use RFC 5737 / RFC 1918 documentation/private addresses and `.example.com` / `.example.invalid` names, and are strictly grounded in extracted Splunk TA / app artifacts or explicitly pinned documentation for unqualified sources.

## 1. Qualified Sources

### 1.1 `stream:tcp` — Splunk App for Stream `8.1.6`
- **Provenance:** `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/tcp` and compatibility aliases in `frontend/src/protocols/lenses/tcp_tls/adapter.ts`.
- **Projected Fields (allowlist):**
  - `_time`, `host`, `sourcetype`
  - `src_ip`, `dest_ip`, `dest_port`
  - `ssl_version`, `tls_version`
  - `ssl_subject`, `ssl_cert_subject`, `ssl_subject_common_name`, `ssl_issuer`
  - `ssl_validity_end`, `ssl_cert_not_after`, `ssl_end_time`, `ssl_cert_days_remaining`, `ssl_cert_self_signed`
  - `ssl_error`, `sni`
- **Operational Caveats:**
  - `streams/tcp` ships with `statsOnly: true` (Estimate mode) by default; `stream:tcp` certificate fields are absent until switched to `statsOnly: false` (Enabled) with SSL extraction enabled.
  - `ssl_cert_not_after`, `ssl_end_time`, `ssl_cert_days_remaining`, `ssl_cert_subject`, `ssl_subject_common_name`, `tls_version`, `ssl_error`, and `sni` are compatibility aliases tolerated alongside native `streams/tcp` fields (`ssl_validity_end`, `ssl_subject`, `ssl_issuer`, `ssl_version`, `ssl_cert_self_signed`); verify against your deployed `stream:tcp` event sample.

### 1.2 `cisco:ise:syslog` — Cisco Enterprise Networking Add-on for Splunk `4.0.60` (Splunkbase `7538`)
- **Provenance:**
  - `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/default/props.conf` (`[cisco:ise:syslog]`, lines 2372–2478)
  - `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/default/transforms.conf` (`cisco_ise_keyvalue_extraction`, `cisco-ise-open-ssl-err-msg`, lines 140–255)
  - `research/extracted/cisco-enterprise-networking-add-on-for-splunk_4060/TA_cisco_catalyst/lookups/cisco_ise_message_catalog_420.csv` & `cisco_ise_message_catalog_2024.csv`
- **Overview-Safe Projected Fields:**
  - `_time`, `host`, `sourcetype`
  - `MESSAGE_CODE` (e.g., `12508`, `12514`, `12515`, `12516`, `12517`, `12520`, `12153`, `12321`, `34100`, `34101`, `60467`, `91053`, `91060`)
  - `FailureReason`, `OpenSSLErrorMessage`, `EapAuthentication`, `AuthenticationMethod`
  - `Device_IP_Address`, `DestinationIPAddress`, `NAS_Port_Id`
  - Optional KV-extracted cert attributes when present: `ssl_subject`, `ssl_issuer`, `ssl_validity_end`, `ssl_cert_not_after`, `ssl_cert_days_remaining` (unverified in live ISE syslog feeds; treated as optional)
- **Strict Privacy Boundary (ROW-EXPANSION ONLY):**
  - TA `4.0.60` extracts user and endpoint identity fields (`user`, `src_user`, `user_name`, `src_user_name`, `x_user`, `UserName`, `User-Name`, `User_Name`, `OriginalUserName`, `Admin`, `AdminName`, `PortalUser`, `User`, `Calling-Station-ID`, `calling_station_id`, `src_mac`).
  - These identity fields **MUST NEVER** appear in blast-radius overview SPL (`| table ...`) or overview correlation objects (`NormalizedCertRecord`, `CertBlastRadiusItem`). They are only permitted in an explicit single-row expansion query (`buildIseCertRowExpansionSearch` with `includeRowExpansion: true`).
  - `[cisco:ise:custom:certs_trusted_certificate]` (`props.conf:2602`) is present in TA `4.0.60` without verified field extractions in the lab and is **not** queried by default.

## 2. Unqualified Sources (Fail-Closed `not_covered`)

### 2.1 OpenTelemetry `tls_check` (`otel_tls_check`)
- **Status:** **UNQUALIFIED — fail-closed `not_covered`**. Zero Splunk queries are generated or executed.
- **Verification:** Inspected `research/extracted/Splunk_TA_otel_linux_x86_64_01620/` and `research/extracted/splunk-otel-collector-chart_01610/`; neither package defines a `tlscheck` / `tls_check` receiver schema, metric name, or Splunk field extraction.
- **Pinned Upstream References:**
  - OpenTelemetry Collector Contrib `tlscheckreceiver`: <https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/tlscheckreceiver>
  - Splunk Distribution of the OpenTelemetry Collector documentation: <https://docs.splunk.com/observability/en/gdi/opentelemetry/opentelemetry.html>
- **Rule:** Do not invent metric names (e.g., `tlscheck.time_left`) or sourcetypes until an extracted collector configuration and verified HEC metric/log schema exist under `research/extracted/`.

### 2.2 F5 iControl REST Certificates (`f5_icontrol`, Splunkbase `2680`)
- **Status:** **UNQUALIFIED — fail-closed `not_covered`**. Zero Splunk queries are generated or executed.
- **Verification:** `research/package-manifest.json` lists `Splunk Add-on for F5 BIG-IP` (Splunkbase `2680`, version `7.0.1`) as `pending_authenticated_download`; no extracted files exist under `research/extracted/` (consistent with `frontend/src/protocols/lenses/lb_health/adapter.ts` and `fixtures/protocols/lb_health/FIELDS.md`).
- **Pinned Upstream References:**
  - Splunkbase `2680` (`Splunk Add-on for F5 BIG-IP`): <https://splunkbase.splunk.com/app/2680>
  - Splunk docs for F5 BIG-IP sourcetypes (`f5:bigip:icontrol` / SSL certificate endpoints): <https://docs.splunk.com/Documentation/AddOns/released/F5BIGIP/Sourcetypes>
- **Rule:** Do not invent `f5:bigip:icontrol` certificate field names until the authenticated TA archive is downloaded, extracted under `research/extracted/`, and checksummed in `research/package-manifest.json`.

## 3. Global Forbidden Overview Fields
Never project or return in overview output:
`_raw`, `cookie`, `password`, `passwd`, `authorization`, `form_data`, `uri_query`, `sql_statement`, `community`, `varbind_list`, `payload`, `raw_packet`, `src_content`, `dest_content`, `ssl_session_id`, `http_url`, `login`, and all ISE/user identity fields listed in Section 1.2.
