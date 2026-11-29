# Certificate Expiration Blast-Radius Correlation

This module (`frontend/src/impact/certBlastRadius/`) correlates expiring or expired TLS/mTLS/802.1X certificates onto an Application Atlas dependency graph or conversation set so teams can identify which VIPs, SNIs, and dependent applications are exposed **before** a certificate expires.

> **UI & Search Wiring Status:** `buildCertExpirySearch()`, `normalizeCertRows()`, `correlateCertBlastRadius()`, and `investigateCertBlastRadius()` are **library/test-verified modules only** and are **not yet wired into `ImpactPage.tsx` or live UI search dispatch**. Use the Verification SPL below to check `stream:tcp` and `cisco:ise:syslog` readiness in Splunk directly.

## Evidence Semantics

- Certificate expiration is a **clock fact** derived from observed validity timestamps (`adm_expiry_epoch = min(...)` computed per event from `ssl_validity_end`, `ssl_cert_not_after`, `ssl_end_time`, or `_time + ssl_cert_days_remaining * 86400`, with zone-less dates interpreted as UTC; `ssl_cert_days_remaining` is used only as a fallback when no validity timestamp is present).
- Blast radius is **graph membership** of the presenting identity (VIP, SNI, destination IP:port, or 802.1X NAS).
- Statements never claim a proven outage or that an application _will_ fail; they report the observed remaining validity window and the dependent applications present on the map.
- When certificate telemetry is missing, unconfigured, or unqualified, the result fails closed as `not_covered` (never reported as "0 expiring certificates" or healthy). When a qualified, configured source query fails or times out, it is recorded in `unavailableSources` (`status: "unavailable"`) and overall coverage becomes `unknown` (or `partial` if other sources succeeded). Overview SPL deduplicates repeated handshakes/authentications (`stats latest(...) min(adm_expiry_epoch) AS adm_expiry_epoch`) before `| head`, and capped searches downgrade overall coverage to `partial`.

## Supported Sources & Onboarding

### 1. Splunk Stream (`stream:tcp`)

- **Macro:** `adm_index_stream` (when configured away from `unconfigured_optional`).
- **Prerequisite:** Splunk App for Stream (`streams/tcp`, v8.1.6+) defaults to **Estimate mode** (`statsOnly: true`), which does not emit `stream:tcp` TLS certificate fields. Enable the `tcp` stream (`statsOnly: false`) with SSL extraction enabled.
- **Projected fields:** `_time`, `host`, `sourcetype`, `src_ip`, `dest_ip`, `dest_port`, `ssl_version`, `tls_version`, `ssl_subject`, `ssl_cert_subject`, `ssl_subject_common_name`, `ssl_issuer`, `ssl_validity_end`, `ssl_cert_not_after`, `ssl_end_time`, `ssl_cert_days_remaining`, `ssl_cert_self_signed`, `ssl_error`, `sni`.

### 2. Cisco ISE 802.1X (`cisco:ise:syslog`)

- **Macro:** `adm_index_ise` (when configured away from `unconfigured_optional`).
- **Prerequisite:** Cisco Enterprise Networking Add-on for Splunk (`TA_cisco_catalyst` 4.0.60, Splunkbase `7538`) or SC4S delivering `cisco:ise:syslog`.
- **Privacy boundary:** Blast-radius overview queries and normalized records **strictly exclude** all user and endpoint identity fields (`user`, `username`, `UserName`, `OriginalUserName`, `src_user`, `Calling-Station-ID`, `calling_station_id`, `src_mac`, `Admin`, `PortalUser`). Only NAS identity (`Device_IP_Address`, `DestinationIPAddress`, `NAS_Port_Id`), certificate attributes (`ssl_subject`, `ssl_issuer`, `ssl_validity_end`), and failure metadata (`MESSAGE_CODE`, `FailureReason`, `OpenSSLErrorMessage`, `EapAuthentication`) appear in overview correlation. Identity fields are permitted only in explicit single-row expansion (`buildIseCertRowExpansionSearch`).

### 3. OpenTelemetry `tls_check` (`otel_tls_check`) — Unqualified (`not_covered`)

- Fails closed as `not_covered` without executing Splunk searches.
- No `tlscheck` receiver extract exists in `research/extracted/Splunk_TA_otel_linux_x86_64_01620/` or `research/extracted/splunk-otel-collector-chart_01610/`. See `fixtures/cert-blast-radius/FIELDS.md` for pinned upstream references.

### 4. F5 iControl Certificates (`f5_icontrol`, Splunkbase `2680`) — Unqualified (`not_covered`)

- Fails closed as `not_covered` without executing Splunk searches.
- `Splunk Add-on for F5 BIG-IP` (`2680` v7.0.1) is `pending_authenticated_download` in `research/package-manifest.json`; no field names are invented until extracted and verified.

## Verification SPL

Verify `stream:tcp` certificate visibility (bounded):

```spl
search `adm_index_stream` sourcetype="stream:tcp" (ssl_validity_end=* OR ssl_cert_not_after=* OR ssl_cert_days_remaining=* OR ssl_subject=*)
| head 50
| table _time host dest_ip dest_port sni ssl_subject ssl_issuer ssl_validity_end ssl_cert_days_remaining
```

Verify Cisco ISE 802.1X certificate/expiry events without identity fields (bounded):

```spl
search `adm_index_ise` sourcetype="cisco:ise:syslog" (MESSAGE_CODE IN ("12508","12514","12515","12516","12517","12520","34100","34101","60467","91053","91060") OR OpenSSLErrorMessage=*)
| head 50
| table _time host Device_IP_Address NAS_Port_Id MESSAGE_CODE FailureReason OpenSSLErrorMessage ssl_subject ssl_validity_end
```
