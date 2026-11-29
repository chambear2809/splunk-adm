# `tcp_tls` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/tcp_tls/` are grounded in the extracted Splunk Stream 8.1.6 stream definition at `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/tcp`, the existing repository NetFlow grounding in `fixtures/raw/FIELDS.md`, or explicitly pinned upstream documentation for unverified-live OTel synthetic probe receivers.

## `stream:tcp` (`stream_tcp_tls.ndjson`)

Verified directly against `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/tcp` (Splunk App for Stream 8.1.6, where default is `enabled: true`, `statsOnly: true` / Estimate mode):

| Field                                           | TA Type / Units              | Meaning in `tcp_tls`                                                                                                                     |
| ----------------------------------------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `_time`                                         | epoch seconds                | Event timestamp                                                                                                                          |
| `host`                                          | string                       | Forwarder or sensor host                                                                                                                 |
| `sourcetype`                                    | string (`stream:tcp`)        | Splunk Stream TCP sourcetype                                                                                                             |
| `src_ip`, `dest_ip`                             | string (IPv4/IPv6)           | Client and server addresses                                                                                                              |
| `src_port`, `dest_port`                         | integer                      | Ephemeral client port and service port                                                                                                   |
| `bytes_in`, `bytes_out`                         | bytes                        | Directional byte counts                                                                                                                  |
| `packets_in`, `packets_out`                     | packets                      | Directional packet counts                                                                                                                |
| `client_rtt`, `server_rtt`                      | microseconds (µs)            | Average client/server RTT; converted to ms (`/ 1000`) by `adapter.ts`                                                                    |
| `client_rtt_packets`, `server_rtt_packets`      | packets                      | Sample count backing `client_rtt`/`server_rtt` (`0` + `0` = unmeasured)                                                                  |
| `duplicate_packets_in`, `duplicate_packets_out` | packets                      | Duplicate/retransmitted TCP packets                                                                                                      |
| `missing_packets_in`, `missing_packets_out`     | packets                      | Missing packet gaps detected by Stream (contributes to loss/retransmit ratio; note sensor capture drops can also increment this counter) |
| `canceled`, `refused`                           | boolean (`true`/`false`)     | Connection canceled or refused                                                                                                           |
| `tcp_status`                                    | integer (`0`, `1`, `2`)      | Stream 8.1.6 enum: `0=OK`, `1=RESET`, `2=IGNORED`                                                                                        |
| `time_taken`                                    | microseconds (µs)            | Connection duration                                                                                                                      |
| `ssl_version`                                   | string                       | Negotiated SSL/TLS version (e.g. `TLSv1.3`, `TLSv1.2`, `TLSv1.0`, `TLSv1`)                                                               |
| `ssl_cipher_name`                               | string                       | Negotiated TLS cipher suite                                                                                                              |
| `ssl_subject`                                   | string                       | Leaf X.509 certificate subject DN                                                                                                        |
| `ssl_issuer`                                    | string                       | Certificate issuer DN                                                                                                                    |
| `ssl_validity_end`                              | string / epoch               | Certificate expiration timestamp (parsed via `Date.parse` or epoch seconds to compute remaining days relative to query `latest`)         |
| `ssl_cert_self_signed`                          | integer (`1`/`0`) or boolean | Whether the server certificate is self-signed (`streams/tcp` documents `1`/`0`; adapter accepts both `1`/`0` and boolean)                |
| `vxlan_id`                                      | string/integer               | Optional VXLAN VNI when encapsulated                                                                                                     |

### Adapter Compatibility Aliases (Not Emitted by Default Stream 8.1.6)

The adapter also tolerates normalized/CIM alias fields if an external knowledge object or newer TA emits them (`tls_version`, `ssl_cipher`, `cipher_suite`, `ssl_cert_subject`, `ssl_subject_common_name`, `ssl_cert_not_after`, `ssl_end_time`, `ssl_cert_days_remaining`, `sni`, `ssl_error`), and falls back to `retransmits` / `resets` if pre-aggregated. Synthetic fixtures in this directory emit only verified Stream 8.1.6 `streams/tcp` fields (plus the allowlisted Happy Eyeballs fields in `happy_eyeballs.ndjson`).

### Excluded Sensitive Fields

`src_content`, `dest_content`, `ssl_session_id`, and all raw packet/payload fields are strictly excluded by `FORBIDDEN_SENSITIVE_FIELDS` and `buildAllowedFieldsClause` (`| table ...`, which drops `_raw` server-side). Any other unallowlisted fields are dropped both by `| table` and by client-side `projectRowToLensAllowlist`.

## Happy Eyeballs Dual-Stack (`happy_eyeballs.ndjson`)

Uses strictly allowlisted `tcp_tls` fields (`LENS_FIELD_ALLOWLISTS.tcp_tls`) to correlate failed IPv6/AAAA attempts with later successful IPv4 connections to the same destination (`dest_ip` or `sni`/`ssl_subject`):

| Field                               | Type / Values                       | Meaning in Happy Eyeballs                                                                                                            |
| ----------------------------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `ip_version`                        | `4` \| `6` \| `"IPv4"` \| `"IPv6"`  | Observed IP address family (unverified live outside explicit enrichment; falls back to IPv6 address syntax only when `:` is present) |
| `ipv6`                              | boolean (`true`/`false`) or `1`/`0` | Explicit IPv6 attempt indicator                                                                                                      |
| `aaaa_attempt`                      | boolean or status string            | Indicates an AAAA/IPv6 connection attempt preceded fallback                                                                          |
| `happy_eyeballs`                    | boolean                             | Optional upstream Happy Eyeballs tag (never trusted alone without an observed failed IPv6 attempt)                                   |
| `canceled`, `refused`, `tcp_status` | boolean / integer                   | Stream 8.1.6 connection failure indicators on the IPv6 SYN attempt                                                                   |
| `sni`                               | string                              | Optional SNI server name linking IPv6 and IPv4 destination endpoints                                                                 |

**Fail-closed rules:**

- Missing AAAA/IPv6 fields report **Not covered** for Happy Eyeballs and never invent fallback.
- Never claims IPv6 is broken without an observed failed IPv6/AAAA attempt in the UTC window.

## `stream:netflow` (`stream_netflow_fallback.ndjson`)

Grounded in `fixtures/raw/FIELDS.md` (`stream:netflow`):

| Field                   | Type / Units              | Meaning in `tcp_tls` Fallback                                                                                  |
| ----------------------- | ------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `_time`                 | epoch seconds             | Flow export timestamp                                                                                          |
| `host`, `exporter_ip`   | string                    | Exporter switch or NetFlow collector                                                                           |
| `sourcetype`            | string (`stream:netflow`) | NetFlow fallback sourcetype                                                                                    |
| `src_ip`, `dest_ip`     | string                    | Flow endpoints                                                                                                 |
| `src_port`, `dest_port` | integer                   | Flow ports                                                                                                     |
| `bytes`, `packets`      | bytes / packets           | Projected via `eval total_bytes=...` / `eval total_packets=...` into allowlisted `total_bytes`/`total_packets` |

NetFlow fallback rows NEVER emit synthetic RTT, retransmits, resets, or TLS posture — they always render as `Not covered`.

## OpenTelemetry Synthetic Probes (`tcp_check` / `tls_check`)

- **Upstream schema grounding:** Metric names and units are verified against upstream OpenTelemetry Collector Contrib `metadata.yaml` (live HEC collector deployment remains unverified):
  - `tcpcheckreceiver`: <https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/tcpcheckreceiver/metadata.yaml> (`tcpcheck.duration` in `ms`, `tcpcheck.status` as `1`/`0`, attribute `tcpcheck.endpoint`)
  - `tlscheckreceiver`: <https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/tlscheckreceiver/metadata.yaml> (`tlscheck.time_left` in `s`, resource attribute `tlscheck.target`; does **not** emit a handshake duration or pass/fail metric)
- **Opt-in `| mstats` contract (`sourceKind: "tcp_check"` / `"tls_check"`):**
  - Never auto-run on passive tap (`auto` / `stream_tcp`) profiles.
  - Dimensions: `host`, `dest_ip`, `dest_port` (strictly allowlisted; collector transform maps `tcpcheck.endpoint` / `tlscheck.target` to `dest_ip` and `dest_port`).
  - Explicit metrics (no wildcards) mapped onto allowlisted `tcp_tls` aliases:

| `sourceKind` | Upstream OTel Metric | Agg      | Allowlisted Alias            | Unit / Notes                                                                                                              |
| ------------ | -------------------- | -------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `tcp_check`  | `tcpcheck.duration`  | `avg`    | `client_rtt`                 | Milliseconds (`unit: ms`)                                                                                                 |
| `tcp_check`  | `tcpcheck.status`    | `latest` | `probe_status`               | `1` (connected) vs `0` (`unit: "1"`)                                                                                      |
| `tls_check`  | `tlscheck.time_left` | `min`    | `ssl_cert_seconds_remaining` | Seconds until `NotAfter` (`unit: "s"`, negative when expired; `Math.floor(seconds / 86400)` converted explicitly to days) |
