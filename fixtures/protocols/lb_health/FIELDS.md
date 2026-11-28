# `lb_health` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/lb_health/` are grounded in:
- `fixtures/raw/FIELDS.md` ("Ecosystem load balancer and cloud flow logs")
- `frontend/src/ecosystem/loadBalancerEvidence.ts` (`F5_LTM_HTTP`, `AWS_ELB_ACCESS`)
- `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts` (`F5_OPERATIONAL_CODES`, `buildF5SyslogSearch`)
- `frontend/src/protocols/shared/fields.ts` (`LENS_FIELD_ALLOWLISTS.lb_health`, `FORBIDDEN_SENSITIVE_FIELDS`)
- `vendor/splunk-cisco-skills/skills/splunk-syslog-web-proxy-ta-setup/scripts/render_assets.py` (sourcetype registry)
- `research/package-manifest.json`:
  - Splunk Add-on for F5 BIG-IP (Splunkbase `2680`, version `7.0.1`) — archive `pending_authenticated_download` under `research/extracted/`
  - Splunk Add-on for Citrix NetScaler (Splunkbase `2770`, version `8.2.5`) — archive `pending_authenticated_download` under `research/extracted/`
  - Splunk Add-on for HAProxy (Splunkbase `3135`) — archive `pending_authenticated_download` under `research/extracted/`
  - Splunk Add-on for NGINX (Splunkbase `3258`, version `3.3.2`) — archive `pending_authenticated_download` under `research/extracted/`
  - Cloudflare App for Splunk (Splunkbase `4501`, version `2.3.1`) — archive `pending_authenticated_download` under `research/extracted/`
- `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/` (**Extracted & Qualified**):
  - `default/props.conf`, `default/transforms.conf`, `default/inputs.conf`, and `default/data/models/Cisco_Security.json` for `cisco:multicloud:defense:*`
- AWS ALB Access Logs (`aws:elb:accesslogs`, `aws:alb:accesslogs`) and AWS NLB TLS Access Logs (`aws:elb:accesslogs`, `aws:nlb:accesslogs`)

## `f5_ltm_irule.ndjson` (`f5:bigip:ltm:http:irule`, `f5:bigip:ltm:lb:failed:irule`, `f5:bigip:ltm:failed:irule`)

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time` | epoch seconds | Event timestamp |
| `host` | string | BIG-IP / syslog collector host (`bigip-01`) |
| `sourcetype` | `f5:bigip:ltm:http:irule` / `lb:failed:irule` / `failed:irule` | F5 BIG-IP TA or SC4S iRule HSL sourcetype |
| `f5_irule` | `Splunk-iRule-HTTP` / `Splunk-iRule-LB_FAILED` | Distinguishes forwarded HTTP transactions from `LB_FAILED` balancer failures |
| `vip` | `IP::local_addr` (optional `%rd` route domain) | Virtual server IP owned by the balancer |
| `virtual_server` | `LB::server` | Virtual server / pool string |
| `pool` | `pool` / `pool_name` / first token of `virtual_server` | Selected LTM pool |
| `node`, `node_port` | `LB::server addr` / `port` | Selected pool member IP (optional `%rd`) and port; omitted on `LB_FAILED` |
| `src_ip` | `IP::client_addr` | Client IP (optional `%rd`) |
| `http_method` | `HTTP::method` | HTTP request method |
| `http_status` | `HTTP::status` | Backend HTTP status (`>= 500` with member = target error) |
| `req_elapsed_time` | `req_elapsed_time` (ms; fallback `response_time` / `time_taken`) | Elapsed request-to-response time in milliseconds |
| `bytes_in`, `bytes_out` | Content-Length headers | Request and response byte counters |

## `f5_syslog.ndjson` (`f5:bigip:syslog`, Splunkbase `2680` v7.0.1)

Grounded via `buildF5SyslogSearch` and `F5_OPERATIONAL_CODES` in `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts`. Operational codes only (`01070638`/`01070640` member/node down, `01070727`/`01070728` member/node up, `01071681`/`01071682` pool/member status, `01010029` SNAT exhaustion, `010c*` HA state transitions). `01070417` (`AUDIT`) and `01220002` (iRule freeform) are excluded at SPL and normalization time.

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `f5:bigip:syslog` | Syslog event timestamp, BIG-IP host, sourcetype |
| `pool` | `buildF5SyslogSearch` `rex` / `eval` | Affected pool path (e.g. `/Common/pool_web`) or SNAT pool |
| `pool_member`, `member_ip`, `member_port` | `buildF5SyslogSearch` `rex` + `parseSocketMember` | Pool member `IP:port` |
| `member_status` | Derived from code / syslog transition | `down`, `up`, `snat_exhausted`, `ha_transition` |
| `snat_pool` | `buildF5SyslogSearch` `rex` on `01010029` | Exhausted SNAT pool name |
| `error_reason`, `status` | Mapped F5 8-hex code | Operational F5 event code (`01070638`, `01070727`, `01010029`, etc.) |

### F5 iControl REST (`f5_icontrol`, Splunkbase `2680` v7.0.1 — Unqualified)

- `Splunk_TA_f5-bigip` v7.0.1 archive is **not extracted** under `research/extracted/`.
- Vendor documentation ([Splunk Add-on for F5 BIG-IP](https://splunkbase.splunk.com/app/2680)) covers iControl REST modular inputs (`f5:bigip:icontrol` / `f5:bigip:ltm:*` metrics and certificate telemetry), but exact CIM/extracted field names are **unverified** without the TA `props.conf`/`transforms.conf`.
- The `f5_icontrol` `sourceKind` fails closed as **`not_covered`** and executes zero Splunk searches.

## `aws_alb_nlb.ndjson` (`aws:elb:accesslogs`, `aws:alb:accesslogs`, `aws:nlb:accesslogs`)

### AWS Application Load Balancer (`app/...`)

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time` | epoch seconds | Request completion timestamp |
| `host` | string | AWS TA collector host (`aws-ta-hf`) |
| `sourcetype` | `aws:elb:accesslogs` / `aws:alb:accesslogs` | AWS ELB/ALB access log sourcetype |
| `elb` | ALB resource ID (`app/<name>/<id>`) | Load balancer identifier |
| `target_group` | ARN (`targetgroup/<name>/<id>`) | Target group / pool identifier |
| `target_ip`, `target_port` | field 5 (`target:port`, `-` when not forwarded) | Selected backend target IP and port |
| `src_ip` | field 4 (`client:port` IP) | Client IP |
| `dest_ip` | field 34 (`ip_address`) | Load balancer node IP |
| `elb_status_code` | field 9 | Status code returned by ALB (`>= 500` without target 5xx or with `error_reason` = balancer error) |
| `target_status_code` | field 10 (`-` when no target contacted) | Status code returned by target (`>= 500` = target error) |
| `error_reason` | field 25 | ALB error reason (`NoHealthyTargets`, `TargetTimeout`, `LambdaUnhandled`, etc.) |
| `actions_executed` | field 23 | ALB rule actions (`forward`, `authenticate`, `waf`, etc.) |
| `request_processing_time`, `target_processing_time`, `response_processing_time` | fields 6–8 (seconds, `-1` when unset) | Summed and converted to ms for request latency |
| `bytes_in`, `bytes_out` | fields 11–12 | Received and sent bytes |
| `ssl_protocol`, `tls_version` | fields 15–16 | TLS cipher suite and protocol version |

### AWS Network Load Balancer TLS (`net/...`)

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `sourcetype` | `aws:elb:accesslogs` / `aws:nlb:accesslogs` | AWS NLB TLS access log sourcetype |
| `elb` | NLB resource ID (`net/<name>/<id>`) | Load balancer identifier |
| `listener` | NLB field 5 | TLS listener ID |
| `src_ip`, `dest_ip` | NLB fields 6–7 | Client IP and listener endpoint IP (NLB does not log backend target IP) |
| `connection_time_ms`, `handshake_time_ms` | NLB fields 8–9 (ms) | Total connection duration and TLS handshake latency (`handshake_time_ms` used for latency p95) |
| `bytes_in`, `bytes_out` | NLB fields 10–11 | Decrypted client bytes in/out |
| `ssl_protocol`, `tls_version` | NLB fields 14–15 | TLS cipher and protocol |
| `tls_alert` | NLB field 12 | TLS alert sent/received (`-`/`none` when absent) |
| `verify_status` | NLB field 21 | `Success` or `Failed:<reason>` |

## `haproxy_http.ndjson` (`haproxy:http`, Splunkbase `3135` — Unqualified)

- **Pinned documentation:** [HAProxy HTTP log format (`termination_state`)](https://docs.haproxy.org/2.8/configuration.html#8.5) and [Splunk Add-on for HAProxy (Splunkbase `3135`)](https://splunkbase.splunk.com/app/3135).
- **Qualification status:** `research/extracted/` has no extracted archive for Splunkbase `3135` (`schemaQualified: false`). Raw TA aliases (`frontend`, `backend`, `server`, `status`, `time_backend_response`, `time_request`) are mapped via SPL `eval`/`coalesce` into allowlisted `lb_health` fields (`frontend_name`, `backend_name`, `server_name`, `http_status`, `response_time`).

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `haproxy:http` | Event timestamp, HAProxy host, sourcetype |
| `frontend_name` | HAProxy HTTP log `frontend_name` / TA `frontend` | Frontend VIP/listener name |
| `backend_name` | HAProxy HTTP log `backend_name` / TA `backend` | Backend pool name |
| `server_name` | HAProxy HTTP log `server_name` / TA `server` | Selected server name or `<NOSRV>` |
| `member_ip`, `member_port` | Optional TA / IP enrichment | Backend member IP/port when resolved |
| `http_status` | HAProxy `status_code` / TA `status` | HTTP status code |
| `termination_state` | HAProxy 2–4 char session termination flags | First flag: `S`/`s` (server) vs `C`/`c`/`P`/`L`/`R`/`I`/`D`/`U`/`K` (client/balancer/abort/queue/deny) |
| `response_time` | `coalesce(response_time, time_backend_response, time_request)` | Elapsed time in ms |
| `bytes_in`, `bytes_out`, `http_method`, `src_ip` | HAProxy HTTP log | Volume, HTTP method, client IP |

## `netscaler.ndjson` (`citrix:netscaler*`, Splunkbase `2770` v8.2.5 — Unqualified)

- **Pinned documentation:** [Splunk Add-on for Citrix NetScaler (Splunkbase `2770` v8.2.5)](https://splunkbase.splunk.com/app/2770) and Citrix NetScaler AppFlow / NITRO / Syslog reference.
- **Qualification status:** `research/extracted/` has no extracted archive for `Splunk_TA_citrix-netscaler` (`schemaQualified: false`). Rows lacking `status` and `member_status` telemetry are marked **`not_covered`** rather than assumed healthy.

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `citrix:netscaler`, `citrix:netscaler:ipfix`, `citrix:netscaler:ipfix:syslog`, `citrix:netscaler:syslog`, `citrix:netscaler:nitro` | NetScaler TA sourcetypes |
| `vserver`, `vip` | NetScaler AppFlow/NITRO virtual server | VIP / virtual server name or IP |
| `servicegroup`, `service_name` | NetScaler service group / service | Pool / member service name |
| `member_ip`, `member_port` | Backend service endpoint | Member IP and port |
| `http_status`, `status`, `member_status` | AppFlow HTTP status or NITRO/syslog `UP`/`DOWN`/`OUT OF SERVICE` | VIP vs service-member health status |
| `error_reason` | Failure / monitor reason | Distinguishes vserver-level failure from target HTTP/monitor error |
| `response_time`, `bytes_in`, `bytes_out`, `tls_version`, `ssl_protocol` | AppFlow performance & TLS fields | Latency, bytes, TLS protocol |

## `nginx_access.ndjson` (`nginx:plus:access`, `nginx:plus:kv`, `nginx:plus:error`, `nginx:access`, `nginx:error`, `nginx:app:protect`, Splunkbase `3258` — Unqualified)

- **Pinned documentation:** [Splunk Add-on for NGINX (Splunkbase `3258` v3.3.2)](https://splunkbase.splunk.com/app/3258) and [NGINX HTTP log / upstream variables](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#variables).
- **Qualification status:** `research/extracted/` has no extracted archive for `Splunk_TA_nginx` (`schemaQualified: false`). Raw TA/access-log aliases (`status`, `upstream_addr`, `upstream_http_status`) are mapped via SPL `eval`/`coalesce` into allowlisted `lb_health` fields (`nginx_status`, `upstream`, `upstream_status`). Rows lacking status, WAF action, and `error_reason` telemetry render **`not_covered`**.

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `nginx:plus:access`, `nginx:plus:kv`, `nginx:plus:error`, `nginx:access`, `nginx:error`, `nginx:app:protect` | NGINX TA / App Protect sourcetypes |
| `vip`, `pool`, `upstream` | NGINX virtual server, upstream pool, `upstream_addr` | Edge ingress VIP, upstream pool, selected backend `IP:port` |
| `nginx_status` | `coalesce(nginx_status, status, http_status)` | Edge HTTP status returned by NGINX (`>= 500` without upstream 5xx = balancer/edge error) |
| `upstream_status` | `coalesce(upstream_status, upstream_http_status)` | Upstream backend status (`>= 500` = target error) |
| `upstream_response_time`, `request_time` | NGINX upstream/request timing (seconds → ms) | Latency attribution when `response_time`/`time_taken` absent |
| `waf_action`, `waf_rule` | `nginx:app:protect` WAF action/rule | Edge App Protect reject/block (`errorSide = "balancer"`) |
| `error_reason` | Error classification token | Separates `no live upstreams` (balancer) from `upstream timed out` (target) |

## `cloudflare_edge.ndjson` (`cloudflare:json`, `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:http`, Splunkbase `4501` — Unqualified)

- **Pinned documentation:** [Cloudflare App for Splunk (Splunkbase `4501` v2.3.1)](https://splunkbase.splunk.com/app/4501) and [Cloudflare Logpush HTTP Requests / Firewall Events schema](https://developers.cloudflare.com/logs/reference/log-fields/zone/http_requests/).
- **Qualification status:** `research/extracted/` has no extracted archive for Cloudflare App `4501` (`schemaQualified: false`). Logpush PascalCase fields (`EdgeResponseStatus`, `OriginResponseStatus`, `WAFAction`, `WAFRuleID`, `EdgeColoCode`, `OriginIP`, `ClientIP`, `EdgeTimeToFirstByteMs`, `OriginResponseDurationMs`) are mapped via SPL `eval`/`coalesce` into allowlisted `lb_health` fields (`edge_status`, `origin_status`, `waf_action`, `waf_rule`, `cdn_colo`, `member_ip`, `src_ip`, `response_time`).

| Field | Grounding | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `cloudflare:json`, `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:http` | Cloudflare Logpush / Splunk App sourcetypes |
| `vip`, `cdn_colo`, `pool` | Edge hostname/VIP, `EdgeColoCode` (`SJC`, `IAD`) | Cloudflare edge VIP and PoP colo |
| `edge_status`, `origin_status` | `EdgeResponseStatus`, `OriginResponseStatus` | Separates edge 5xx (`balancer`) from origin 5xx and Cloudflare origin timeout codes `502`/`520`–`526` (`target`) |
| `waf_action`, `waf_rule` | `WAFAction`, `WAFRuleID` | Edge WAF block/drop/challenge (`errorSide = "balancer"`) |
| `member_ip`, `src_ip` | `OriginIP`, `ClientIP` | Origin backend IP and client IP (no client PII/cookies/URI query selected) |

## `cisco_mcd.ndjson` (`cisco:multicloud:defense:*`, CiscoSecurityCloud `3.7.2` — Qualified)

- **Extracted grounding:** `research/extracted/cisco-security-cloud_372/CiscoSecurityCloud/default/props.conf` & `transforms.conf` & `inputs.conf`.
- **Sourcetypes confirmed in extract:** `cisco:multicloud:defense`, `cisco:multicloud:defense:waf`, `cisco:multicloud:defense:session_summary`, `cisco:multicloud:defense:l7dos`, `cisco:multicloud:defense:tls_error`, `cisco:multicloud:defense:dpi`.

| Field | Grounding (`props.conf` / `transforms.conf`) | Meaning in `lb_health` |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | `cisco:multicloud:defense:*` | MCD gateway event timestamp, collector host, sourcetype |
| `vip` | `coalesce(vip, gatewayName, dvc, host)` (`FIELDALIAS-dvc = gatewayName AS dvc`) | MCD edge gateway identifier |
| `pool` | `coalesce(pool, availabilityZone, region)` | Cloud availability zone / region pool |
| `member_ip`, `member_port` | `coalesce(member_ip, egressDestIp, dest_ip)` / `egressDestPort` | Internal DC/K8s/workload backend IP & port |
| `mcd_action` | `coalesce(mcd_action, vendor_action, action)` (`ALLOW`, `SIG_DETECTED`, `DENY`) | Edge WAF/gateway enforcement action (`DENY`/`tls_error` → `balancer`) |
| `mcd_rule` | `coalesce(mcd_rule, signature, category, signature_id)` | WAF signature / rule / category |
| `http_status` | `coalesce(http_status, status, statusText)` | Internal backend HTTP 5xx (`target` when `mcd_action` is `ALLOW`) |
| `bytes_in`, `bytes_out`, `tls_version` | `toFlowStats_rxBytes`, `toFlowStats_txBytes`, `protoVersion` | Flow volume and TLS version |

### Unverified Fields Pending Live Feed / TA Extraction

- **HAProxy (`3135`):** `termination_state`, `frontend`, `backend`, `server`, `time_backend_response`, `time_request`, `status`.
- **Citrix NetScaler (`2770` v8.2.5):** `vserver`, `servicegroup`, `service_name`, `member_status`, `status`, `error_reason` across AppFlow/IPFIX and NITRO sourcetypes.
- **NGINX (`3258` v3.3.2):** `nginx_status`, `upstream`, `upstream_addr`, `upstream_status`, `upstream_http_status`, `upstream_response_time`, `request_time`, `waf_action`, `waf_rule` on `nginx:plus:*` and `nginx:app:protect`.
- **Cloudflare (`4501` v2.3.1):** `edge_status`, `EdgeResponseStatus`, `origin_status`, `OriginResponseStatus`, `waf_action`, `WAFAction`, `waf_rule`, `WAFRuleID`, `cdn_colo`, `EdgeColoCode`, `OriginIP`, `EdgeTimeToFirstByteMs`, `OriginResponseDurationMs`.
- **F5 BIG-IP (`2680` v7.0.1):** `f5:bigip:syslog` live regex fidelity for `pool`, `pool_member`, and `snat_pool`; all `f5_icontrol` fields remain unverified and disabled (`not_covered`).

### Excluded Sensitive Fields

`_raw`, `cookie`, `form_data`, `uri_query`, `user_id`, `user`, `accountName`, `authorization`, `http_user_agent`, `userAgent`, `http_referrer`, `http_xff`, `http_uri`, `http_url`, `ClientRequestURI`, `ClientRequestUserAgent`, and `ssl_session_id` are never projected (`buildAllowedFieldsClause("lb_health", ...)` and `projectRowToLensAllowlist("lb_health", ...)`).
