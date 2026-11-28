# Operator Guide: Load Balancer Pool Health (`lb_health`)

**Status:** Staged (synthetic fixture-verified; Cisco Multicloud Defense grounded in extracted CiscoSecurityCloud 3.7.2; NGINX 3258, Cloudflare 4501, HAProxy 3135, Citrix NetScaler 2770 v8.2.5, and F5 2680 v7.0.1 iControl are unqualified pending TA archive extraction)

The **Load Balancer Pool Health** lens inspects VIP, pool/service-group, and member health across **internal load balancers** (**F5 BIG-IP LTM** iRule HSL / SC4S and operational `f5:bigip:syslog`, **AWS ALB/NLB**, **HAProxy**, **Citrix NetScaler**) and **edge reverse-proxy / WAF / CDN** layers (**NGINX**, **Cloudflare**, **Cisco Multicloud Defense**) over a bounded UTC window so operators can tell whether 5xx errors or blocks happened at the **edge** or **internal** pool tier.

## 1. Supported Data Sources

| Source | Layer | Sourcetypes | Collector / TA | Error Split & Coverage |
| --- | --- | --- | --- | --- |
| F5 BIG-IP LTM (`f5_ltm`) | Internal LB | `f5:bigip:ltm:http:irule`, `f5:bigip:ltm:lb:failed:irule`, `f5:bigip:ltm:failed:irule` | Splunk Add-on for F5 BIG-IP (`2680` v7.0.1) or SC4S | `Splunk-iRule-LB_FAILED` / `*failed:irule` → **Balancer error** (pool selection or member connect failed). `http_status >= 500` with a selected `node`/`member_ip` → **Target error**. |
| F5 BIG-IP Syslog (`f5_syslog`) | Internal LB | `f5:bigip:syslog` | Splunk Add-on for F5 BIG-IP (`2680` v7.0.1) via shared `buildF5SyslogSearch` | Operational codes only: `01010029` (SNAT exhaustion) & `010c*` (HA transition) → **Balancer error**; `01070638`/`01070640`/down `01071682` (member/node DOWN) → **Target error**; `01070727`/`01070728`/up `01071682` → recovery timeline event (`ok`). `AUDIT` (`01070417`) and iRule freeform (`01220002`) are excluded. |
| F5 iControl REST (`f5_icontrol`) | Internal LB | — | Splunk Add-on for F5 BIG-IP (`2680` v7.0.1) | **Not covered** (`unavailable` / unqualified). Archive not extracted under `research/extracted/`; no iControl fields are invented or queried. |
| AWS ALB (`aws_alb`) | Internal LB | `aws:elb:accesslogs`, `aws:alb:accesslogs` | Splunk Add-on for AWS (ELB access logs) | `elb_status_code >= 500` when `target_status_code` is `-`/absent, `< 500`, or differs with `error_reason` → **Balancer error**. `target_status_code >= 500` → **Target error**. |
| AWS NLB TLS (`aws_nlb`) | Internal LB | `aws:elb:accesslogs`, `aws:nlb:accesslogs` | Splunk Add-on for AWS (ELB access logs) | Non-empty `tls_alert` (other than `-`/`none`) or `verify_status` starting with `Failed` → **Balancer/TLS error**. Backend targets are not logged by NLB (`Target Errs` renders **Not covered**). |
| HAProxy (`haproxy`) | Internal LB | `haproxy:http` | Splunk Add-on for HAProxy (`3135`, unqualified) | Uses `termination_state` + `http_status`: `<NOSRV>`, missing server, `R`/`I` internal/reject, or `P`/`L`/`D`/`U`/`K`/`C`/`c` flags → **Balancer error**; backend `5xx` with selected server (`----` or `S`/`s` flag) or `S[CHD]` disconnect → **Target error**. |
| Citrix NetScaler (`netscaler`) | Internal LB | `citrix:netscaler`, `citrix:netscaler:ipfix`, `citrix:netscaler:ipfix:syslog`, `citrix:netscaler:syslog`, `citrix:netscaler:nitro` | Splunk Add-on for Citrix NetScaler (`2770` v8.2.5, unqualified) | AppFlow `5xx` on vserver without member or vserver failure reason → **Balancer error**; backend `5xx` or NITRO/syslog `member_status` `DOWN` → **Target error**; vserver `DOWN`/`OUT OF SERVICE` without member → **Balancer error**. Events without `status`/`member_status` render **Not covered**. |
| NGINX (`nginx`) | Edge / Ingress | `nginx:plus:access`, `nginx:plus:kv`, `nginx:plus:error`, `nginx:access`, `nginx:error`, `nginx:app:protect` | Splunk Add-on for NGINX (`3258`, unqualified) | `upstream_status >= 500` or upstream connect/timeout `error_reason` → **Target error**; `nginx_status >= 500` without upstream 5xx (e.g. `no live upstreams`) or NGINX App Protect `waf_action` block → **Balancer (edge) error**. |
| Cloudflare (`cloudflare`) | Edge WAF / CDN | `cloudflare:json`, `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:http` | Cloudflare App for Splunk (`4501`, unqualified) | `waf_action` block/drop/challenge → **Balancer (edge WAF) error**; `origin_status >= 500` or `edge_status` in `{502, 520–526}` / origin timeout → **Target (origin) error**; other `edge_status >= 500` → **Balancer (edge) error**. |
| Cisco Multicloud Defense (`cisco_mcd`) | Edge WAF / Gateway | `cisco:multicloud:defense`, `cisco:multicloud:defense:waf`, `cisco:multicloud:defense:session_summary`, `cisco:multicloud:defense:l7dos`, `cisco:multicloud:defense:tls_error`, `cisco:multicloud:defense:dpi` | Cisco Security Cloud (`3.7.2`, qualified) | `mcd_action` `DENY`/block/drop or `tls_error` → **Balancer (MCD edge) error**; `mcd_action=ALLOW` with backend `http_status >= 500` or backend fault → **Target (internal DC/K8s) error**. |

> Reference contracts: `frontend/src/ecosystem/loadBalancerEvidence.ts` (`F5_LTM_HTTP`, `AWS_ELB_ACCESS`) and `frontend/src/protocols/shared/adapters/multiVendorSyslog.ts` (`buildF5SyslogSearch`, `F5_OPERATIONAL_CODES`).

## 2. F5 BIG-IP (`2680` v7.0.1) iRule, Syslog & iControl Setup

1. **iRule HSL & SC4S (`f5_ltm`):** Attach `Splunk-iRule-HTTP` and `Splunk-iRule-LB_FAILED` to your virtual servers and route HSL traffic to your Splunk syslog / SC4S collector (`f5:bigip:ltm:http:irule`, `f5:bigip:ltm:lb:failed:irule`, `f5:bigip:ltm:failed:irule`). Ensure `f5_irule`, `vip`, `virtual_server`, `pool`/`pool_name`, `node`/`member_ip`, `node_port`/`member_port`, `src_ip`, `http_method`, `http_status`, `req_elapsed_time`, `bytes_in`, and `bytes_out` are available. The lens runs an anchored `rex` extraction before `| head` to prevent unquoted `http_uri`/`http_url` delimiter injection.
2. **Operational Syslog (`f5_syslog`):** Route BIG-IP `ltm`/`tmm` syslog (`f5:bigip:syslog`) to Splunk (port 514/SC4S). Only operational codes in `F5_OPERATIONAL_CODES` are queried (`01070638`, `01070640`, `01070727`, `01070728`, `01071681`, `01071682`, `01010029`, `010c0018/19/52/53/54`). `01070417` (`AUDIT`) and `01220002` (iRule freeform logs) are excluded at SPL and normalization time so user identifiers or freeform HTTP payloads never enter the lens.
3. **iControl REST (`f5_icontrol`):** Currently **not covered** because the Splunkbase `2680` v7.0.1 TA archive has not been extracted and verified in `research/extracted/`. Selecting `sourceKind: "f5_icontrol"` fails closed with an explicit `not_covered` / `unavailable` status.

## 3. AWS ALB & NLB Access Logs Setup

1. Enable S3 access logging on your ALB and TLS-enabled NLB listeners in AWS.
2. In Splunk Add-on for AWS, configure an SQS-based S3 or Incremental S3 input using `aws:elb:accesslogs` (or explicit `aws:alb:accesslogs` / `aws:nlb:accesslogs` sourcetypes) pointing to the target index.
3. For ALB, ensure `elb_status_code`, `target_status_code`, `error_reason`, `target_group`, `target_ip`, `target_port`, and processing-time fields (`request_processing_time`, `target_processing_time`, `response_processing_time`) are extracted.
4. For NLB TLS, ensure `elb`, `listener`, `connection_time_ms`, `handshake_time_ms`, `tls_alert`, `verify_status`, `ssl_protocol`, and `tls_version` are extracted.

## 4. HAProxy (`3135`) Setup

1. Configure HAProxy HTTP log format (`option httplog`) shipping to Splunk with sourcetype `haproxy:http` (Splunk Add-on for HAProxy, Splunkbase `3135`).
2. Required fields: `frontend_name` (or `frontend`), `backend_name` (or `backend`), `server_name` (or `server`), `http_status` (or `status`), `termination_state`, and `response_time` (or `time_backend_response` / `time_request`).
3. **Privacy boundary:** HAProxy SPL queries strictly project allowlisted `lb_health` fields and never select `http_url`, `http_uri`, `uri_query`, `cookie`, `form_data`, or HTTP headers.

## 5. Citrix NetScaler (`2770` v8.2.5) Setup

1. Install Splunk Add-on for Citrix NetScaler (Splunkbase `2770` v8.2.5) and route AppFlow/IPFIX (`citrix:netscaler:ipfix`, `citrix:netscaler:ipfix:syslog`), NITRO (`citrix:netscaler:nitro`), or syslog (`citrix:netscaler:syslog`, `citrix:netscaler`) into the target index.
2. Ensure `vserver`, `servicegroup`, `service_name`, `member_ip`, `member_port`, `status`/`http_status`, `member_status`, and `error_reason` are extracted.
3. **Unqualified status & privacy boundary:** Because `Splunk_TA_citrix-netscaler` is not yet extracted under `research/extracted/`, rows are labeled schema-unqualified in the Detail drawer, rows lacking `status`/`member_status` telemetry render **Not covered**, and `uri_query`/`cookie`/headers/`http_url` are never projected in SPL.

## 6. Edge Reverse-Proxy, WAF & CDN Setup (`nginx`, `cloudflare`, `cisco_mcd`)

1. **NGINX (`3258`, unqualified):** Ship access/error and App Protect logs (`nginx:plus:access`, `nginx:plus:kv`, `nginx:plus:error`, `nginx:access`, `nginx:error`, `nginx:app:protect`). `upstream_status >= 500` attributes the fault to the upstream pool member (`target`), while `nginx_status >= 500` without an upstream 5xx (`no live upstreams`) or App Protect `waf_action` blocks attribute to the NGINX edge tier (`balancer`). **Never projects `uri_query`, `cookie`, or request bodies.**
2. **Cloudflare (`4501`, unqualified):** Ship Logpush / Splunk App events (`cloudflare:json`, `cloudflare:waf`, `cloudflare:firewall`, `cloudflare:http`). WAF blocks/challenges (`waf_action`/`WAFAction`) attribute to the Cloudflare edge (`balancer`), while `origin_status >= 500` and Cloudflare origin timeouts (`502`, `520`–`526`) attribute to the origin pool (`target`). **Never projects cookies, URI query strings, or client PII beyond allowlisted `src_ip`/`dest_ip`.**
3. **Cisco Multicloud Defense (`CiscoSecurityCloud` 3.7.2, qualified):** Grounded in `research/extracted/cisco-security-cloud_372/` (`cisco:multicloud:defense:*`). `DENY`/block actions and `tls_error` events are labeled **Multicloud Defense** (`Edge WAF / Gateway`) on the balancer/edge side — never misattributed to F5 — while `ALLOW` sessions with internal backend 5xx are attributed to the internal DC/K8s target (`member_ip` / `egressDestIp`). **Never projects `uri_query`, `uriString`, `userAgent`, `http_referrer`, `http_xff`, or `user`/`accountName`.**

## 7. Interpreting Edge vs. Internal & Balancer vs. Target Errors

- **Row & drawer attribution:** Every row shows its source family badge (`NGINX`, `Cloudflare`, `Multicloud Defense`, `F5 LTM`, `F5 Syslog`, `AWS ALB`, `AWS NLB`, `HAProxy`, `NetScaler`), and the Detail drawer surfaces **Layer** (`Edge / Ingress`, `Edge WAF / CDN`, `Edge WAF / Gateway`, or `Internal LB`).
- **Balancer / Edge error:** F5 `LB_FAILED`, F5 SNAT port exhaustion (`01010029`) or HA transitions (`010c*`), ALB pre-target 5xx, NLB TLS listener failures, HAProxy `<NOSRV>`/reject/abort flags, NetScaler vserver-level 5xx/`DOWN`, NGINX ingress 5xx/`no live upstreams`/App Protect block, Cloudflare WAF block or edge 5xx, and Cisco MCD edge `DENY`/`tls_error`.
- **Target error:** F5 member 5xx, F5 syslog pool-member/node mark-down (`01070638`/`01070640`), ALB `target_status_code >= 500`, HAProxy backend 5xx/`S[CHD]` disconnects, NetScaler backend 5xx/`member_status=DOWN`, NGINX `upstream_status >= 500`/upstream timeout, Cloudflare `origin_status >= 500` or `502`/`520`–`526` origin timeouts, and internal DC/K8s backend 5xx behind Cisco MCD.
- **Latency (`p95`):** F5 LTM uses `req_elapsed_time` (`response_time`/`time_taken`, ms); ALB sums processing times (seconds → ms); NLB uses `handshake_time_ms`; HAProxy/NetScaler/MCD use `response_time`/`time_taken`; NGINX uses `response_time`/`time_taken` or seconds-based `upstream_response_time`/`request_time` (`× 1000`); Cloudflare uses `EdgeTimeToFirstByteMs`/`OriginResponseDurationMs`/`response_time`.

## 8. Profile Configuration (`adm_protocol_profiles`)

Configure one `auto` profile — which dispatches bounded sequential searches across all supported internal (`f5_ltm`, `aws_elb`, `haproxy`, `netscaler`, `f5_syslog`) and edge (`nginx`, `cloudflare`, `cisco_mcd`) sourcetypes so multi-tier edge + internal paths correlate in one scope — or source-scoped profiles under the same `scope`:

```json
{
  "id": "lb-health-prod",
  "source": "protocol_lb_health",
  "lens": "lb_health",
  "scope": "prod:us-east",
  "index": "lb_logs",
  "observer": "bigip-01",
  "validFrom": 1764243000,
  "validUntil": 1764250200,
  "extra": {
    "sourceKind": "auto",
    "errorRateWarnPct": 2,
    "latencyWarnMs": 500,
    "lbFailedWarnCount": 1
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourceKind` | `"auto" \| "f5_ltm" \| "aws_alb" \| "aws_nlb" \| "haproxy" \| "netscaler" \| "f5_syslog" \| "f5_icontrol" \| "nginx" \| "cloudflare" \| "cisco_mcd"` | `"auto"` | Exact enum only |
| `errorRateWarnPct` | number | `2` | `(0, 100]` |
| `latencyWarnMs` | number | `500` | `(0, 60000]` |
| `lbFailedWarnCount` | integer | `1` | `[1, 1000]` |

Unknown keys or out-of-range values fail closed during profile parsing.

## 9. Evidence Semantics & Security Boundaries

- **Sensitive fields excluded:** Searches strictly project allowlisted `lb_health` fields via `buildAllowedFieldsClause("lb_health", ...)` and never select `_raw`, `cookie`, `form_data`, `uri_query`, `user_id`, `user`, `accountName`, `authorization`, `http_user_agent`, `userAgent`, `http_referrer`, `http_xff`, `http_uri`, `http_url`, `ClientRequestURI`, `ClientRequestUserAgent`, or `ssl_session_id`.
- **Bounded search:** Every search emits `| head <maxRows + 1>` before `| table ...`, capping rows at the indexers and dropping `_raw` server-side.
- **Not covered vs. None observed:** `f5_icontrol` (unqualified), NLB TLS rows, F5 SNAT/HA-only syslog rows, and NetScaler/edge rows without status telemetry render **Not covered** rather than `0 target errors` or healthy. Capped, blocked, or unavailable searches never display `None observed`.

## 10. Verification Checklist

1. Confirm fields in Splunk for each deployed source:
   - F5 LTM: `index=<lb_index> (sourcetype="f5:bigip:ltm:http:irule" OR sourcetype="f5:bigip:ltm:lb:failed:irule" OR sourcetype="f5:bigip:ltm:failed:irule") | head 5 | table _time f5_irule vip pool node node_port http_status req_elapsed_time`
   - F5 Syslog: `index=<lb_index> sourcetype="f5:bigip:syslog" (01070638 OR 01070727 OR 01010029) NOT 01070417 NOT 01220002 | head 5`
   - AWS ELB: `index=<aws_index> (sourcetype="aws:elb:accesslogs" OR sourcetype="aws:alb:accesslogs" OR sourcetype="aws:nlb:accesslogs") | head 5 | table _time elb target_group target_ip elb_status_code target_status_code error_reason tls_alert verify_status`
   - HAProxy: `index=<lb_index> sourcetype="haproxy:http" | head 5 | table _time frontend_name backend_name server_name status termination_state time_backend_response`
   - NetScaler: `index=<lb_index> (sourcetype="citrix:netscaler" OR sourcetype="citrix:netscaler:ipfix" OR sourcetype="citrix:netscaler:nitro" OR sourcetype="citrix:netscaler:syslog") | head 5 | table _time vserver servicegroup service_name member_ip status member_status error_reason`
   - NGINX: `index=<lb_index> (sourcetype="nginx:plus:access" OR sourcetype="nginx:plus:error" OR sourcetype="nginx:access" OR sourcetype="nginx:app:protect") | head 5 | table _time vip pool upstream status upstream_status waf_action waf_rule error_reason`
   - Cloudflare: `index=<lb_index> (sourcetype="cloudflare:json" OR sourcetype="cloudflare:waf" OR sourcetype="cloudflare:firewall" OR sourcetype="cloudflare:http") | head 5 | table _time EdgeColoCode EdgeResponseStatus OriginResponseStatus WAFAction WAFRuleID OriginIP`
   - Cisco MCD: `index=<sec_index> (sourcetype="cisco:multicloud:defense:waf" OR sourcetype="cisco:multicloud:defense:session_summary" OR sourcetype="cisco:multicloud:defense:tls_error") | head 5 | table _time gatewayName availabilityZone egressDestIp action signature statusText`
2. Open **Application Atlas → Protocols → Load Balancer Pool Health**, select the scope and UTC window, and click **Investigate**.
3. Confirm `LB_FAILED`, F5 SNAT exhaustion / pool-member mark-down & mark-up events, ALB/HAProxy/NetScaler balancer-vs-target splits, NLB TLS failures, and edge NGINX / Cloudflare / Multicloud Defense blocks sort accurately and render `literal()`-quoted raw-event links in the Detail drawer.

## PseudoCo Live Validation

- **Verdict:** **Lab only**
- **Notes:** No F5 BIG-IP, AWS ALB/NLB, HAProxy, Citrix NetScaler, NGINX, Cloudflare, or Cisco Multicloud Defense sources exist on PseudoCo. Verified via unit and synthetic fixture tests.
