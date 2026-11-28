# Operator Guide: DNS Operations (`dns_ops`)

The **DNS Operations** lens inspects per `client → resolver` DNS query health, `NXDOMAIN` / `SERVFAIL` / `REFUSED` rates, resolver latency (`response_time` / `time_taken` p50/p95 in ms), answer churn (multiple distinct answer sets observed for a domain), search-suffix amplification hints, and opt-in active **Synthetic Probe** checks across a bounded UTC window.

## 1. Supported Data Sources

| Priority / Mode | Sourcetype / SourceKind | Collector | Coverage |
| --- | --- | --- | --- |
| Primary (`auto` / `stream_dns`) | `stream:dns` | Splunk Stream (`Splunk_TA_stream` / `splunk_app_stream` 8.1.6+) | Full coverage: `query`, `query_type`, `reply_code` / `reply_code_id`, `message_type`, `response_time` / `time_taken` (µs), `host_addr`, `answer`, `answers`, `ttl`, `transaction_id`. |
| Fallback (`auto` / `hubble`) | `cilium:hubble:flow` | Cilium / Hubble L7 DNS flow export via OTel Collector | Query names, `qtypes`, `rcode`, answer `ips`, and `ttl` (`flow.l7.dns.*`). Resolver latency is not exported by Hubble and explicitly reports **Not covered** (unflagged Hubble-only pairs never report green `OK`). |
| Opt-in (`infoblox_dns`, **UNQUALIFIED**) | `infoblox:dns` | Infoblox App for Splunk (`7473`, pending archive extract) + SC4S `infoblox:dns` | Allowlisted `dns_query`, `qtype`, `rcode`, `zone`, `view`, `resolver`, `answers`. Missing latency reports **Not covered** (never `0`). |
| Opt-in (`route53`) | `aws:route53:resolver` | AWS Route 53 Resolver query logs | Maps `query_name`, `query_type`, `rcode`, `srcaddr`, `srcids.resolver_endpoint`, and `answers[].Rdata` onto allowlisted fields. Latency reports **Not covered**. |
| Opt-in (`dns_check`, **Synthetic Probe**) | `| mstats` (`dns.check.duration`, `dns.check.result`) | OpenTelemetry Collector `dnscheck` receiver (`splunk-otel-collector`) | TAP-free active synthetic probe latency and pass/fail status per `(host, resolver)`. Always badged **Synthetic Probe** and never mixed into passive query counts or `NXDOMAIN%`/`SERVFAIL%` denominators. |
| Opt-in (`coredns`, **UNQUALIFIED**) | Prometheus CoreDNS metrics | `splunk-otel-collector` Prometheus scrape | **Fail-closed `not_covered` until live readback.** Schema flag `COREDNS_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. See [otel-network-collectors](otel-network-collectors.md). |

## 2. Enabling `stream:dns` (Estimate Mode vs. Enabled)

In Splunk App for Stream 8.1.6, `streams/dns` ships with `enabled: true` and `statsOnly: true` (**Estimate mode**). In Estimate mode, Stream reports volume estimates into `_internal` (`sourcetype="stream:stats"`) but does **not** index `stream:dns` events.

1. Confirm a capture interface (`sniffer.captures`) is attached to `streamfwd` on your tap/SPAN host or universal forwarder.
2. In Splunk App for Stream (**Configuration → Configure Streams → dns**), switch `dns` from **Estimate** (`statsOnly: true`) to **Enabled** (`statsOnly: false`), disable aggregation so individual transactions are retained, and select the target index (for example `netflow` or `stream_dns`).
3. Keep raw packet/payload fields (`src_content`, `dest_content`, `txt_vals`) disabled where not needed. Application Atlas blocks payload fields in both SPL construction (`| table ...`) and client-side row projection (`FORBIDDEN_SENSITIVE_FIELDS`).
4. Monitor daily Splunk license volume before enabling `stream:dns` on busy recursive resolvers.

### On-Demand Estimate-Mode Check

Application Atlas never runs searches on page load. When an operator clicks **Investigate** and `stream:dns` completes with 0 rows, or clicks **Check Stream mode** in the banner, Atlas inspects `index=_internal sourcetype="stream:stats"` (parsing `senders{}.streams{}.id` and `senders{}.streams{}.stats_only`) and reports directly whether `dns` is still in Estimate mode.

## 3. TAP-Free & Cloud Sources (Opt-In `sourceKind`)

### Infoblox DNS (`7473` UNQUALIFIED + SC4S `infoblox:dns`)

Splunkbase `7473` (`Infoblox App for Splunk`) is currently `pending_authenticated_download` and has not been extracted under `research/extracted/`. Configure an opt-in profile with `"sourceKind": "infoblox_dns"` targeting your SC4S/Infoblox index. Atlas projects only allowlisted `dns_ops` fields (`dns_query`, `qtype`, `rcode`, `zone`, `view`, `resolver`, `src_ip`, `dest_ip`, `response_time`, `answers`), never invents RPZ/DNSSEC fields, and renders missing latency as **Not covered**.

### AWS Route 53 Resolver (`aws:route53:resolver`)

Configure an opt-in profile with `"sourceKind": "route53"` targeting your AWS Route 53 Resolver query log index. Atlas projects `query_name`, `query_type`, `rcode`, `srcaddr`, `srcids.resolver_endpoint`, and `answers[].Rdata` into allowlisted fields without selecting query payload blobs.

### OTel `dns_check` Synthetic Probes (`sourceKind: "dns_check"`)

Configure an opt-in profile with `"sourceKind": "dns_check"` pointing at your OTel metrics index (for example `otel_metrics`). Atlas queries `avg(dns.check.duration)`, `max(dns.check.duration)`, and `latest(dns.check.result)` via bounded `| mstats ... BY host resolver`. When all active scoped profiles for a scope are `dns_check`, the lens unlocks `1d` and `7d` metrics window presets.

**Isolation guarantee:** `dns_check` probes are **TAP-free active synthetic checks**, not passive client traffic. Every probe row carries an explicit **Synthetic Probe** badge in Overview, Matrix, Detail drawer, and KPIs, and is strictly excluded from passive `stream:dns`, `infoblox:dns`, and `aws:route53:resolver` query counts, `NXDOMAIN%`, and `SERVFAIL%` denominators.

### Prometheus CoreDNS (`sourceKind: "coredns"`, UNQUALIFIED)

Configure an opt-in profile with `"sourceKind": "coredns"` only after live Prometheus scrape readback. Until `COREDNS_SCHEMA_QUALIFIED` is true, Investigate reports **Not covered** and does not invent `| mstats` searches. Never enable CoreDNS metrics as a substitute for `stream:dns`.

## 4. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "dns_ops"` under a scope (for example `dc-east`):

```json
{
  "id": "dns-ops-primary",
  "lens": "dns_ops",
  "scope": "dc-east",
  "index": "stream_dns",
  "label": "Stream DNS (dc-east)",
  "extra": {
    "sourcetype": "stream:dns",
    "latencyWarnMs": 50,
    "nxdomainWarnPct": 10,
    "servfailWarnPct": 2
  }
}
```

Add an optional fallback profile with `"sourcetype": "cilium:hubble:flow"` under the same scope; it runs only when the primary `stream:dns` profile returns zero events. Profiles without `sourceKind` (or with `"sourceKind": "auto"`) preserve this exact `stream:dns` + `cilium:hubble:flow` behavior and never auto-query `infoblox:dns`, `aws:route53:resolver`, or `dns_check`.

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourcetype` | `"stream:dns" \| "cilium:hubble:flow"` | `"stream:dns"` | Exact enum only |
| `sourceKind` | `"auto" \| "stream_dns" \| "hubble" \| "infoblox_dns" \| "route53" \| "dns_check" \| "coredns"` | omitted (`auto` / `sourcetype`-driven) | Exact enum only; `infoblox_dns`, `route53`, `dns_check`, and `coredns` are opt-in. `coredns` fails closed until live readback. |
| `latencyWarnMs` | number (ms) | `50` | `(0, 60000]` |
| `nxdomainWarnPct` | number (%) | `10` | `[0, 100]` |
| `servfailWarnPct` | number (%) | `2` | `[0, 100]` |

Unknown keys or out-of-range values fail closed at profile validation time.

## 5. Field Grounding & Security Boundaries

- **TA source:** `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/dns` and `fixtures/protocols/dns_ops/FIELDS.md`.
- **Units:** `stream:dns` `response_time` and `time_taken` are in microseconds (µs); Atlas divides by `1000` to render milliseconds and omits latency on request-only records. OTel `dns.check.duration` is treated as milliseconds (unverified in a deployed feed).
- **Response codes:** `reply_code` and `reply_code_id` (`0=NOERROR`, `2=SERVFAIL`, `3=NXDOMAIN`, `5=REFUSED`) normalize consistently across Stream, Hubble `flow.l7.dns.rcode` (treating omitted proto3 `rcode` on Hubble `RESPONSE` events as `NOERROR`), Infoblox, and Route 53.
- **Directionality in Hubble:** On `cilium:hubble:flow` `RESPONSE` events, `flow.IP.source` is the resolver and `flow.IP.destination` is the client; `buildDnsOpsSearch` and `normalizeDnsOpsRow` invert `REQUEST` vs `RESPONSE` endpoints accurately.
- **Server-side projection:** Event searches emit `| head <maxRows + 1> | table <allowlisted fields>`, bounding rows at the indexers and dropping `_raw` before results leave Splunk. `dns_check` uses bounded `| mstats` with explicit metric names and allowlisted aliases/dimensions. `query` is allowlisted on `dns_ops` (domain name) while remaining blocked on SQL lenses.
- **Role scoping:** Per `splunk_app/splunk_adm/metadata/default.meta`, the `adm_protocol_profiles` KV Store collection is readable by `adm_investigate`, `adm_viewer`, `admin`, and `sc_admin`, and writable only by `admin` and `sc_admin`.

## 6. Verification Checklist

1. Verify `stream:dns` events are landing in the configured index:
   `index=<index> sourcetype="stream:dns" | head 5 | table _time src_ip dest_ip query query_type reply_code reply_code_id response_time host_addr`
2. Open **Application Atlas → Protocols → DNS Operations**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm:
   - Flagged `client → resolver` pairs sort to the top of Overview and highlight in Matrix.
   - Selecting any pair opens the Detail drawer with Status first, copyable client/resolver IPs, top failing query domains, answer churn count, Exceptions, and a bounded **Open raw events in Splunk** link.
   - If only `cilium:hubble:flow`, `infoblox:dns` (without latency), or `aws:route53:resolver` is present, resolver latency reports **Not covered** and unflagged pairs never report green `OK`.
   - Any `dns_check` rows carry the **Synthetic Probe** badge and never change passive query counts or `NXDOMAIN%` / `SERVFAIL%` denominators.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (`stream:dns`)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** Scoped `streamfwd` capture (`atlas-streamfwd-wire.service`) feeds live `stream:dns` into `index=netflow` (~`0.08 MiB/hr`): `7` client → resolver pairs observed (`Resolver Latency p95: 40 ms`, `0.0%` SERVFAIL/NXDOMAIN, `1` high-latency pair `69 ms` flagged with `Resolver latency p50 / p95` bar chart). Production Hubble DNS SPL (`flow.l7.dns.*`) is also verified in the Docker Splunk lab (`tests/splunk/test_protocol_lenses.py::test_dns_ops_hubble_search_returns_l7_dns_fields`).
