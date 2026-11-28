# OTel Network Collectors Fixture Provenance (**UNQUALIFIED / Not Live-Verified**)

Synthetic fixtures for `frontend/src/data/otelNetworkAdapters/` and `tests/splunk/test_otel_network.py`. All IP addresses use RFC 5737 documentation space (`192.0.2.0/24`, `198.51.100.0/24`) or RFC 1918 lab space (`10.42.0.0/16`). All hostnames, pod UIDs, trace IDs, and counter values are synthetic.

**Maturity & Qualification Status:** **UNQUALIFIED (`alpha_unqualified`, not verified against a live deployed feed).** No OTel Collector package or add-on extraction under `research/extracted/` certifies these schemas in Splunk Platform; every metric, dimension, and event attribute below is grounded strictly in pinned upstream collector/exporter documentation and local repo skill specifications.

## 1. `cisco_os_metrics.ndjson` (`cisco_os` receiver — `splunk-otel-collector` v0.164+ / contrib `v0.149.0+`)

- **Pinned primary sources:**
  - `opentelemetry-collector-contrib` `ciscoosreceiver` (`PR #45562` multi-device + global scrapers, `v0.149.0+`, verified unchanged through `v0.158.0` and targeted for `splunk-otel-collector` `v0.164+`): <https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/ciscoosreceiver>
  - Local repo skill grounding: `vendor/splunk-cisco-skills/skills/splunk-observability-cisco-nexus-integration/references/cisco-os-receiver.md` and `ssh-secrets.md`
- **Authentication constraint:** Key-file authentication ONLY (`auth.key_file` + optional `${env:...}` `key_passphrase`). Plaintext SSH passwords and inline private key material are strictly forbidden.
- **Unverified metric names & dimensions:**

| Metric / Field | Scraper | Status | Notes |
| --- | --- | --- | --- |
| `cisco.device.up` | `system` | **Unverified live** (upstream `development` stability) | `1` = SSH scrape succeeded, `0` = SSH scrape failed (does not prove switch data-plane down) |
| `system.cpu.utilization` | `system` | **Unverified live** (`development` stability) | Requires an explicit `unit` (`%`/`percent` or `1`/`ratio`) or `utilizationScale` option; unitless values are withheld as `unreported` |
| `system.memory.utilization` | `system` | **Unverified live** (`development` stability) | Requires an explicit `unit` (`%`/`percent` or `1`/`ratio`) or `utilizationScale` option; unitless values are withheld as `unreported` |
| `system.network.io` | `interfaces` | **Unverified live** (`development` stability) | Byte counter with `direction` (`receive` / `transmit`) |
| `system.network.errors` | `interfaces` | **Unverified live** (`development` stability) | Per-interface error count with `direction` |
| `system.network.packet.dropped` | `interfaces` | **Unverified live** (`development` stability) | Per-interface drop count with `direction` |
| `system.network.packet.count` | `interfaces` | **Unverified live** (`development` stability) | Per-interface packet count with `direction` |
| `system.network.interface.status` | `interfaces` | **Unverified live** (`development` stability) | `1` = interface up, `0` = interface down |
| `host`, `device.name`, `cisco.os.type`, `network.interface.name`, `direction` | Dimensions | **Unverified live** | `interface_name` / `network.interface.name` mapping depends on Splunk HEC metrics pipeline |

## 2. `obi_ebpf_flows.ndjson` (OBI `opentelemetry-ebpf-instrumentation`)

- **Pinned primary sources:**
  - OpenTelemetry eBPF Instrumentation (OBI): <https://github.com/open-telemetry/opentelemetry-ebpf-instrumentation>
  - Splunk OTel Collector Chart OBI integration (`v0.158.0+`): <https://github.com/signalfx/splunk-otel-collector-chart/blob/splunk-otel-collector-0.158.0/docs/zero-code-ebpf-instrumentation.md>
  - Local repo skill grounding: `vendor/splunk-cisco-skills/skills/splunk-observability-otel-collector-setup/references/coverage.md` and `sources.md`
- **Opt-in & double-counting boundary:** `OBI_EXPERIMENTAL_OPT_IN_DEFAULT = false`. Intended ONLY for non-Cilium Linux clusters (e.g., Calico, Flannel, AWS VPC CNI). Refuses activation when Cilium or `cilium:hubble:flow` is active, and **never** merges or sums totals with Hubble, NetFlow, or sFlow.
- **Strictly excluded sensitive fields:** `_raw`, `http_url`, `url.full`, `url.query`, `uri_query`, `db.statement`, `sql_statement`, `src_user`, `dest_user`, `enduser.id`, `cookie`, `authorization`, `credentials`, `token`, `password`.
- **Unverified span fields & metric names:**

| Span Field / Metric | Signal | Status | Notes |
| --- | --- | --- | --- |
| `trace_id`, `span_id`, `parent_span_id`, `span.kind`, `duration_ms`, `status.code` | OTLP Traces (`otel:traces` / `otel:obi:spans`) | **Unverified live** | Kernel eBPF socket-level observation only; does not prove L3/L4 wire delivery |
| `service.name`, `k8s.cluster.name`, `k8s.namespace.name`, `k8s.pod.name`, `k8s.node.name` | Resource attributes | **Unverified live** | Requires Kubernetes attributes processor in collector pipeline |
| `server.address`, `server.port`, `network.peer.address`, `network.peer.port`, `network.transport`, `network.protocol.name` | Network attributes | **Unverified live** | OTel SemConv v1.23+ network attributes |
| `http.request.method`, `http.response.status_code`, `rpc.system`, `db.system` | L7 attributes | **Unverified live** | Query strings, full URLs, SQL statements, cookies, and auth headers are excluded |
| `http.server.request.duration`, `http.client.request.duration`, `rpc.server.duration`, `db.client.operation.duration` | OTLP Metrics | **Unverified live** | Optional OBI metrics path via `| mstats` (OTel SemConv seconds `s`, scaled `x1000` to `latencyMs`) |

## 3. `k8s_net_events.ndjson` (`k8s_events` receiver)

- **Pinned primary sources:**
  - `opentelemetry-collector-contrib` `k8seventsreceiver`: <https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/k8seventsreceiver>
  - `opentelemetry-collector-contrib` `k8sobjectsreceiver`: <https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/k8sobjectsreceiver>
- **Unverified sourcetypes & event attributes:**
  - Sourcetypes `otel:k8s:events`, `kube:object:events`, `otel:events` (**unverified live** for OTel `k8seventsreceiver` HEC emission).
  - Attributes `k8s.cluster.name`, `k8s.namespace.name`, `k8s.event.reason`, `k8s.event.action`, `k8s.event.name`, `k8s.event.uid`, `k8s.event.count`, `k8s.event.start_time`, `k8s.object.kind`, `k8s.object.name`, `k8s.object.uid`, `k8s.node.name`, `severity_text`, `message` (**unverified live**).
  - Advisory only: Kubernetes Events expire quickly in etcd; absence of `NetworkNotReady` or CNI IPAM events never proves CNI or DNS health.

## 4. `prometheus_net_exporters.ndjson` (FRR / BIRD / MetalLB / CoreDNS / Envoy Prometheus scrape)

- **Pinned primary sources:**
  - FRR exporter (`frr_exporter`): <https://github.com/tynany/frr_exporter>
  - BIRD exporter (`bird_exporter`): <https://github.com/czerwonk/bird_exporter>
  - MetalLB speaker metrics: <https://metallb.universe.tf/prometheus-metrics/>
  - CoreDNS Prometheus plugin: <https://coredns.io/plugins/metrics/>
  - Envoy cluster/server stats: <https://www.envoyproxy.io/docs/envoy/latest/configuration/upstream/cluster_manager/cluster_stats>
- **Cardinality bounds enforced:** `<= 5000` series/scrape, `<= 8` labels/series, `<= 6` query `BY` dimensions, `<= 256` normalized entities, and strict exclusion of `qname`, `client_ip`, `src_ip`, `pod_ip`, `http_url`, `url.full`, `uri_query`, `request_id`, `trace_id`, `span_id`, `src_user`, `dest_user`, `cookie`, `token`, `password`, and `_raw`.
- **Unverified metric names & labels:**

| Exporter | Metrics | Dimensions | Status |
| --- | --- | --- | --- |
| FRR | `frr_bgp_peer_state`, `frr_bgp_peer_uptime_seconds`, `frr_bgp_peer_prefixes_received_count`, `frr_bgp_peer_prefixes_sent_count` | `host`, `vrf`, `peer`, `peer_as` | **Unverified live** |
| MetalLB | `metallb_bgp_session_up`, `metallb_bgp_announced_prefixes_total`, `metallb_bgp_updates_total` | `host`, `peer` | **Unverified live** |
| BIRD | `bird_protocol_up`, `bird_protocol_prefix_import_count`, `bird_protocol_prefix_export_count` | `host`, `name` | **Unverified live** |
| CoreDNS | `coredns_dns_requests_total`, `coredns_dns_responses_total`, `coredns_cache_hits_total`, `coredns_cache_misses_total`, `coredns_forward_requests_total` | `host`, `zone`, `rcode`, `type` | **Unverified live** |
| Envoy | `envoy_cluster_upstream_cx_active`, `envoy_cluster_upstream_cx_connect_fail`, `envoy_cluster_upstream_rq_completed`, `envoy_cluster_health_check_healthy`, `envoy_server_live` | `host`, `envoy_cluster_name` | **Unverified live** |
