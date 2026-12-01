# OTel Network Collectors (`cisco_os`, OBI eBPF, `k8s_events`, Prometheus Exporters)

> **Maturity: UNQUALIFIED / not live-verified (`alpha_unqualified`).**
> The Splunk OpenTelemetry Collector network receivers (`cisco_os`, OBI `opentelemetry-ebpf-instrumentation`, `k8s_events`, and Prometheus network exporter scrapes) have **not** been live-verified against a deployed Splunk feed in this repository. Metric names, dimensions, and event attributes are grounded in pinned upstream collector/exporter specifications and remain subject to change before production qualification. See `fixtures/otel-network/FIELDS.md` for the unverified field inventory.

## Fail-closed index macros & opt-in posture

- **`adm_index_otel_metrics`** ships fail-closed as `index=unconfigured_optional` in `splunk_app/splunk_adm/default/macros.conf`. Do not point it at a production metrics index until HEC metric ingestion (`datatype = metric`) is verified with live readback.
- **OBI eBPF (`otel_obi_ebpf`)** defaults to **disabled (`OBI_EXPERIMENTAL_OPT_IN_DEFAULT = false`)** and **must not** be enabled on clusters running Cilium/Hubble (`cilium:hubble:flow`) or summed with NetFlow/sFlow.
- **Privacy & evidence boundaries:** Never project or ingest `_raw`, SSH passwords, private keys, tokens, cookies, SQL statements (`db.statement`), full URLs/query strings (`http_url`, `url.full`), SNMP communities, or user identifiers (`src_user`, `dest_user`). Evidence from these collectors never asserts packet delivery, firewall/CNI policy enforcement, or absence of network faults.

---

## 1. `splunk-otel-collector` v0.164+ `cisco_os` receiver (SSH key-file auth only)

Run `cisco_os` exclusively inside **`clusterReceiver`** (single-replica Deployment), **never** inside the per-node DaemonSet agent, so SSH scraping does not multiply by Kubernetes worker count.

**Authentication requirement:** Application Atlas (`ciscoOsAdapter.ts`) enforces **SSH `key_file` authentication only**. Plaintext SSH passwords, `password_key`, and inline private key strings are rejected.

### Step 1: Create the SSH key Secret out-of-band

```bash
kubectl create namespace splunk-otel --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret generic cisco-os-ssh \
  --from-literal=username=otel-ro \
  --from-file=key=/path/to/id_ed25519 \
  -n splunk-otel
# Optional: if your private key is passphrase-protected, add:
# --from-literal=passphrase='<passphrase>'
```

### Step 2: Copy-pasteable `splunk-otel-collector` Helm values (`v0.164+`)

```yaml
# values-cisco-os.yaml
# Maturity: UNQUALIFIED / not live-verified (cisco_os receiver stability: development)
clusterReceiver:
  enabled: true
  extraEnvs:
    - name: CISCO_OS_SSH_USERNAME
      valueFrom:
        secretKeyRef:
          name: cisco-os-ssh
          key: username
    # Optional only if your key_file requires a passphrase:
    # - name: CISCO_OS_SSH_PASSPHRASE
    #   valueFrom:
    #     secretKeyRef:
    #       name: cisco-os-ssh
    #       key: passphrase
  extraVolumes:
    - name: cisco-os-ssh-key
      secret:
        secretName: cisco-os-ssh
        items:
          - key: key
            path: id_ed25519
        defaultMode: 0400
  extraVolumeMounts:
    - name: cisco-os-ssh-key
      mountPath: /etc/otel/ssh
      readOnly: true
  config:
    receivers:
      cisco_os:
        collection_interval: 60s
        timeout: 30s
        devices:
          - name: nxos-leaf-01
            host: 192.0.2.10
            port: 22
            auth:
              username: ${env:CISCO_OS_SSH_USERNAME}
              key_file: /etc/otel/ssh/id_ed25519
              # key_passphrase: ${env:CISCO_OS_SSH_PASSPHRASE}
          - name: iosxe-access-02
            host: 192.0.2.11
            port: 22
            auth:
              username: ${env:CISCO_OS_SSH_USERNAME}
              key_file: /etc/otel/ssh/id_ed25519
        scrapers:
          system:
            metrics:
              cisco.device.up: { enabled: true }
              system.cpu.utilization: { enabled: true }
              system.memory.utilization: { enabled: true }
          interfaces:
            metrics:
              system.network.io: { enabled: true }
              system.network.errors: { enabled: true }
              system.network.packet.dropped: { enabled: true }
              system.network.packet.count: { enabled: true }
              system.network.interface.status: { enabled: true }
    service:
      pipelines:
        metrics/cisco_os:
          receivers: [cisco_os]
          processors: [memory_limiter, resourcedetection, batch]
          exporters: [splunk_hec/metrics]
```

> **Note:** On Cisco NX-OS / IOS-XE / IOS-XR switches, bind the `otel-ro` SSH public key to a read-only `network-operator` (or equivalent `show`-only) privilege level. When `cisco.device.up == 0`, treat the signal as **SSH scrape unreachable**, not proof of switch data-plane failure. `ciscoOsAdapter.ts` requires an explicit `unit` (`%`/`percent` or `1`/`ratio`) or `utilizationScale` option for `system.cpu.utilization` / `system.memory.utilization`, withholds unitless values as `unreported`, and reports the device status as `unknown` (rather than `ok`) unless another unwithheld threshold breach or `cisco.device.up=0` drives `attention`. For cumulative interface counters (`in_octets`, `out_octets`, `in_errors`, `out_errors`, `in_discards`, `out_discards`), window delta rates are computed only when `>=2` timestamped samples exist; single-sample lifetime counters are withheld from `*Rate` fields and produce `unknown` rather than false `attention`. `obiFlowAdapter.ts` validates OBI duration units explicitly (`s`, `ms`, `us`/`µs`, `ns`) when converting to `latencyMs` and withholds unsupported units.

---

## 2. OBI Helm subchart (`opentelemetry-ebpf-instrumentation`) — Non-Cilium clusters only

**Maturity: UNQUALIFIED / Alpha (`obiFlowAdapter.ts`).** OBI instruments socket/syscall traffic via Linux eBPF for **non-Cilium** Kubernetes clusters (Calico, Flannel, AWS VPC CNI).

### Kernel & capability preflight checklist

Verify every requirement before opting in:

- [ ] **Architecture & OS:** Linux `amd64` or `arm64` nodes only (no Windows nodes).
- [ ] **Kernel version:** Linux kernel `>= 5.8` (or RHEL/CentOS backported `>= 4.18` with eBPF CO-RE/BTF enabled at `/sys/kernel/btf/vmlinux`).
- [ ] **Unsupported environments (MUST remain disabled):** EKS Fargate, GKE Autopilot, Windows node pools, and FIPS-enforced nodes where unprivileged/non-FIPS eBPF loaders are disallowed.
- [ ] **Privileges / Linux capabilities:** OBI DaemonSet pods require `hostPID: true`, `hostNetwork: true`, and either `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_RAW` + `CAP_SYS_PTRACE` (or `privileged: true` on kernels lacking `CAP_BPF` split) plus read-only `/sys/kernel/debug` or `/sys/fs/bpf` mounts.
- [ ] **No Cilium / Hubble active:** Confirm Cilium CNI / Hubble (`cilium:hubble:flow`) is **not** deployed on the cluster. Never enable OBI alongside Hubble and never sum OBI span/metric totals with Hubble, NetFlow, or sFlow.
- [ ] **Sensitive attribute scrubbing:** Strip `url.full`, `url.query`, `db.statement`, `http.request.header.cookie`, `http.request.header.authorization`, and `enduser.id` in the collector `transform` / `attributes` processor before Splunk HEC export.

### Copy-pasteable Helm subchart overlay (`obi`)

```yaml
# values-obi-non-cilium.yaml
# Maturity: UNQUALIFIED / Alpha — explicit opt-in ONLY for non-Cilium Linux clusters.
# DO NOT apply if Cilium/Hubble is active on this cluster.
obi:
  enabled: true
  fullnameOverride: splunk-otel-collector-obi
  config:
    # Restrict OBI to non-sensitive network & protocol attributes
    attributes:
      kubernetes:
        enable: true
      select:
        http_client_duration:
          exclude: ["url.full", "url.query", "http.request.header.*"]
        http_server_duration:
          exclude: ["url.full", "url.query", "http.request.header.*"]
        sql_client_duration:
          exclude: ["db.statement", "db.query.text"]

agent:
  config:
    processors:
      attributes/scrub_obi:
        actions:
          - key: url.full
            action: delete
          - key: url.query
            action: delete
          - key: http_url
            action: delete
          - key: db.statement
            action: delete
          - key: enduser.id
            action: delete
          - key: src_user
            action: delete
          - key: dest_user
            action: delete
          - key: http.request.header.cookie
            action: delete
          - key: http.request.header.authorization
            action: delete
    service:
      pipelines:
        traces/obi:
          receivers: [otlp]
          processors:
            [memory_limiter, k8sattributes, attributes/scrub_obi, batch]
          exporters: [splunk_hec/traces]
```

```bash
helm upgrade --install splunk-otel-collector \
  splunk-otel-collector-chart/splunk-otel-collector \
  --namespace splunk-otel \
  -f values-obi-non-cilium.yaml
```

---

## 3. `k8s_events` (`clusterReceiver` — `NetworkNotReady` / CNI IPAM / CoreDNS)

Collects Kubernetes cluster events (`otel:k8s:events`) into `clusterReceiver` for `NetworkNotReady`, `FailedCreatePodSandBox` (CNI/IPAM exhaustion), `DNSConfigForming`, and CoreDNS `Unhealthy` probe warnings.

```yaml
# values-k8s-events.yaml
# Maturity: UNQUALIFIED / not live-verified
clusterReceiver:
  enabled: true
  k8sEventsEnabled: true
  config:
    receivers:
      k8s_events:
        auth_type: serviceAccount
        namespaces: [] # all namespaces; RBAC watches core/v1 events only
    processors:
      filter/k8s_net_events:
        error_mode: ignore
        logs:
          log_record:
            # Keep only network/CNI/DNS/service-LB event reasons (matches k8sNetEventsAdapter.ts)
            - 'not IsMatch(attributes["k8s.event.reason"], "^(NetworkNotReady|NetworkReady|FailedCreatePodSandBox|FailedKillPod|FailedCNI|IPAMExhausted|DNSConfigForming|Unhealthy|FailedScheduling|SyncLoadBalancerFailed|EnsuringLoadBalancer|EnsuredLoadBalancer)$")'
    service:
      pipelines:
        logs/k8s_events:
          receivers: [k8s_events]
          processors: [memory_limiter, filter/k8s_net_events, batch]
          exporters: [splunk_hec/events]
```

> **Evidence boundary:** Kubernetes Events have short etcd TTLs (typically 1 hour). Missing events never prove CNI or DNS health.

---

The **AI Fabric & RDMA** lens (`ai_fabric`) also has opt-in Prometheus jobs for GPU host `rdma_exporter` and NVIDIA UFM Telemetry. Those `sourceKind`s stay **Not covered** until live readback; see [protocol-ai-fabric](protocol-ai-fabric.md).

## 4. Prometheus Scrape Configs (FRR / BIRD / MetalLB / CoreDNS / Envoy) with Cardinality Limits

Use `prometheus` receiver (or Target Allocator) with explicit `metric_relabel_configs` to drop high-cardinality or sensitive labels (`qname`, `client_ip`, `src_ip`, `pod_ip`, `http_url`, `uri_query`, `trace_id`, `span_id`) and bound series explosion before Splunk HEC ingestion.

`k8sNetEventsAdapter.ts` enforces:

- Max `5000` series per scrape
- Max `8` labels per series
- Max `6` `BY` dimensions per `| mstats` query
- Max `256` normalized entities per response

```yaml
# values-prometheus-net-exporters.yaml
# Maturity: UNQUALIFIED / not live-verified
agent:
  config:
    receivers:
      prometheus/net_exporters:
        config:
          scrape_configs:
            - job_name: frr-bird-bgp
              scrape_interval: 30s
              sample_limit: 5000
              label_limit: 8
              static_configs:
                - targets: ["192.0.2.10:9342"] # frr_exporter or bird_exporter (:9324)
              metric_relabel_configs:
                - source_labels: [__name__]
                  regex: "(frr_bgp_peer_state|frr_bgp_peer_uptime_seconds|frr_bgp_peer_prefixes_received_count|frr_bgp_peer_prefixes_sent_count|bird_protocol_up|bird_protocol_prefix_import_count|bird_protocol_prefix_export_count)"
                  action: keep
                - regex: "(qname|client_ip|src_ip|pod_ip|http_url|uri_query|trace_id|span_id|src_user|dest_user)"
                  action: labeldrop

            - job_name: metallb-speaker
              scrape_interval: 30s
              sample_limit: 5000
              label_limit: 8
              kubernetes_sd_configs:
                - role: pod
                  namespaces: { names: ["metallb-system"] }
              relabel_configs:
                - source_labels: [__meta_kubernetes_pod_label_component]
                  regex: "speaker"
                  action: keep
                - source_labels: [__meta_kubernetes_pod_container_port_number]
                  regex: "7472"
                  action: keep
              metric_relabel_configs:
                - source_labels: [__name__]
                  regex: "(metallb_bgp_session_up|metallb_bgp_announced_prefixes_total|metallb_bgp_updates_total)"
                  action: keep

            - job_name: coredns
              scrape_interval: 30s
              sample_limit: 5000
              label_limit: 8
              kubernetes_sd_configs:
                - role: pod
                  namespaces: { names: ["kube-system"] }
              relabel_configs:
                - source_labels: [__meta_kubernetes_pod_label_k8s_app]
                  regex: "kube-dns"
                  action: keep
                - source_labels: [__meta_kubernetes_pod_container_port_number]
                  regex: "9153"
                  action: keep
              metric_relabel_configs:
                - source_labels: [__name__]
                  regex: "(coredns_dns_requests_total|coredns_dns_responses_total|coredns_cache_hits_total|coredns_cache_misses_total|coredns_forward_requests_total)"
                  action: keep
                # Drop high-cardinality per-query labels if custom plugins expose them
                - regex: "(qname|query|client_ip|src_ip|pod_ip)"
                  action: labeldrop

            - job_name: envoy-proxy
              scrape_interval: 30s
              sample_limit: 5000
              label_limit: 8
              kubernetes_sd_configs:
                - role: pod
              relabel_configs:
                - source_labels:
                    [__meta_kubernetes_pod_annotation_prometheus_io_scrape]
                  regex: "true"
                  action: keep
                - source_labels:
                    [__meta_kubernetes_pod_annotation_prometheus_io_port]
                  regex: "(9901|15090)"
                  action: keep
              metric_relabel_configs:
                - source_labels: [__name__]
                  regex: "(envoy_cluster_upstream_cx_active|envoy_cluster_upstream_cx_connect_fail|envoy_cluster_upstream_rq_completed|envoy_cluster_health_check_healthy|envoy_server_live)"
                  action: keep
                - regex: "(http_url|uri_query|request_id|trace_id|span_id|src_user|dest_user)"
                  action: labeldrop
    service:
      pipelines:
        metrics/net_exporters:
          receivers: [prometheus/net_exporters]
          processors: [memory_limiter, k8sattributes, batch]
          exporters: [splunk_hec/metrics]
```
