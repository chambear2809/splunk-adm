# OpenTelemetry Streaming Telemetry (`gnmi`, `gnmireverse`, `yang_grpc`)

Application Atlas supports optional OpenConfig streaming telemetry from the **Splunk Distribution of OpenTelemetry Collector (`splunk-otel-collector` v0.163.1+)** via two streaming receivers:

1. **OpenConfig gNMI (`gnmi` receiver — dial-in and `gnmireverse` dial-out)** for multi-vendor interface health, optical transceiver DOM, BGP neighbor state, and QoS output queues.
2. **Cisco Streaming MDT (`yang_grpc` receiver)** for Cisco IOS-XE / NX-OS / IOS-XR dial-out Model-Driven Telemetry (MDT). The **AI Fabric & RDMA** protocol lens (`ai_fabric`) also consumes `yang_grpc` and OpenConfig gNMI QoS/FEC paths behind fail-closed schema flags; see [protocol-ai-fabric](protocol-ai-fabric.md).

> **UI & Search Wiring Status:** `attachGnmiExtendedContext()`, `buildGnmiMstatsSearch()`, `buildGnmiMstatsSearchJob()`, and `buildGnmiEventSearch()` (`frontend/src/trace/gnmi/`) are **library/lab-verified only** with **no production UI caller yet**. In production Path Trace (`usePathTrace.ts` `assembleScopedTrace`), only `attachGnmiContext()` (interface context) runs over rows already returned by `adm_path_trace`, while `adm_path_trace_gnmi_context(3)` ships inert (`makeresults | where 1=0`) and `adm_index_otel_metrics` ships fail-closed (`index=unconfigured_optional`). `TraceView.tsx` does not yet render `gnmiTelemetry` BGP, DOM, or QoS queue panels.

## Maturity & Qualification Labels

| Receiver / Path                                              | Collector Version                  | Stability / Maturity                        | Live Qualification Status                                                                                                                                                |
| ------------------------------------------------------------ | ---------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `gnmi` (dial-in pilot: `atlas:gnmi:pilot`)                   | `splunk-otel-collector` `0.161.0+` | **Alpha** (OTel Contrib `gnmireceiver`)     | Pilot interface counters (`oper-status`, `in-discards`, `out-discards`, `carrier-transitions`) validated in k3s/NX-OS pilot; bounded by `adm_path_trace_gnmi_context(3)` |
| `gnmi` (`yang_modules` auto-typing + `gnmireverse` dial-out) | `splunk-otel-collector` `0.163.1+` | **Alpha** (OTel Contrib `gnmireceiver`)     | **UNQUALIFIED** for Arista EOS, Juniper Junos, Nokia SR Linux / SR OS, SONiC, and multi-vendor Cisco BGP / DOM / QoS paths until verified in a live deployed feed        |
| `yang_grpc` (Cisco MDT dial-out)                             | `splunk-otel-collector` `0.163.1+` | **Alpha** (OTel Contrib `yanggrpcreceiver`) | **UNQUALIFIED** until verified in a live deployed Cisco MDT feed                                                                                                         |

## Path Trace Boundary & Honest Evidence

- **Never creates or orders Path Trace hops:** In production Path Trace, `attachGnmiContext()` (`frontend/src/trace/gnmi/attach.ts`) attaches interface context strictly to already-observed switches (`hop.device === authority`). The un-wired library helper `attachGnmiExtendedContext()` extends this contract to BGP, DOM, and QoS telemetry on matched switches only; unmatched gNMI rows never emit hops.
- **Fail-closed window & ambiguity:** Samples older than `maxSampleAge` (`30s` default) or outside `[earliest, latest)` expire. `| mstats` rows keep one `latest_time` per metric (`<alias>_time`, for example `oper_status_state_time`); `_time` is only the freshest of them, so each value is aged by its own sample time and a stale `oper-status` is dropped even when the row's counters are fresh; conflicting `interface` names on the same `(authority, ifIndex)` or conflicting `peer-as` on a BGP neighbor fail closed and are omitted.
- **No sensitive projections & bounded `| mstats` jobs:** `_raw`, `credentials`, `password`, `token`, `community`, `varbind_list`, `src_user`, `dest_user`, `http_url`, and `cookie` are never projected in the library/lab-verified SPL builders (`buildGnmiMstatsSearchJob`, `buildGnmiMstatsSearch`, `buildGnmiEventSearch`) and are stripped during normalization. Callers dispatching `| mstats` queries must use `buildGnmiMstatsSearchJob()` so `earliest` and `latest` are passed to the Splunk search job rather than omitted.
- **Default inert macro:** `adm_path_trace_gnmi_context(3)` ships inert (`makeresults | where 1=0`) in `splunk_app/splunk_adm/default/macros.conf`. `adm_index_otel_metrics` ships fail-closed as `index=unconfigured_optional`.

## Supported OpenConfig Paths (`gnmi` / `gnmireverse`)

| Family             | OpenConfig YANG Path                                                                  | Key Metrics / Leaves                                                                                                         |
| ------------------ | ------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Interface counters | `/interfaces/interface/state/counters`, `.../oper-status`                             | `in-discards`, `out-discards`, `carrier-transitions`, `oper-status`                                                          |
| BGP neighbor state | `/network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state` | `session-state`, `peer-as`, `local-as`, `established-transitions`, `prefixes/received`, `prefixes/sent`                      |
| Transceiver DOM    | `/components/component/transceiver`                                                   | `input-power/instant`, `output-power/instant`, `laser-bias-current/instant`, `temperature/instant`, `supply-voltage/instant` |
| QoS output queues  | `/qos/interfaces/interface/output/queues/queue/state`                                 | `dropped-pkts`, `dropped-octets`, `transmit-pkts`, `transmit-octets`                                                         |

### Multi-Vendor Collector Notes (UNQUALIFIED)

- **Arista EOS:** Supports gNMI dial-in (port `6030`) and `gnmireverse` dial-out (`management api gnmi`); verify `openconfig-interfaces`, `openconfig-platform-transceiver`, and `openconfig-qos` module versions match collector `yang_modules`.
- **Juniper Junos:** Supports gNMI dial-in/dial-out (`system services extension-service request-response grpc`); confirm `network_instance` (`default` vs routing-instance name) on BGP subscriptions.
- **Nokia SR Linux / SR OS:** Supports native OpenConfig gNMI and `gnmireverse` (`gnmi-server`); verify `interface.name` (`ethernet-1/1`) vs SNMP `ifIndex` mapping.
- **SONiC:** Supports `telemetry` container gNMI (`port 50051` / `8080`); verify `atlas.scope` enrichment and `gnmi.target` identity when running behind management NAT.
- **Cisco NX-OS / IOS-XR:** Supports OpenConfig gNMI (`feature grpc` / `grpc`) alongside native Cisco MDT via `yang_grpc`.

## Collector Deployment & Production TLS Hardening

**Production requirement:** Both `gnmi` (dial-in and `gnmireverse` dial-out) and `yang_grpc` **MUST enforce TLS 1.2+/1.3 with mutual certificate verification (mTLS)** in production. Never enable `tls.insecure: true` or `tls.insecure_skip_verify: true` outside an isolated lab.

### 1. Hardened `gnmi` Receiver (`yang_modules` + `gnmireverse`)

```yaml
receivers:
  gnmi:
    # Auto-type OpenConfig paths from vendor/standard YANG modules (v0.163.1+)
    yang_modules:
      - /etc/otel/yang/openconfig-interfaces.yang
      - /etc/otel/yang/openconfig-network-instance.yang
      - /etc/otel/yang/openconfig-bgp.yang
      - /etc/otel/yang/openconfig-platform-transceiver.yang
      - /etc/otel/yang/openconfig-qos.yang

    # Dial-in targets (collector -> switch)
    targets:
      "192.0.2.21:6030":
        address: 192.0.2.21:6030
        username: ${env:GNMI_USERNAME}
        password: ${env:GNMI_PASSWORD}
        tls:
          ca_file: /etc/otel/certs/network-ca.crt
          cert_file: /etc/otel/certs/collector-client.crt
          key_file: /etc/otel/certs/collector-client.key
          insecure: false
          insecure_skip_verify: false
        subscriptions:
          - path: /interfaces/interface/state/counters
            sample_interval: 10s
          - path: /interfaces/interface/state/oper-status
            sample_interval: 10s
          - path: /components/component/transceiver
            sample_interval: 30s
          - path: /qos/interfaces/interface/output/queues/queue/state
            sample_interval: 10s

    # Dial-out listener (switch -> collector via gnmireverse)
    gnmireverse:
      endpoint: 0.0.0.0:9339
      tls:
        ca_file: /etc/otel/certs/device-ca.crt
        cert_file: /etc/otel/certs/collector-server.crt
        key_file: /etc/otel/certs/collector-server.key
        client_ca_file: /etc/otel/certs/device-ca.crt
        insecure: false
      subscriptions:
        - path: /interfaces/interface/state/counters
          sample_interval: 10s
        - path: /network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state
          sample_interval: 30s
        - path: /components/component/transceiver
          sample_interval: 30s
        - path: /qos/interfaces/interface/output/queues/queue/state
          sample_interval: 10s
```

### 2. Hardened `yang_grpc` Receiver (Cisco Streaming MDT Dial-Out)

```yaml
receivers:
  yang_grpc:
    endpoint: 0.0.0.0:57500
    tls:
      cert_file: /etc/otel/certs/mdt-server.crt
      key_file: /etc/otel/certs/mdt-server.key
      client_ca_file: /etc/otel/certs/device-ca.crt
      insecure: false
    # Restrict dial-out sources to management subnet(s) and cap burst rate
    allowed_clients:
      - 192.0.2.0/24
    rate_limiting:
      requests_per_second: 500
      burst: 1000
```

### 3. Shared Pipeline Processors & Splunk HEC Metrics Export

```yaml
processors:
  memory_limiter:
    check_interval: 2s
    limit_mib: 1024
  resource/atlas_scope:
    attributes:
      - key: atlas.scope
        value: prod-fabric
        action: upsert
  batch:
    send_batch_size: 1024
    timeout: 5s

exporters:
  splunk_hec/network_metrics:
    endpoint: https://splunk-hec.example.com:8088/services/collector
    token: ${env:SPLUNK_HEC_OTEL_METRICS_TOKEN}
    index: network_metrics
    sourcetype: otel:gnmi
    tls:
      ca_file: /etc/otel/certs/splunk-hec-ca.crt
      insecure_skip_verify: false

service:
  pipelines:
    metrics/network:
      receivers: [gnmi, yang_grpc]
      processors: [memory_limiter, resource/atlas_scope, batch]
      exporters: [splunk_hec/network_metrics]
```

## Verification Checklist Before Enabling in Production

1. Confirm `splunk-otel-collector` version is `>= 0.163.1` and verify mTLS handshakes (no `insecure_skip_verify`).
2. Confirm `atlas.scope` is stamped unambiguously per routing domain before enabling `adm_index_otel_metrics` (`network_metrics` or `netmetrics`).
3. Verify live `| mstats` metric names and `ifIndex` dimensions against `fixtures/otel-gnmi/FIELDS.md` before promoting any vendor feed out of **UNQUALIFIED** status.
4. Keep `adm_path_trace_gnmi_context(3)` inert until live interface identity (`server.address` / `gnmi.target` + `atlas.ifindex`) is verified against `stream:netflow` exporter IPs.
