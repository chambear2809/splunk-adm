# OTel OpenConfig gNMI & `gnmireverse` Fixture Field Grounding

All synthetic fixtures in `fixtures/otel-gnmi/` ground the graduated gNMI adapter (`frontend/src/trace/gnmi/`) against:

1. The existing Application Atlas gNMI pilot contract (`frontend/src/trace/gnmiContext.ts`, `splunk_app/splunk_adm/default/macros.conf` `[adm_path_trace_gnmi_context(3)]`).
2. Upstream OpenTelemetry Collector Contrib `gnmireceiver` / `splunk-otel-collector` `v0.163.1+` (`yang_modules` auto-typing and `gnmireverse` dial-out) and OpenConfig YANG models (`openconfig-interfaces`, `openconfig-network-instance` / `openconfig-bgp`, `openconfig-platform-transceiver`, `openconfig-qos`).

> **Qualification Status:**
> - **Pilot interface context (`gnmi_pilot_interfaces.ndjson`)**: Grounded in the k3s/NX-OS `atlas:gnmi:pilot` contract (`sourcetype="otel:gnmi"`, `maxSampleAge=30`).
> - **Multi-vendor `gnmireverse` & `yang_modules` telemetry (`gnmireverse_multivendor_unverified.ndjson`)**: **UNQUALIFIED**. Neither `splunk-otel-collector` `v0.163.1+` `gnmi` receiver output nor vendor-specific OpenConfig encodings from **Arista EOS**, **Juniper Junos**, **Nokia SR Linux / SR OS**, **SONiC**, or **Cisco NX-OS / IOS-XR** exist as inspected archives in `research/extracted/` or verified live feeds. All multi-vendor BGP, transceiver DOM, QoS queue, and `gnmireverse` paths remain explicitly labeled **UNQUALIFIED** and **alpha** maturity until verified against a deployed live feed.

## Primary-Source References

- OpenTelemetry Collector Contrib `gnmi` receiver (`receiver/gnmireceiver`): <https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/receiver/gnmireceiver> (`yang_modules` schema typing, `gnmireverse` dial-out target listener, **alpha** stability).
- Splunk Distribution of OpenTelemetry Collector (`splunk-otel-collector` `v0.163.1+`): <https://github.com/signalfx/splunk-otel-collector>
- OpenConfig YANG models:
  - `openconfig-interfaces`: `/interfaces/interface/state/oper-status`, `/interfaces/interface/state/counters/{in-discards,out-discards,carrier-transitions}`
  - `openconfig-network-instance` / `openconfig-bgp`: `/network-instances/network-instance/protocols/protocol/bgp/neighbors/neighbor/state/{session-state,peer-as,local-as,established-transitions}` and `.../afi-safis/afi-safi/state/prefixes/{received,sent}`
  - `openconfig-platform` / `openconfig-platform-transceiver`: `/components/component/transceiver/physical-channels/channel/state/{input-power,output-power,laser-bias-current}/instant`, `.../transceiver/state/{temperature,supply-voltage}/instant`
  - `openconfig-qos`: `/qos/interfaces/interface/output/queues/queue/state/{dropped-pkts,dropped-octets,transmit-pkts,transmit-octets}`

## Files in `fixtures/otel-gnmi/`

| File | Sourcetype / Mode | Qualification | Purpose |
| --- | --- | --- | --- |
| `gnmi_pilot_interfaces.ndjson` | `otel:gnmi` (`atlas:gnmi:pilot`, dial-in) | Pilot contract | Verifies backward-compatible interface `oper-status` and discard/carrier counters |
| `gnmireverse_multivendor_unverified.ndjson` | `otel:gnmireverse` & `otel:gnmi` (`gnmireverse` dial-out + `yang_modules`) | **UNQUALIFIED** | Exercises Arista, Juniper, Nokia, SONiC, and Cisco interface, BGP, transceiver DOM, and QoS queue extraction |
| `gnmi_privacy_leak_negative.ndjson` | Negative / fail-closed fixtures | **UNQUALIFIED** | Exercises forbidden-field stripping (`_raw`, `credentials`, `community`, `src_user`), wrong `atlas.scope`, stale samples (`> maxSampleAge`), and conflicting `ifIndex` ambiguity |

## Grounded & Pinned Fields

### Common Envelope & Identity Dimensions

| Field | Meaning | Validation / Fail-Closed Rule |
| --- | --- | --- |
| `_time` | Sample timestamp (epoch seconds or ISO 8601) | Must lie within `[max(earliest, latest - maxSampleAge), latest)` (`maxSampleAge = 30s` default) |
| `atlas.scope` | Atlas routing scope | Required exact match against query/trace `scope` |
| `server.address` / `gnmi.target` | Device IP authority (`<ipv4>:<port>`, `[<ipv6>]:<port>`, or IP literal) | Must resolve unambiguously to a valid IPv4/IPv6 literal matching `hop.device` |
| `sourcetype` | `otel:gnmi` or `otel:gnmireverse` | Optional on `\| mstats` outputs; restricted to allowlisted gNMI sourcetypes on events |
| `gnmi.mode` / `gnmi.transport` | `dial_in` or `gnmireverse` (`dial_out`) | Identifies collector dial-in vs router-initiated `gnmireverse` dial-out |
| `atlas.vendor` / `vendor` / `os.type` | `arista`, `juniper`, `nokia`, `sonic`, `cisco` | Used for operator provenance; multi-vendor feeds remain `unqualified` |

### 1. Interface Counters (`/interfaces/interface/state/...`)

| Metric Name / `\| mstats` Alias | OpenConfig Leaf | Units / Type |
| --- | --- | --- |
| `openconfig.interfaces.interface.state.oper-status_state` / `...oper-status` (`oper_status_state`) | `state/oper-status` | `1` with `state` in `{UP, DOWN, TESTING, UNKNOWN, DORMANT, NOT_PRESENT, LOWER_LAYER_DOWN}` |
| `openconfig.interfaces.interface.state.counters.in-discards` (`in_discards`) | `state/counters/in-discards` | Cumulative packets (`>= 0`) |
| `openconfig.interfaces.interface.state.counters.out-discards` (`out_discards`) | `state/counters/out-discards` | Cumulative packets (`>= 0`) |
| `openconfig.interfaces.interface.state.counters.carrier-transitions` (`carrier_transitions`) | `state/counters/carrier-transitions` | Cumulative transitions (`>= 0`) |

Dimensions: `atlas.interface` / `interface.name`, `atlas.ifindex` / `ifindex`. Conflicting `interface` names on the same `(authority, ifIndex)` or conflicting `ifIndex` values on the same `(authority, interface)` fail closed.

### 2. BGP Neighbor State (`/network-instances/.../bgp`) — UNQUALIFIED

| Metric Name / `\| mstats` Alias | OpenConfig Leaf | Units / Type |
| --- | --- | --- |
| `openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.session-state` (`bgp_session_state`) | `state/session-state` | `IDLE`, `CONNECT`, `ACTIVE`, `OPENSENT`, `OPENCONFIRM`, `ESTABLISHED` |
| `...neighbor.state.peer-as` (`bgp_peer_as`) | `state/peer-as` | 32-bit ASN (`0..4294967295`; conflicting ASNs fail closed) |
| `...neighbor.state.local-as` (`bgp_local_as`) | `state/local-as` | 32-bit ASN (`0..4294967295`; conflicting ASNs fail closed) |
| `...neighbor.state.established-transitions` (`bgp_established_transitions`) | `state/established-transitions` | Cumulative transitions (`>= 0`) |
| `...afi-safis.afi-safi.state.prefixes.received` (`bgp_prefixes_received`) | `prefixes/received` | Prefix gauge (`>= 0`) |
| `...afi-safis.afi-safi.state.prefixes.sent` (`bgp_prefixes_sent`) | `prefixes/sent` | Prefix gauge (`>= 0`) |

Dimensions: `network_instance` / `network-instance.name` / `vrf`, `neighbor_address` / `neighbor.neighbor-address` / `peer_ip`.

### 3. Transceiver DOM (`/components/component/transceiver`) — UNQUALIFIED

| Metric Name / `\| mstats` Alias | OpenConfig Leaf | Units / Bounds |
| --- | --- | --- |
| `openconfig.components.component.transceiver.physical-channels.channel.state.input-power.instant` (`dom_rx_power`) | `channel/state/input-power/instant` | dBm (`[-60, 30]`; negative dBm valid) |
| `...output-power.instant` (`dom_tx_power`) | `channel/state/output-power/instant` | dBm (`[-60, 30]`; negative dBm valid) |
| `...laser-bias-current.instant` (`dom_laser_bias`) | `channel/state/laser-bias-current/instant` | mA (`[0, 500]`) |
| `openconfig.components.component.transceiver.state.temperature.instant` (`dom_temp`) | `transceiver/state/temperature/instant` | Celsius (`[-50, 150]`) |
| `openconfig.components.component.transceiver.state.supply-voltage.instant` (`dom_voltage`) | `transceiver/state/supply-voltage/instant` | Volts (`[0, 24]`) |

Dimensions: `component.name` / `component` / `transceiver`, optional `atlas.interface`, optional `channel.index` / `channel` (`0..63`).

### 4. QoS Output Queues (`/qos/interfaces/.../queues`) — UNQUALIFIED

| Metric Name / `\| mstats` Alias | OpenConfig Leaf | Units / Bounds |
| --- | --- | --- |
| `openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-pkts` (`oc_qos_queue_drops`) | `queue/state/dropped-pkts` | Cumulative packets (`>= 0`) |
| `...dropped-octets` (`qos_dropped_octets`) | `queue/state/dropped-octets` | Cumulative octets (`>= 0`) |
| `...transmit-pkts` (`qos_transmit_pkts`) | `queue/state/transmit-pkts` | Cumulative packets (`>= 0`) |
| `...transmit-octets` (`qos_transmit_octets`) | `queue/state/transmit-octets` | Cumulative octets (`>= 0`) |

Dimensions: `atlas.interface` / `interface.interface-id`, `queue.name` / `queue_name` / `qos_queue`.

## Security, Path Trace, and Exclusion Guarantees

- **No hop invention or ordering:** gNMI telemetry only attaches context to already-observed Path Trace switches (`hop.device === authority`); it never creates or reorders `TraceHop` entries.
- **TLS mandatory in production:** Both dial-in `gnmi` and dial-out `gnmireverse` require TLS 1.2+/1.3 with mutual certificate verification (`mTLS`). `tls.insecure: true` and `insecure_skip_verify: true` are forbidden in production.
- **Excluded fields:** `_raw`, `credentials`, `password`, `token`, `secret`, `community`, `varbind_list`, `value_raw`, `src_user`, `dest_user`, `http_url`, `cookie`, `form_data`, `uri_query`, `sql_statement`, and `auth_password` are never projected in SPL (`buildGnmiEventSearch`, `buildGnmiMstatsSearch`) and are stripped by `normalizeGnmiRows`.
