# Multi-vendor switch sFlow & VMware NSX IPFIX evidence

Receives sFlow v5 from Arista, Juniper, SONiC, and Aruba switches via Splunk Stream (`stream:sflow`), and VMware NSX IPFIX via Splunk Stream (`stream:netflow`, `netflow_version=10`). See [Splunk Stream / NetFlow / IPFIX](network-stream.md) for the shared heavy-forwarder deployment checklist.

## Fail-closed index macro (`adm_index_sflow`)

`adm_index_sflow` ships fail-closed as `index=unconfigured_optional` in `splunk_app/splunk_adm/default/macros.conf`. Do not point it at an unverified or shared index until:

1. A dedicated `netflowReceiver.<N>` with `decoder = sflow` is running on the Heavy Forwarder.
2. Expected switch exporters are verified in indexed `stream:sflow` records with `sflow_sampling_rate` populated.
3. Exporters are registered in `adm_network_source_scope` with `sflow_switch`.

## Heavy Forwarder receiver (`Splunk_TA_stream/local/streamfwd.conf`)

Use a dedicated UDP port (for example `6343`) and a dedicated `netflowReceiver.<N>` stanza with `decoder = sflow`, separate from any NetFlow/IPFIX receiver:

```ini
[streamfwd]
netflowReceiver.1.ip = <receiver IP>
netflowReceiver.1.port = 6343
netflowReceiver.1.decoder = sflow
netflowReceiver.1.filter = <arista-mgmt-ip>,<juniper-mgmt-ip>,<sonic-mgmt-ip>,<aruba-mgmt-ip>
netflowReceiver.1.decodingThreads = 4
netflowReceiver.1.templateExpiry = 3600
```

- `filter` must list every switch management/source IP that exports sFlow datagrams; Stream silently discards datagrams from unlisted addresses.
- Enable the **sflow** stream in Splunk App for Stream (ships disabled) and route it to your configured sFlow index.
- Do not enable URI/URL or user-identity extraction fields when projecting or exporting sFlow evidence to Atlas; the `sflow_switch` adapter strictly omits them from SPL projections and normalizers.

## Grounded `stream:sflow` fields

Verified against `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow`:

- **Exporter & tuple:** `exporter_ip`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `src_mac`, `dest_mac`, `protoid`, `ip_len`, `tcp_flags`, `tos`, `type`, `code`
- **Sampling & volume:** `sflow_sampling_rate`, `sflow_sample_pool`, `sflow_dropped_pkts`, `packets`, `orig_frame_len`, `time_taken`
- **Interfaces & VLANs:** `sflow_input_itf_index`, `sflow_output_itf_index`, `input_snmpidx`, `output_snmpidx`, `interface_name`, `interface_index`, `src_vlan`, `dest_vlan`, `vlan_id`
- **Extended routing & MPLS (retained when present in the Stream schema):** `next_hop_address`, `router_as_num`, `peer_as_num`, `dest_path_as_nums`, `gateway_communities`, `route_local_pref`, `mpls_in_label`, `mpls_out_label`
- **Physical Ethernet counters (retained when present):** `dot3_stats_fcs_errs`, `dot3_stats_symbol_errors`

## Arista Telemetry TA (Splunkbase 1918 v2.0.2) — extraction status

- **Placement:** Search-time knowledge objects / TA (`1918` v2.0.2) on search heads (and indexers if index-time props/transforms are required by the archive once inspected).
- **Current status:** `research/package-manifest.json` records Splunkbase `1918` (`target_version: 2.0.2`) as `pending_authenticated_download`; no archive is currently extracted under `research/extracted/`.
- **Adapter behavior:** Proprietary Arista Telemetry TA `1918` sourcetypes and LANZ/sFlow fields are **unqualified**. The `sflow_switch` adapter refuses to guess proprietary field names and returns `not_covered` for `arista_1918` until the archive is extracted, inspected, and verified with live readback.
- **Standard Arista EOS sFlow:** Arista EOS switches exporting sFlow v5 to Splunk Stream (`decoder = sflow`) emit `stream:sflow` and work immediately under the grounded `stream_sflow` path.

## VMware NSX IPFIX (`vmware_nsx_ipfix`) & VMware NSX Add-on (Splunkbase 6805)

- **Stream IPFIX path (`vmware_nsx_ipfix`):** Configure NSX Transport Node / Distributed Switch IPFIX export to a `netflowReceiver.<N>` with `decoder = netflow` (`sourcetype = stream:netflow`, `netflow_version = 10`). Standard Stream IPFIX fields grounded in `default/streams/netflow` include `exporter_ip`, `observation_domain_id`, `exporter_sampling_interval`, `exporter_sampling_mode`, `layer2_segment_id`, `virtual_station_itf_id`, `virtual_station_itf_name`, `virtual_station_uuid`, and `virtual_station_name`.
- **NSX Add-on (`6805` v1.0.5) extraction status:** `research/package-manifest.json` records Splunkbase `6805` (`target_version: 1.0.5`) as `pending_authenticated_download`; no archive is extracted under `research/extracted/`. Proprietary NSX DFW/syslog sourcetypes and enterprise IPFIX Information Elements remain **unqualified** and return `not_covered` until archive inspection and live readback.

## Exporter registration in `adm_network_source_scope`

Register every Arista, Juniper, SONiC, and Aruba sFlow exporter and every NSX IPFIX exporter in `adm_network_source_scope` (see [operator checklist](README.md#source-scope-profile-registration)) with explicit finite qualification bounds (`valid_from`, `valid_end`):

| Vendor / Platform | Collector Path | `adm_network_source_scope` profile | Observation domain | Notes |
| --- | --- | --- | --- | --- |
| Arista EOS (sFlow v5) | Stream `decoder = sflow` (`stream:sflow`) | `sflow_switch` | Absent / empty | Standard Stream sFlow v5; Arista `1918` proprietary fields unqualified |
| Juniper QFX / EX / MX | Stream `decoder = sflow` (`stream:sflow`) | `sflow_switch` | Absent / empty | Verify `sflow_sampling_rate` per interface profile |
| SONiC (`hsflowd` / `sflowtool`) | Stream `decoder = sflow` (`stream:sflow`) | `sflow_switch` | Absent / empty | Confirm agent-address matches registered `exporter_ip` |
| Aruba AOS-CX / AOS-Switch | Stream `decoder = sflow` (`stream:sflow`) | `sflow_switch` | Absent / empty | Confirm management/loopback source matches `exporter_ip` |
| VMware NSX Transport Node | Stream `decoder = netflow` (`stream:netflow`, v10) | `vmware_nsx_ipfix` | Required (`observation_domain_id`) | Register per exporter IP + observation domain; NSX `6805` DFW unqualified |

## Sampling semantics (never sum across sensors or flow families)

1. **Sampled estimates only:** Every sFlow observation represents a `1-in-N` packet sample (`sflow_sampling_rate`), not a complete flow accounting record. Atlas labels every sFlow count as a **sampled estimate** and never presents scaled sFlow values as packet-accurate bytes.
2. **Never sum across distinct sensors:** Two switches observing the same 5-tuple at different points in the fabric (even with different sampling rates) are kept strictly separate per sensor (`exporter_ip` / `host`).
3. **Never merge with NetFlow/IPFIX or Hubble:** `sflow_switch` never merges totals with `stream:netflow` (`standard_netflow`, `nexus_nxos_netflow`, `vmware_nsx_ipfix`, etc.) or `cilium:hubble:flow`. Treat NetFlow/IPFIX, sFlow, and Hubble as independent corroborating observation planes.
4. **Caps and coverage:** All searches apply `| head (maxRows + 1)` before `| table`, and IP filters (`exporterIp`, `srcIp`, `destIp`) use `| where cidrmatch(...)` (including `::ffff:` mapped IPv4 and canonical `/128` IPv6 forms) before `| head`; truncated results surface explicit cap warnings alongside sampling-rate availability.
