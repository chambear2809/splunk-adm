# sFlow & VMware NSX IPFIX Fixture Provenance

Synthetic TA-shaped fixtures for `frontend/src/data/sflowProfile.ts` and `tests/splunk/test_sflow.py`. All IP addresses are RFC 5737 documentation space (`192.0.2.0/24`) or RFC 1918 lab space (`10.42.0.0/16`). Counter values, MAC addresses, AS numbers, MPLS labels, and VM UUIDs are synthetic.

These fixtures verify adapter query construction, field projection, sampling attribution, cross-sensor separation, and lab SPL execution; they do **not** qualify a live switch, Arista EOS collector, or VMware NSX feed.

## 1. Splunk App for Stream 8.1.6 (`stream:sflow`) — Extracted & Grounded

- **Fixture file:** `stream_sflow.ndjson`
- **Local extracted provenance:**
  - `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow` (`sourcetype = "stream:sflow"`, `extras.eventType = "sflow.event"`, `statsOnly = true`)
  - `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/vocabularies/sflow.xml`
  - `research/extracted/splunk-app-for-stream-wire-data_816/Splunk_TA_stream_wire_data/default/props.conf` (`[source::stream:*]` `timestamp`, `endtime`, `KV_MODE = json`)
  - `research/extracted/splunk-add-on-for-stream-forwarders_813/Splunk_TA_stream/README/streamfwd.conf.spec` (`netflowReceiver.<N>.decoder = sflow`)
- **Primary vendor/collector documentation:**
  - Splunk Stream 8.1 NetFlow/sFlow ingestion: <https://help.splunk.com/en/splunk-cloud-platform/collect-stream-data/install-and-configure-splunk-stream/8.1/configure-your-splunk-stream-installation/use-splunk-stream-to-ingest-netflow-and-ipfix-data>
  - sFlow Version 5 specification: <https://sflow.org/sflow_version_5.txt>

### Grounded `stream:sflow` fields retained in `stream_sflow.ndjson`

| Field | Stream Schema Source | Notes |
| --- | --- | --- |
| `_time`, `host`, `sourcetype` | Splunk metadata / Wire Data `props.conf` | `sourcetype` fixed to `stream:sflow` |
| `timestamp`, `endtime` | Wire Data `default/props.conf:8-10` | ISO 8601 UTC (`%Y-%m-%dT%H:%M:%S.%6NZ`) |
| `sflow_version`, `seqnumber`, `exporter_ip` | `streams/sflow:13-34` | Exporter IP identifies the reporting sensor |
| `src_ip`, `dest_ip`, `src_port`, `dest_port`, `src_mac`, `dest_mac`, `protoid`, `ip_len`, `tcp_flags`, `tos` | `streams/sflow:38-97` | Sampled packet header tuple |
| `packets`, `time_taken`, `orig_frame_len` | `streams/sflow:118-127,204-207` | Sampled counts; never packet-accurate byte totals |
| `sflow_sampling_rate`, `sflow_sample_pool`, `sflow_dropped_pkts` | `streams/sflow:159-177` | Mandatory sampling context per observation |
| `sflow_input_itf_index`, `sflow_output_itf_index`, `input_snmpidx`, `output_snmpidx`, `interface_name`, `interface_index` | `streams/sflow:145-156,180-191,226-234` | Interface attribution |
| `src_vlan`, `dest_vlan`, `vlan_id` | `streams/sflow:688-693,766-785` | Frame/interface VLAN tags |
| `next_hop_address`, `router_as_num`, `peer_as_num`, `dest_path_as_nums`, `gateway_communities`, `route_local_pref` | `streams/sflow:792-834` | Extended router/BGP gateway fields (retained when present in schema) |
| `mpls_in_label`, `mpls_out_label` | `streams/sflow:886-897` | Extended MPLS label stack fields (retained when present in schema) |
| `dot3_stats_fcs_errs`, `dot3_stats_symbol_errors` | `streams/sflow:382-386,458-463` | Extended Ethernet PHY counter fields |

**Strictly excluded fields:** URI/URL and user-identity fields defined in the Stream `sflow` vocabulary, as well as `_raw`, are strictly omitted from all search builders, field allowlists, fixtures, and operator documentation.

## 2. Arista Networks Telemetry For Splunk (Splunkbase 1918, target v2.0.2) — **Unqualified**

- **Manifest status (`research/package-manifest.json`):** `pending_authenticated_download` (`splunkbase_id: "1918"`, `target_version: "2.0.2"`, <https://splunkbase.splunk.com/app/1918>).
- **Primary vendor documentation:** Arista EOS sFlow documentation (<https://www.arista.com/en/um-eos/eos-sflow>).
- **Extraction status:** No Arista `1918` package exists under `research/extracted/`.
- **Field status:** **Unqualified.** No proprietary Arista Telemetry TA `1918` sourcetype or LANZ/sFlow field names are assumed or guessed. `frontend/src/data/sflowProfile.ts` refuses to invent proprietary Arista `1918` field names and returns `not_covered` when `sourceKind === "arista_1918"` is unqualified. Arista EOS switches exporting standard sFlow v5 to Splunk Stream (`streamfwd.conf` `netflowReceiver.N.decoder = sflow`) emit `stream:sflow` and use the grounded `stream_sflow` path above.

## 3. VMware NSX IPFIX (`vmware_nsx_ipfix`) & VMware NSX Add-on (Splunkbase 6805, target v1.0.5)

- **Fixture file:** `nsx_ipfix.ndjson` (covers the Stream `stream:netflow` IPFIX profile only)
- **Local extracted provenance for Stream IPFIX:**
  - `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/netflow` (`sourcetype = "stream:netflow"`)
  - `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/vocabularies/netflow.xml` (`netflow.virtualStationInterfaceId`, `netflow.virtualStationInterfaceName`, `netflow.virtualStationUUID`, `netflow.virtualStationName`, `netflow.layer2SegmentId`)
- **Primary vendor documentation:**
  - Broadcom VMware NSX IPFIX Flow Monitoring: <https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-2/administration-guide/monitoring-nsx/ipfix.html>
  - VMware NSX Add-on for Splunk (`splunkbase_id: "6805"`, `target_version: "1.0.5"`, `status: "pending_authenticated_download"`): <https://splunkbase.splunk.com/app/6805>
- **Extraction status for NSX 6805:** No VMware NSX `6805` package exists under `research/extracted/`.
- **Field status:**
  - Standard IPFIX fields in `nsx_ipfix.ndjson` (`netflow_version=10`, `exporter_ip`, `observation_domain_id`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `protoid`, `bytes`, `packets`, `exporter_sampling_interval`, `layer2_segment_id`, `virtual_station_*`) are grounded in Stream 8.1.6 `default/streams/netflow`.
  - Proprietary VMware NSX `6805` DFW/syslog sourcetypes, enterprise IPFIX Information Elements, and DFW rule/action field names are **unqualified** until archive inspection and live readback.
