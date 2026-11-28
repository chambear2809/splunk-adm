# Path Diagnostics Fixture Field Grounding (`fixtures/path-diagnostics/`)

**Qualification status:** Synthetic TA- and primary-source-grounded fixtures for `frontend/src/trace/pathDiagnostics/` and `tests/splunk/test_path_diagnostics.py`. They verify SPL query safety, MTU mismatch correlation, asymmetric firewall detection, and ECMP hash polarization without claiming live lab qualification.

All IP addresses use RFC 5737 documentation ranges (`192.0.2.0/24`, `203.0.113.0/24`) or RFC 1918 lab addresses (`10.10.20.0/24`, `10.30.40.0/24`).

## 1. `mtu_mismatch.ndjson`

| Sourcetype | Fields Used | Provenance / Grounding | Live Lab Verification |
| --- | --- | --- | --- |
| `vmware:inv:hostsystem` | `hypervisor_name`, `ip`, `changeSet.config.network.proxySwitch.HostProxySwitch[].{dvsName,dvsUuid,mtu}` | `Splunk_TA_vmware` 4.2.1 (`fixtures/raw-vmware/FIELDS.md`, `hostsystem_inv_config = config.network`); `HostProxySwitch.mtu` from VMware vSphere Web Services API `HostProxySwitch` | **Unverified live** (`proxySwitch` collection is gated on `hostsystem_inv_config = config.network`, off by default) |
| `cisco:dc:nexus9k:dme` | `component="l1PhysIf"`, `dn`, `interface`, `adminSt`, `mtu` | Cisco DC Networking App 2.0.10 (`fixtures/protocols/interface_health/FIELDS.md`: `l1PhysIf.mtu`, `props.conf:884`) | Grounded in extracted TA; verify `l1PhysIf` polling in target scope |
| `sc4snmp:event` | `host` (`<ip>:161`), `IF-MIB.ifMtu.{value,oid}`, `ifIndex`, `ifName` | SC4SNMP `IF-MIB.ifMtu` (OID `1.3.6.1.2.1.2.2.1.4.<ifIndex>`); same `host` convention as `adm_interface_names_snmp` in `splunk_app/splunk_adm/default/macros.conf` | **Unverified live** for `ifMtu`; `ifDescr` and `netmetrics` IF-MIB counters verified separately |
| `otel:gnmi` (optional) | `sourcetype="otel:gnmi"`, `atlas.scope`, `server.address`, `atlas.interface`, `atlas.ifindex`, `metric_name="openconfig.interfaces.interface.state.mtu"`, `value` | OpenConfig `interfaces/interface/state/mtu` + Atlas `gnmiContext.ts` pilot contract | **Unverified live** (`gnmiContext.ts` pilot captured `oper-status` and discard/carrier counters; MTU metric not yet verified in live feed) |
| `stream:icmp` | `src_ip`, `dest_ip`, `type` (`3` IPv4 / `2` IPv6), `code` (`4` for IPv4 PTB), `bytes`, `time_taken` | `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/icmp` (`fixtures/protocols/qos_icmp/FIELDS.md`) | Verified schema; requires Stream `icmp` stream `statsOnly=false` |
| `stream:tcp` | `src_ip`, `dest_ip`, `src_port`, `dest_port`, `bytes_in`, `bytes_out`, `packets_in`, `packets_out`, `duplicate_packets_in`, `duplicate_packets_out`, `missing_packets_in`, `missing_packets_out`, `canceled`, `refused`, `tcp_status`, `time_taken` | `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/tcp` (`fixtures/protocols/tcp_tls/FIELDS.md`) | Verified schema; requires Stream `tcp` stream `statsOnly=false` |

## 2. `asymmetric_ecmp.ndjson`

| Sourcetype | Fields Used | Provenance / Grounding | Live Lab Verification |
| --- | --- | --- | --- |
| `cisco:sfw:estreamer` | `Device`, `DeviceIP`, `InitiatorIP`, `InitiatorPort`, `ResponderIP`, `ResponderPort`, `Protocol`, `AC_RuleAction`, `InitiatorBytes`, `ResponderBytes`, `InitiatorPackets`, `ResponderPackets`, `IngressInterface`, `EgressInterface`, `IngressZone`, `EgressZone` | Cisco Security Cloud 3.7.2 (`fixtures/raw/FIELDS.md`) | Grounded in extracted TA; live eStreamer emission depends on FMC/FTD setup |
| `stream:netflow` | `exporter_ip`, `observation_domain_id`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `protoid`, `input_snmpidx`, `output_snmpidx`, `bytes`, `packets` | Splunk App for Stream 8.1.6 (`fixtures/raw/FIELDS.md`) | Grounded in extracted TA |
| `stream:sflow` | `exporter_ip`, `sflow_version`, `seqnumber`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `protoid`, `sflow_sampling_rate`, `packets`, `orig_frame_len`, `sflow_input_itf_index`, `sflow_output_itf_index` | Splunk App for Stream 8.1.6 (`fixtures/sflow/FIELDS.md`) | Grounded in extracted TA |
| `pan:traffic` / `fortigate_traffic` / `fgt_traffic` | Supported by `auditAsymmetricRouting` and `buildObserverDirectionSearch` using the exact TA/vendor fields documented in `fixtures/raw/FIELDS.md` (`Splunk_TA_paloalto` 6.2.0 and FortiOS 7.6 `LOG_ID_TRAFFIC_STAT`) | Primary vendor docs & `frontend/src/ecosystem/firewallTrafficEvidence.ts` | Unverified against live PAN/FortiGate feeds in the validation lab |

## Excluded Sensitive Fields

`_raw`, credentials, tokens, cookies, SQL text, SNMP communities/varbinds, `http_url`, `src_user`, `dest_user`, and user identifiers are strictly excluded from all fixtures and SPL projections.
