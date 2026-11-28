# `evpn_overlay` Synthetic Fixture Field Grounding

All fields in `fixtures/protocols/evpn_overlay/` are strictly bounded to `LENS_FIELD_ALLOWLISTS.evpn_overlay` (`frontend/src/protocols/shared/fields.ts`) and queried exclusively via `| mstats` (`frontend/src/protocols/shared/metricsRunner.ts`).

**Qualification status: UNQUALIFIED / lab-verified (not live-verified).**

The `splunk-otel-collector` `yang_grpc` receiver is an **alpha / opt-in** streaming MDT receiver, and no live router dial-out capture has been recorded in `research/extracted/`. All metric names below are YANG-path-derived identifiers and remain **unverified in a live deployed feed**.

## 1. Primary Sources & Pinned References

| Source                                                                                       | Version / Status                                                                         | Primary Reference                                                        |
| -------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Splunk Distribution of OpenTelemetry Collector (`yang_grpc` receiver, `splunk_hec` exporter) | `v0.162`–`v0.165` (alpha receiver)                                                       | Splunk OTel Collector docs & upstream `yang_grpc` receiver specification |
| Cisco IOS-XE Operational YANG Models                                                         | IOS-XE 17.x (`Cisco-IOS-XE-nve-oper`, `Cisco-IOS-XE-evpn-oper`, `Cisco-IOS-XE-bgp-oper`) | Cisco YANG Models repository (`Cisco-IOS-XE-*-oper.yang`)                |
| Cisco NX-OS Device YANG / DME Model                                                          | NX-OS 10.x (`Cisco-NX-OS-device`)                                                        | Cisco NX-OS YANG `System/eps-items/nve-items` and `System/bgp-items`     |
| OpenConfig Network Instance YANG                                                             | `openconfig-network-instance` / `openconfig-bgp`                                         | OpenConfig YANG models (`network-instances/network-instance`)            |

## 2. Unverified Metric Names (`| mstats`, Quoted Hyphenated Names)

Every metric name strictly matches `METRIC_NAME_RE` (`/^[A-Za-z][A-Za-z0-9._:-]{0,127}$/` — no wildcards `*`) and is double-quoted in SPL when containing hyphens or colons.

### `yang_grpc` (Cisco IOS-XE & NX-OS Streaming MDT — Unverified in Live Feed)

- `Cisco-IOS-XE-nve-oper.nve-oper-data.nve-peer.peer-state` → `latest(...) AS status` (`1` = up, `0`/`2` = down)
- `Cisco-IOS-XE-evpn-oper.evpn-oper-data.evpn-instance.vni-state` → `latest(...) AS metric_value` (`1` = up, `0` = down)
- `Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.prefix-received` → `max(...) AS route_count` (integer prefixes; missing stays `Not covered`, never `0`)
- `Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.hold-time` → `min(...) AS hold_time` (seconds)
- `Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.session-state` → `latest(...) AS status` (`bgp-fsm-state` 0-based YANG enum: `0` = `fsm-non-existent`, `1` = `fsm-idle` .. `5` = `fsm-openconfirm` [down], `6` = `fsm-established` [established]; unknown codes → `unknown`)
- `Cisco-NX-OS-device.System.eps-items.nve-items.peer-items.peerState` → `latest(...) AS status`
- `Cisco-NX-OS-device.System.eps-items.nve-items.vni-items.operState` → `latest(...) AS metric_value`
- `Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.pfxRcvd` → `max(...) AS route_count`
- `Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.holdTime` → `min(...) AS hold_time`
- `Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.operSt` → `latest(...) AS status` (`Cisco-NX-OS-device` `operSt` 0-based enum: `0` = `idle` .. `4` = `openconfirm`, `6` = `closing` [down], `5` = `established` [established]; unknown codes → `unknown`)

### `openconfig_evpn` (OpenConfig EVPN / BGP — Unverified in Live Feed)

- `openconfig.network-instance.evpn.nve-peer.peer-state` → `latest(...) AS status`
- `openconfig.network-instance.evpn.vni.oper-state` → `latest(...) AS metric_value`
- `openconfig.network-instance.bgp.neighbor.evpn-prefixes-received` → `max(...) AS route_count`
- `openconfig.network-instance.bgp.neighbor.negotiated-hold-time` → `min(...) AS hold_time`
- `openconfig.network-instance.bgp.neighbor.session-state` → `latest(...) AS status` (`openconfig-bgp` `session-state` enum: `0`=`IDLE`..`4`=`OPENCONFIRM` [down], `5`=`ESTABLISHED` [established], or string enum; RFC 4273 `BGP4-MIB.bgpPeerState` `1`=`idle`..`5`=`openconfirm`, `6`=`established`)

## 3. Allowlisted Dimensions & Aliases (`LENS_FIELD_ALLOWLISTS.evpn_overlay`)

- **BY dimensions**: `host`, `nve`, `nve_peer`, `vni`, `vrf`, `bgp_peer` (all pre-checked with `isFieldAllowedForLens("evpn_overlay", ...)`).
- **AS aliases**: `status`, `metric_value`, `route_count`, `hold_time` (all pre-checked with `isFieldAllowedForLens("evpn_overlay", ...)`).
- **Target index**: `profile.index` (typically `netmetrics` via `adm_index_netmetrics` / `adm_index_otel_metrics`).

## 4. Excluded Fields & Honest Coverage Rules

- `_raw`, `src_user`, `dest_user`, `cookie`, `form_data`, `uri_query`, `sql_statement`, `bind_variable_value`, `content`, `community`, `value_raw`, `varbind_list`, `login`, `password`, `authorization`, `payload`, and credentials are never selected or projected.
- Absent `yang_grpc` / `openconfig_evpn` metrics render **Not covered** (`not_covered`), never `none_observed`.
- Blocked or unavailable index searches render **Unknown** (`unknown`), never `none_observed`.
- Missing `route_count` or `hold_time` renders **Not covered**, never synthetic `0`.
