# Operator Guide: Routing Control Plane (`routing`)

The **Routing Control Plane** lens tracks BGP, OSPF, BFD (plus optional IS-IS, HSRP, and VRRP) peer states, adjacency transition timelines, and flap counts per `(device, vrf, peer_ip, protocol)` across a bounded UTC window.

## 1. Supported Data Sources

| Priority | Sourcetype | Collector | Coverage |
| --- | --- | --- | --- |
| Primary (Syslog) | `cisco:ios`, `cisco:aci` | **SC4S (Splunk Connect for Syslog)** | Recommended syslog collector. Captures `BGP-5-ADJCHANGE`, `OSPF-5-ADJCHG`, `BFD-5-SESSION_STATE_DOWN/UP`, `ISIS`, `HSRP`, and `VRRP` transitions with timestamps and neighbor details. Prefix counts and peer ASNs report **Not covered** when syslog-only. |
| Multi-vendor (Syslog) | `arista:eos`, `juniper:junos:structured`, `pan:system`, `fortigate_event`, `fgt_event` | **SC4S** | Operational routing daemons only (`multiVendorSyslog.ts`). Prefix counts and peer ASNs report **Not covered** unless `peer_asn` is extracted. |
| Lab / Fallback (Syslog) | `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog` | Splunk `udp://5514` + Cisco DC Networking TA 2.0.10 (`props.conf` / `transforms.conf`) | Fallback/lab UDP syslog when SC4S is not deployed. Uses TA-extracted `category`, `severity_id`, `mnemonics`, and `syslog_msg`. |
| State / DME | `cisco:dc:nexus9k:dme` (and `cisco:dc:nd:*`) | Cisco DC Networking App for Splunk 2.0.10 (`cisco_nexus_9k` DME / Nexus Dashboard inputs) | Authoritative operational peer state (`operSt`), `peer_asn`, `local_asn`, `prefixes_received`, `flap_count`, VRF, and OSPF `area`. |
| SNMP Polls (`\| mstats`) | Metric (`BGP4-MIB`, `OSPF-MIB`) | **SC4SNMP** Smart Profile (`adm_index_netmetrics`) | Polls `sc4snmp.BGP4-MIB.bgpPeerState`, `bgpPeerRemoteAs`, and `sc4snmp.OSPF-MIB.ospfNbrState`. Prefix counts remain **Not covered**. |
| SNMP Traps | `sc4snmp:traps`, `sc4snmp:event` | **SC4SNMP** trap receiver (`adm_index_snmp`) | Captures `bgpBackwardTransition` and `ospfNbrStateChange` transitions. Prefix counts remain **Not covered**. |
| Flow Context (Opt-in) | `stream:sflow` | **Splunk App for Stream** | Opt-in (`sourceKind: "sflow_bgp"`) AS-path and next-hop context (`dest_path_as_nums`, `next_hop_address`, `bytes`). Session state and prefixes remain **Not covered**. |
| Opt-in (`gnmi_bgp`, **UNQUALIFIED**) | OpenConfig BGP neighbor state | `splunk-otel-collector` `gnmi` / `gnmireverse` | **Fail-closed `not_covered` until live readback.** Schema flag `GNMI_BGP_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. |
| Opt-in (`prometheus_frr`, **UNQUALIFIED**) | Prometheus FRR / BIRD / MetalLB exporters | `splunk-otel-collector` Prometheus receiver | **Fail-closed `not_covered` until live readback.** Schema flag `PROMETHEUS_FRR_SCHEMA_QUALIFIED = false`. Never dispatched by `auto`. See [otel-network-collectors](otel-network-collectors.md). |

## 2. Collector Setup

### Primary Syslog Collector: SC4S (Splunk Connect for Syslog)

1. Deploy **SC4S** on your syslog collection tier and point NX-OS, IOS/IOS-XE, and ACI syslog destinations to the SC4S VIP/port (RFC 3164 or RFC 5424 over TCP/TLS or UDP).
2. SC4S routes Cisco NX-OS/IOS messages to `sourcetype="cisco:ios"` and ACI messages to `sourcetype="cisco:aci"` automatically into your configured network syslog index (for example `cisco_dc` or `netops`).
3. Ensure switches log routing adjacency changes at notice level (`severity 5`) or higher:
   - NX-OS: `logging level bgp 5`, `logging level ospf 5`, `logging level bfd 5`
   - BGP neighbor state logging: `router bgp <asn>` → `log-neighbor-changes`
   - OSPF adjacency logging: `router ospf <tag>` → `log-adjacency-changes detail`

### Lab / Fallback Syslog Collector (`udp://5514`)

When SC4S is unavailable in an isolated lab, configure a Splunk `udp://5514` input with `sourcetype = cisco:dc:nexus9k:syslog` (or `cisco:dc:aci:syslog`) on a host running the Cisco DC Networking 2.0.10 TA so `EXTRACT-fields`, `extract_bfd_fields_9k`, and `extract_ospf_fields_9k` populate `category`, `severity_id`, `mnemonics`, and `syslog_msg`.

### State & Prefix Coverage: Cisco DC Networking 2.0.10 DME

1. Configure a `cisco_nexus_9k` DME input in Cisco DC Networking 2.0.10 (`sourcetype="cisco:dc:nexus9k:dme"`) querying classes `bgpPeerEntry`, `bgpPeer`, `ospfAdjEp`, and `bfdSess`.
2. Send DME events to the same `cisco_dc` index (with `sourceKind: "auto"`) or a dedicated index with a `sourceKind: "dme"` profile.
3. Without DME, prefix counts (`prefixes_received`) and peer ASNs explicitly display **Not covered** — never synthetic zeros.

### SC4SNMP Smart Profile: BGP4-MIB & OSPF-MIB (`datatype=metric`)

1. Configure an **SC4SNMP Smart Profile** polling `BGP4-MIB` (`bgpPeerState`, `bgpPeerRemoteAs`) and `OSPF-MIB` (`ospfNbrState`) into a Splunk `datatype=metric` index (referenced by `adm_index_netmetrics`, e.g. `netmetrics`), mapping the SNMP remote peer address dimension onto `peer_ip` (BGP) and `neighbor_ip` (OSPF).
2. Configure a `routing` profile with `"sourceKind": "sc4snmp_metrics"` pointing at your metrics index. When all active profiles for a scope use `sc4snmp_metrics`, the lens enables `24h` and `7d` metric window presets (`| mstats` up to 7 days).
3. `bgpPeerState` maps RFC 4273 states (`1` Idle, `2` Connect, `3` Active, `4` OpenSent, `5` OpenConfirm → `Attention`; `6` Established → `OK`); `ospfNbrState` maps RFC 4750 states (`1..7` → `Attention`; `8` Full → `OK`).
4. **Honest Not covered:** SNMP peer-state polls do not collect `prefixes_received`; prefix counts always report **Not covered** (never `0` or `OK`).

### SC4SNMP Traps (`adm_index_snmp`) & SNMPv3 `securityEngineId`

1. Configure SC4SNMP trap ingestion (`sourcetype="sc4snmp:traps"` or `sourcetype="sc4snmp:event"`) into your SNMP event index (`adm_index_snmp`, e.g. `netops`) and add a `routing` profile with `"sourceKind": "sc4snmp_traps"`.
2. The lens filters strictly to `bgpBackwardTransition` and `ospfNbrStateChange` via `trap_name`, emits `| head <maxRows+1>` before `| table`, and never projects `community`, `value_raw`, or `varbind_list`.
3. **SNMPv3 Note:** For SNMPv3 `INFORM` / `TRAP` reception in SC4SNMP, every sending router's authoritative `securityEngineId` and matching authentication/privacy credentials must be registered in SC4SNMP's SNMPv3 trap secrets inventory; mismatched `securityEngineId` causes traps to drop silently at the trap receiver.
4. Trap-driven rows record state transitions and flaps, while `prefixes_received` remains **Not covered**.

### Multi-Vendor SC4S Operational Syslog

1. Point Arista EOS (`arista:eos`), Juniper Junos (`juniper:junos:structured`), Palo Alto PAN-OS (`pan:system`), and Fortinet FortiGate (`fortigate_event` / `fgt_event`) to SC4S using a profile with `"sourceKind": "multi_vendor_syslog"` (or `"auto"`).
2. Queries delegate to `multiVendorSyslog.ts` and restrict strictly to operational routing daemons/categories (`BGP`/`OSPF`/`BFD`/`ISIS` on Arista, `rpd`/`bfdd` on Junos, `subtype=routing` on PAN-OS, and operational routing `logid` prefixes `01000203*` on FortiGate). Admin logins, CLI commits, and config diffs (`SYS-5-CONFIG_E`, `subtype=general`, `mgd`, `sshd`) are excluded in SPL and client-side.
3. Syslog-only rows report **Not covered** for prefix counts and for `peer_asn` unless `peer_asn` is explicitly extracted on the event.

### Stream sFlow AS-Path Context (`stream:sflow`, Opt-In)

1. Point a dedicated profile with `"sourceKind": "sflow_bgp"` at your Splunk Stream sFlow index (`sourcetype="stream:sflow"`). `sflow_bgp` is **opt-in** and is not dispatched by `"auto"`.
2. Projects only allowlisted routing context fields (`exporter_ip`, `src_ip`, `dest_ip`, `as_path`, `dest_path_as_nums`, `next_hop_address`, `bytes`, `packets`) and strictly excludes `http_url`, `src_user`, `dest_user`, and `_raw`.
3. **Context, not session health:** `stream:sflow` provides AS-path and next-hop forwarding context only. sFlow-only rows never report `OK` for BGP session health — both session state and prefix counts remain **Not covered** (`not_covered`), while AS path, next hop, and sampled bytes are surfaced in Overview and the detail drawer.

## 3. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "routing"` under a scope (for example `dc-east`). Operators with separate indexes for syslog/DME (`cisco_dc`), SNMP metrics (`netmetrics`), SNMP traps (`netops`), and Stream sFlow (`sflow`) should split into one profile per index with the matching `sourceKind` rather than running `"auto"` against every index:

```json
{
  "id": "routing-dc-east",
  "lens": "routing",
  "scope": "dc-east",
  "index": "cisco_dc",
  "observer": "sc4s-dc-east",
  "validFrom": 1700000000,
  "validUntil": 1900000000,
  "extra": {
    "sourceKind": "auto",
    "flapWarnCount": 2,
    "protocolFilter": "all"
  }
}
```

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range / Values |
| --- | --- | --- | --- |
| `sourceKind` | `"syslog" \| "dme" \| "auto" \| "sc4snmp_metrics" \| "sc4snmp_traps" \| "multi_vendor_syslog" \| "sflow_bgp" \| "gnmi_bgp" \| "prometheus_frr"` | `"auto"` | `"auto"` runs isolated syslog + DME + SC4SNMP metrics + SC4SNMP traps + multi-vendor syslog searches on the profile index (`sflow_bgp`, `gnmi_bgp`, and `prometheus_frr` are opt-in). `gnmi_bgp` and `prometheus_frr` fail closed until live readback. |
| `flapWarnCount` | integer | `2` | `[1, 1000]` — peers with `flapCount ≥ flapWarnCount` are flagged `Attention`. |
| `protocolFilter` | `"all" \| "bgp" \| "ospf" \| "bfd"` | `"all"` | Exact enum only. |

Unknown keys or out-of-range values fail closed during profile validation.

## 4. Field Grounding & Security Boundaries

- **TA & Adapter Grounding:** Syslog searches use `buildSyslogStateSearch` and `normalizeSyslogRow` (`frontend/src/protocols/shared/adapters/nxosSyslog.ts`), which strip AAA/auth categories (`AUTH`, `AUTHPRIV`, `AAA`, `DAEMON`, `VSHD`, `SEC_LOGIN`, `SSH`) and config-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CONFIG_I`, `CFGLOG_LOGGEDCMD`, etc.) both in SPL and client-side.
- **Server-side Projection:** DME queries emit `| head <maxRows + 1>` before `| eval` and `| table <allowlisted fields>`, bounding indexer work and dropping `_raw`, `password`, and all unallowlisted attributes server-side.
- **Degraded Coverage:** If any configured profile returns `blocked` or `unavailable`, 0-row runs report `Unknown` (`blocked` / `unavailable` banner) rather than `None observed`, and partial multi-source runs surface a cause-specific `Partial` banner.
- **Role Scoping (`splunk_app/splunk_adm/metadata/default.meta`):** `adm_protocol_profiles` and app objects are readable by `adm_investigate`, `adm_viewer`, `admin`, and `sc_admin`, and writable only by `admin` and `sc_admin`.

## 5. Verification Checklist

1. Confirm SC4S or DCN TA events exist in the target index:
   `index=<index> (sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog" OR sourcetype="cisco:dc:nexus9k:dme") | head 5 | table _time host sourcetype category mnemonics syslog_msg dn operSt`
2. Open **Application Atlas → Protocols → Routing Control Plane**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm:
   - Down or flapping peers sort to the top of Overview and appear in the **Adjacency transitions** swimlane timeline.
   - The **Matrix** tab renders both the **Device ↔ peer adjacencies** graph (`AdjacencyOverlay`) and **Device × peer routing state** grid (`HeatMatrix`).
   - Selecting any peer opens the detail drawer with Status chip first, copyable peer IP, VRF, ASN, state, flap count, recent mnemonics, and a bounded **Open raw events in Splunk** link.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (BGP + OSPF via Cisco DCN 2.0.10 DME)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** `78 of 78` routing sessions healthy (`Established` BGP + `Full` OSPF, `0` flaps, uncapped) across all 6 Nexus switches (`198.18.131.1..6`) using bounded `_index_earliest`/`_index_latest` DME snapshot matching (180-day `modTs` lookback + `| head 2056 | dedup`) and bloom-filtered `cisco:dc:nd:*` predicates. Matrix view renders cleanly with `0` horizontal overflow.

