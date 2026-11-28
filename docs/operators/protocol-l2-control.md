# Operator Guide: L2 Control Plane (`l2_control`)

The **L2 Control Plane** lens correlates DHCP DORA / NAK health, Spanning Tree (STP) topology changes and Root Guard blocks, LACP / port-channel member drops, duplicate ARP / DAI violations, and LLDP neighbor events per `(subsystem, device, VLAN/interface)` across a bounded UTC window.

## 1. Supported Data Sources

| Priority | Sourcetype | Collector | Coverage |
| --- | --- | --- | --- |
| Primary (Syslog) | `cisco:ios`, `cisco:aci` | **SC4S (Splunk Connect for Syslog)** | Recommended syslog collector. Parses Cisco NX-OS / IOS / ACI facility, severity, and mnemonics (`STP-*`, `LACP-*`, `ETH_PORT_CHANNEL-*`, `ARP-*`, `DHCP_SNOOPING-*`, `LLDP-*`) without needing a heavy forwarder UDP listener. |
| Multi-Vendor (Syslog) | `arista:eos`, `juniper:junos:structured` | **SC4S** (`multiVendorSyslog.ts`) | Arista EOS `MLAG`/`STP`/`LACP`/`LINEPROTO` and Juniper Junos `l2ald` L2 control events (AAA/config-change excluded). |
| Fallback (Syslog) | `cisco:dc:nexus9k:syslog`, `cisco:dc:aci:syslog` | Cisco DC Networking 2.0.10 TA (UDP/syslog input or SC4S `splunk_metadata.csv` override) | Pre-extracted `category`, `severity_id`, `mnemonics`, `interface`, `dn`, and `syslog_msg`. |
| Primary (DHCP/ARP Wire) | `stream:dhcp`, `stream:arp` | Splunk Stream (`Splunk_TA_stream` / `splunk_app_stream` 8.1.6+) | Full DHCP DORA/NAK visibility (`chaddr`, `yiaddr`, `ip_lease_time`, `opcode`, `vlan_id`) and ARP request/reply MAC conflict detection. |
| Metrics (SNMP LLDP/Bridge) | `sc4snmp` metrics (`LLDP-MIB`, `BRIDGE-MIB`) | **SC4SNMP** Smart Profiles (`\| mstats`) | Bounded `lldpRemSysName`, `lldpRemPortId`, and `dot1dBasePort` summary queries (7d window presets when metrics-only). |
| Optional (State) | `cisco:dc:nexus9k:dme` | Cisco DC Networking 2.0.10 TA NX-API DME | Port-channel (`pcAggrIf`, `pcRsMbrIfs`), STP (`stpInst`, `stpVlan`), and LLDP (`lldpAdjEp`) operational state (`operSt`, `lacp_state`, `stp_root`). |
| Opt-in TAP-free DHCP (**UNQUALIFIED**) | `infoblox:dhcp` | Infoblox App (`7473`, pending extraction) / SC4S | Opt-in via `sourceKind: "infoblox_dhcp"`. Detects NAK, `"no free leases"`, and failover peer sync via allowlisted fields. |
| Opt-in TAP-free DHCP (**UNQUALIFIED**) | `DhcpSrvLog`, `Dhcpv6SrvLog` | Windows TA (`742`, pending extraction) | Opt-in via `sourceKind: "win_dhcp"`. Detects DHCPv4 NAK/scope exhaustion and DHCPv6 `duid`/`iaaddr`/`lease_end` without user identifiers. |

## 2. Syslog Collection: SC4S Primary vs. UDP Fallback

### Recommended: SC4S (Splunk Connect for Syslog)

1. Point NX-OS (`logging server <sc4s-ip> 5`) and ACI syslog destinations to your SC4S collector over TLS or RFC5424/3164 syslog.
2. SC4S routes NX-OS / IOS switches to `sourcetype="cisco:ios"` and ACI fabrics to `sourcetype="cisco:aci"`, preserving the `%FACILITY-SEV-MNEMONIC: message` body.
3. Application Atlas extracts `category`, `severity_id`, and `mnemonics` safely via `buildSyslogStateSearch` (`nxosSyslog.ts`) while excluding AAA/auth categories (`AUTH`, `AUTHPRIV`, `AAA`, `VSHD`, `SEC_LOGIN`, `SSH`) and config-change mnemonics (`VSHD_SYSLOG_CONFIG_I`, `CFGLOG_LOGGEDCMD`, etc.).

### Fallback: Direct UDP/TCP Syslog + Cisco DC Networking TA

If SC4S is not deployed, configure a Splunk syslog input on a dedicated Heavy Forwarder with `sourcetype = cisco:dc:nexus9k:syslog` (or `cisco:dc:aci:syslog`) per the Cisco DC Networking 2.0.10 TA. Avoid terminating raw UDP syslog directly on Splunk Cloud indexers.

## 3. Enabling Splunk Stream `dhcp` & `arp` (Estimate Mode vs. Enabled)

In Splunk App for Stream 8.1.6, `streams/dhcp` and `streams/arp` ship with `enabled: true` and `statsOnly: true` (**Estimate mode**). In Estimate mode, Stream writes volume telemetry to `_internal` (`sourcetype="stream:stats"`) but does **not** index `stream:dhcp` or `stream:arp` events.

1. Confirm a capture interface (`sniffer.captures`) is attached to `streamfwd` on your tap/SPAN host or DHCP relay segment.
2. In Splunk App for Stream (**Configuration → Configure Streams → dhcp** and **arp**), switch `dhcp` (and optionally `arp`) from **Estimate** (`statsOnly: true`) to **Enabled** (`statsOnly: false`) and select your target index (for example `netflow` or `stream`).
3. Leave payload capture fields disabled. Application Atlas blocks `src_content`, `dest_content`, `option_value`, and `_raw` in both SPL construction (`| table ...`) and client-side row projection (`FORBIDDEN_SENSITIVE_FIELDS`).

### On-Demand Estimate-Mode Check

Application Atlas never runs searches on page load. When an operator clicks **Investigate** and `stream:dhcp` completes with 0 rows (or clicks **Check Stream mode** in the banner), Atlas queries `index=_internal sourcetype="stream:stats"` (parsing `senders{}.streams{}.id` and `senders{}.streams{}.stats_only` for `dhcp` and `arp`) and reports whether either stream is still in Estimate mode.

## 4. Profile Configuration (`adm_protocol_profiles`)

Create one or more profiles for `lens: "l2_control"` under a scope (for example `prod:dc1`):

```json
{
  "id": "l2-dc1-auto",
  "lens": "l2_control",
  "scope": "prod:dc1",
  "index": "cisco_dc",
  "label": "L2 Control Plane (DC1)",
  "extra": {
    "sourceKind": "auto",
    "dhcpNakWarnCount": 1,
    "stpTcnWarnCount": 1,
    "lacpDropWarnCount": 1
  }
}
```

Or split Stream DHCP (`"sourceKind": "stream_dhcp"` on index `netflow`) and NX-OS Syslog (`"sourceKind": "syslog"` on index `cisco_dc`) into separate profiles under the same `scope`.

### Validated `extra` Keys (Fail-Closed)

| Key | Type | Default | Allowed Range |
| --- | --- | --- | --- |
| `sourceKind` | `"stream_dhcp" \| "syslog" \| "dme" \| "auto" \| "sc4snmp_metrics" \| "multi_vendor_syslog" \| "infoblox_dhcp" \| "win_dhcp"` | `"auto"` | Exact enum only |
| `dhcpNakWarnCount` | integer | `1` | `[1, 1000]` |
| `stpTcnWarnCount` | integer | `1` | `[1, 1000]` |
| `lacpDropWarnCount` | integer | `1` | `[1, 1000]` |

Note: `"auto"` runs `stream_dhcp`, `syslog`, `dme`, `sc4snmp_metrics`, and `multi_vendor_syslog`. `"infoblox_dhcp"` and `"win_dhcp"` are strictly **opt-in** via `sourceKind` so unqualified TAs are never searched automatically on Cisco indexes.

Unknown keys or out-of-bounds values fail closed at profile validation time.

## 5. SC4SNMP LLDP/BRIDGE Smart Profiles, Multi-Vendor L2, and TAP-Free DHCP

### SC4SNMP LLDP-MIB / BRIDGE-MIB Smart Profiles (`sourceKind: "sc4snmp_metrics"`)

1. Enable SC4SNMP polling profiles for `LLDP-MIB` (`lldpRemSysName`, `lldpRemPortId`) and `BRIDGE-MIB` (`dot1dBasePort`) targeting your metrics index (for example `netmetrics`).
2. Configure a `l2_control` profile with `"sourceKind": "sc4snmp_metrics"`. When all active profiles for a scope use `sc4snmp_metrics`, the UI unlocks 24h / 7d metrics window presets.
3. LLDP neighbor presence is informational; if BRIDGE-MIB STP root/port state is not polled, the **STP** subsystem renders honestly as **Not covered** (never a synthetic root bridge).

### SC4S Arista EOS & Juniper Junos L2 (`sourceKind: "multi_vendor_syslog"`)

- **Arista EOS (`arista:eos`)**: MLAG (`MLAG`), STP (`STP`, `MSTP`, `SPANTREE`), and LACP (`LACP`) operational events are classified into `LACP` / `STP` while `CONFIG_*`, AAA, and CLI audit categories are excluded both in SPL and client-side.
- **Juniper Junos (`juniper:junos:structured`)**: `l2ald` operational events are mapped into `STP`, `LACP`, `LLDP`, `ARP`, or `DHCP` while excluding management/config logs.

### TAP-Free DHCP Health vs. Splunk Stream Tap

| Approach | Collector | Strengths | Tradeoffs |
| --- | --- | --- | --- |
| **Wire TAP / SPAN** | Splunk Stream (`stream:dhcp`) | Full DORA + NAK + `yiaddr` + `ip_lease_time` visibility without touching DHCP server logging. | Requires packet capture / SPAN feed and disabling Estimate mode (`statsOnly: false`). |
| **TAP-free Server Logs (UNQUALIFIED)** | Infoblox (`7473` / SC4S `infoblox:dhcp`) or Windows DHCP (`742` `DhcpSrvLog` / `Dhcpv6SrvLog`) | Works directly from DHCP server logs (pool exhaustion `"no free leases"`, failover peer sync, Windows scope exhaustion, DHCPv6 `duid`/`iaaddr`) with no network tap. | Splunkbase `7473` and `742` are `pending_authenticated_download` (UNQUALIFIED); opt-in only via `sourceKind`, and missing lease counters report **Not covered** instead of `0`. |

## 6. Field Grounding & Security Boundaries

- **TA sources:** `research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/{dhcp,arp}` and `research/extracted/cisco-dc-networking_2010/cisco_dc_networking_app_for_splunk/default/{inputs.conf,props.conf}`.
- **Unqualified TAs:** Splunkbase `7473` (Infoblox App for Splunk) and `742` (Splunk Add-on for Microsoft Windows) are marked `pending_authenticated_download` in `research/package-manifest.json`; Atlas projects only pre-allowlisted fields and never invents pool-percent or Windows Event XML fields, and never selects user identifiers (`src_user`, `dest_user`, `login`, `user`, `user_name`).
- **Server-side projection:** Stream, DME, Infoblox, Windows DHCP, and multi-vendor syslog searches emit `| head <maxRows + 1>` before `| table <allowlisted fields>`, capping rows at the indexers and dropping `_raw` before results cross the wire.

## 7. Verification Checklist

1. Verify L2 events are landing in the configured indexes:
   - `index=<index> sourcetype="stream:dhcp" | head 5 | table _time host chaddr opcode yiaddr ip_lease_time vlan_id`
   - `index=<index> (sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog") | head 5 | table _time host sourcetype category mnemonics syslog_msg`
2. Open **Application Atlas → Protocols → L2 Control Plane**, select the configured scope and UTC window, and click **Investigate**.
3. Confirm:
   - DHCP NAKs, STP RootGuard/TCN, LACP member drops, duplicate ARP, and DHCP snooping alerts sort first in Overview and render in the Swimlane timeline.
   - Switching to **Matrix** displays **Device × Subsystem** (`DHCP`, `STP`, `LACP`, `ARP`, `LLDP`), showing **Not covered** for uncollected subsystems and **None observed** (or **Unknown** when capped) for empty pairs.
   - Selecting any row opens the Detail drawer with Status chip first, DHCP/LACP/STP details, recent mnemonics, Exceptions, and a bounded **Open raw events in Splunk** link.

## PseudoCo Live Validation

- **Verdict:** **Live verified** (STP + LACP + LLDP via Cisco DCN 2.0.10 DME)
- **Observed (as `se_demo_readonly`, scope `pseudoco-dc1`):** `176 of 176` L2 entities steady (`0` STP TCNs, `0` LACP drops, `0` LLDP alerts, uncapped; DHCP truthfully marked **Not covered**) across all 6 Nexus switches (`stpInst`, `stpVlan`, `pcAggrIf`, `pcRsMbrIfs`, `lldpAdjEp`) via bounded `_index_earliest`/`_index_latest` DME snapshot matching and server-side `| head 2056 | dedup`.

