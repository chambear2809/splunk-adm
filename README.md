# Application Atlas

**Network-first application dependency mapping for Splunk:** see which systems talk, over which path, and what breaks when a device fails, built from Cisco, VMware and Kubernetes data you already collect.

> The feature screenshots use synthetic data. See [Verified on a live lab](#verified-on-a-live-lab) for real data.

## What you can do

**1. Trace a packet from source to destination.** Hop by hop across VMware VDS, UCS fabric interconnects, ACI leaves and spines, with each hop marked observed or inferred.

![Explore trace win-client-01 to orders-db-01: VM, VDS vmm-shop, leaf-103, inferred spine-201, inferred leaf-102, inferred VDS, VM, with the VDS hop details open](docs/screenshots/readme/01-trace.png)

**2. See everything through a device.** Every conversation crossing a leaf, host or switch, with In/Out interfaces and inferred leaf egress.

![Device page for esx-03: 1 flow, 2 peers, 0 blocked, conversation table with In ifIndex 18 and Out ifIndex 14](docs/screenshots/readme/02-device.png)

**3. Find what an application depends on.** A decluttered map: bundled lines per card pair, inferred links dashed, blocked conversations in red.

![Application map for frontend with sources, entry points, services and dependencies; one red blocked line to orders-db-01](docs/screenshots/readme/03-app-map.png)

**4. Troubleshoot a blocked flow.** Pinpoint where it was dropped and why: ACI contract (ACL log, live-validated), Secure Firewall (FTD eStreamer, live-validated), or Kubernetes policy (Hubble drop; controlled lab test).

![Map with trace strip showing leaf-103 Blocked tcp/5432 by ACI contract, and hop details](docs/screenshots/readme/04-blocked.png)

**5. Know the blast radius.** Redundancy-aware impact: **Outage** for single-homed paths, **Degraded** when a vPC peer or replica takes over. Combine elements for what-if.

![Impact for leaf-101: 2 outage, 4 apps degraded, 1 unverified, traffic shifting to leaf-102](docs/screenshots/readme/05-impact.png)

**6. Work at scale.** Exact totals from 15 min to 7 days via 5-minute summaries; maps up to 4,000 nodes / 10,000 edges with ranked top-N; devices grouped by kind.

![Map Devices tab grouped into Leaf and Kubernetes node sections with conversation, peer, byte and blocked counts](docs/screenshots/readme/06-devices.png)

See [browser performance and scale](docs/BROWSER_PERFORMANCE.md) for measured timings.

**7. Investigate IPv4 multicast.** Open **Multicast**, select a routing scope and time window, and see every group observed there. **Overview** lists each group's senders, receiver interest and flow evidence, with flags for evidence gaps such as interest with no sender seen. **Compare with previous window** marks groups that are new since the previous window.

![Multicast Overview listing groups 239.1.2.4 and 239.1.2.3, with 239.1.2.4 flagged Interest, no sender seen](docs/screenshots/readme/12-multicast-overview.png)

**Matrix** shows the same results as a grid of groups by IGMP segment and NetFlow exporter.

![Multicast Matrix with a VLAN 110 IGMP column and a NetFlow exporter column showing receiver interest and sender traffic per group](docs/screenshots/readme/13-multicast-matrix.png)

Select a group to see which senders were observed, which segments reported IGMP interest, an IGMP timeline, and where forwarding visibility ends. Select an observation to inspect its source, capture point, and limits.

![Multicast group detail for 239.1.2.3 with an observed sender, IGMPv2 and IGMPv3 receiver interest on VLAN 110, an explicit forwarding coverage gap, and the IGMP timeline](docs/screenshots/readme/08-multicast-igmp.png)

**Follow the forwarding tree.** This sanitized replay preserves the shape of a verified NX-OS VXLAN underlay tree. Atlas shows four device-supported links across two spine paths and marks both leaf `nve1` next hops as unresolved. The snapshot shows forwarding state at one point in time. Packet delivery and receiver membership require separate evidence.

![Atlas multicast tree with four supported links from leaf-a through spine-a and spine-b to leaf-b and leaf-c, whose nve1 next hops are both unresolved](docs/screenshots/readme/11-multicast-forwarding-tree.png)

The setup screen appears when no multicast profiles are active. See the [Multicast operator guide](docs/operators/multicast.md) for capture placement, source verification, and enablement.

![Multicast setup state prompting an administrator to configure verified Stream IGMP or NetFlow profiles](docs/screenshots/readme/09-multicast-setup.png)

**8. Analyze network and application protocols.** Open **Protocols** for a unified hub linking standalone **Multicast / IGMP** alongside 21 scoped, on-demand protocol workbenches (**TCP Health & TLS**, **DNS Operations**, **Routing Control Plane**, **L2 Control Plane**, **Interface & Link Health**, **QoS/DSCP & ICMP**, **Enterprise L7**, **Blocked Traffic & Drops**, **Endpoint Mobility & ARP**, **HTTP & DB Transactions**, **State-Change Timeline**, **Management-Plane Hygiene**, **Load Balancer Pool Health**, **WAN Tunnels**, **Fabric Congestion**, **Optics Hardware**, **Network Access**, **Remote / SASE**, **Wireless RF**, **EVPN Overlay**, and **AI Fabric & RDMA**) plus an on-demand **Traffic & IP mix** strip. Zero searches run on page load, and every lens enforces strict field allowlists (never projecting `_raw`, SQL query text, cookies, SNMP communities, or credentials). Opt-in OTel `cisco_os` / `gnmi` / CoreDNS / `k8s_events` / GPU RDMA / UFM sourceKinds stay fail-closed **Not covered** until live readback.

![Protocols hub showing Traffic & IP mix summary, standalone Multicast/IGMP, and 21 protocol analysis lenses](docs/screenshots/readme/14-protocols-hub.png)

Every lens provides a URL-synced SPL filter bar (`Source IP`, `Dest IP`, `Port`, `A↔B` bidirectional toggle, `Device` / `Interface` / `VNI`), instant client-side table search, selectable UTC window presets (`15m`, `30m`, `60m`, plus `24h` and `7d` on `mstats`-backed metrics lenses), and one-click **Focus flow** / **Focus** pivots from the detail drawer so operators can isolate a single conversation below row caps.

![TCP Health & TLS lens showing flow filter bar, Server/Client RTT p95, retransmits, resets, TLS certificate posture, and RTT p50/p95 bars](docs/screenshots/readme/15-protocols-tcp-tls.png)

Switch any lens to **Matrix** to pivot across `Client × Server`, `Device × Peer`, or `Device × Interface` grids (with peer adjacency overlays on **Routing Control Plane**), marking unobserved cells as **None observed** when complete and **Unknown** when capped. See [Protocol analysis workbenches](docs/operators/README.md#protocol-analysis-workbenches) for per-lens operator guides.

![Routing Control Plane Matrix view showing device-to-peer adjacency graph and BGP Established/Down grid](docs/screenshots/readme/16-protocols-routing-matrix.png)

The expanded workbenches cover streaming overlay telemetry (**EVPN Overlay**), optical DOM & chassis hardware (**Optics & Hardware** via SC4SNMP / Meraki / Catalyst), lossless fabric pressure (**Fabric Congestion & PFC/ECN**), and multi-vendor WAN SLA (**WAN Tunnels & SLA**), alongside **802.1X / NAC Access**, **Remote Access & SASE**, and **Wireless RF Health**:

![EVPN Overlay lens showing NVE tunnel peers down, VNI-VRF bindings, peak EVPN route scale, and overlay timeline](docs/screenshots/readme/17-protocols-evpn-overlay.png)

![Optics & Hardware lens showing degraded optical Rx power in dBm, PSU fault, honest Not covered KPIs, and DOM timeline](docs/screenshots/readme/18-protocols-optics-hardware.png)

![Fabric Congestion & PFC/ECN lens showing Nexus Dashboard ECN/PFC/congestionScore signals and single-sample counter honesty](docs/screenshots/readme/19-protocols-fabric-congestion.png)

![WAN Tunnels & SLA lens showing Meraki and Catalyst SD-WAN loss and latency breaches with honest Not covered jitter and flap indicators](docs/screenshots/readme/20-protocols-wan-tunnels.png)

## Verified on a live lab

Application Atlas has been validated across two live Cisco/Splunk lab environments in November 2026, alongside synthetic Splunk Enterprise 10.6.0.5 lab qualification (standalone, V2 cutover, and bounded three-member SHC).

### 1. ACI + Splunk Cloud 10.6 lab (November 4, 2026)

Splunk Cloud 10.6 + Cisco ACI 6.1 + vSphere VDS + UCS fabric interconnects + Kubernetes.

![Live trace microk8s to Atlas-Test: VM, VDS nyc-vmm, inferred 2 FIs, 2 leaves, inferred 2 FIs, VDS, VM](docs/screenshots/readme/07-live-trace.png)

- **Verified live (28 distinct links / 31 browser checks):** VM-to-VM traces across VDS, inferred UCS FIs, and observed vPC leaves; L3Out trace; ACI contract deny and rollback (`acllog`); vPC member failover narrowing to the surviving leaf; Kubernetes pod reschedule across nodes; leaf and ESXi Device pages; redundancy-aware Impact (leaf, FI, host, dual-leaf, and vPC what-if); 15m and 24h summary-backed application maps; collector-outage gap detection; and same-host L2 vs. routed hairpin paths.
- Records: [Live lab click-through scenarios](docs/demos/LIVE_LAB_SCENARIOS.md) · [Live change scenarios and findings](docs/operators/LIVE_SCENARIOS.md).

### 2. NX-OS Smart Switch + Secure Firewall + Kubernetes lab (Splunk Enterprise 10.6.1.1, November 20–27, 2026)

Splunk Enterprise 10.6.1.1 (with Enterprise Security 8.8.0) + Cisco Nexus 9300 Smart Switches (NX-OS 10.6, onboard DPUs / Hypershield, Cisco DC Networking TA 2.0.10, Stream NetFlow & scoped wire capture) + Cisco Secure Firewall (FMC/FTD eStreamer) + VMware vSphere + Kubernetes (Cilium/Hubble & MicroK8s with OTel traces) + SC4S 3.49.0.

| Area | What was verified live | Explicit boundary / not yet live-verified |
| --- | --- | --- |
| **Nexus Smart Switches & DPU path evidence** | Live NX-OS 10.6 telemetry on Cisco Nexus 9300 Smart Switches (Stream NetFlow, DCN 2.0.10 DME link/routing/L2/faults, SC4S syslog, LLDP, VXLAN underlay multicast replay) plus bounded DPU service-interface path captures (`SYN returned` on `SEth`) rendered in Trace. | Continuous Hypershield DPU IPFIX and enforcement-verdict syslog ingestion remain to be qualified ([Smart Switch & Hypershield research](docs/research/hyperfabric-capabilities.md)). |
| **Protocol workbenches (11 lenses)** | Read-only viewer verification of **TCP Health & TLS** (`stream:tcp` RTT/resets/TLS cert expiry + `stream:netflow` fallback), **DNS Operations** (`stream:dns`), **Routing Control Plane** (78/78 BGP + OSPF sessions via DCN DME), **L2 Control Plane** (176/176 STP/LACP/LLDP entities via DCN DME), **Interface & Link Health** (link state + RMON counters across 6 Nexus switches), **QoS/DSCP & ICMP**, **Blocked Traffic & Drops** (FTD eStreamer), **Endpoint Mobility & ARP** (ND endpoints + `stream:arp`), **HTTP & DB Transactions** (live `otel:traces` HTTP + MySQL with zero SQL text projected), **State-Change Timeline** (NX-OS DME `faultInst` + SC4S `cisco:ios` & syslog), and **Management-Plane Hygiene**. | **Enterprise L7**, **Load Balancer Pool Health**, the 7 newer expansion lenses (**WAN Tunnels**, **Fabric Congestion**, **Optics Hardware**, **Network Access**, **Remote / SASE**, **Wireless RF**, **EVPN Overlay**), and opt-in OTel `cisco_os` / `gnmi` / `k8s_events` / `coredns` / `clock_sync` feeds are lab/synthetic-verified only and stay fail-closed **Not covered** until live readback. |
| **Multicast & LLDP sources** | Indexed Stream 8.1.7 IGMPv2/v3 + IPFIX cohort matching exact wire packet/byte counts; NX-OS VXLAN underlay `(S,G)` forwarding-tree replay (4 supported links, 2 unresolved `nve1` boundaries); NX-API DME `lldpAdjEp` vs. gNMI (`gnmic → OTLP → Splunk OTel`) parity across 33 neighbors. | Point-in-time cohort replay and collection spikes; continuous multicast forwarding collection and unequal IGMPv3 source-list layouts remain to be qualified per deployment. |
| **Multi-tier path, firewall & Kubernetes** | Controlled FTD allow / block / restore with native eStreamer PAT attribution; continuous Hubble relay forwarder & controlled `POLICY_DENIED` verdict; traced MicroK8s / Sock Shop service calls (`otel:traces`); Nexus spine/leaf/CDP flow correlation. | Bounded scenario evidence with explicit hop gaps retained where telemetry is absent; full continuous end-to-end automated correlation remains open. |
| **Platform, RBAC & settings** | Live stack upgrade (`9.4.3 → 10.2.9 + ES 8.8 → 10.6.1.1`), bounded read-only UI rendering, `adm_viewer` / `adm_investigate` capability denials, and atomic single-namespace settings compare-and-swap (`200`/`409`). | All 24 Atlas scheduled jobs remained disabled; full installed qualification on 10.6.1.1 (writes, Web/CSRF, Cases, Baselines, recovery) remains pending. |

- Records: [Validation run status](docs/validation/RUN_STATUS.md) · [Troubleshooting lab ledger](docs/validation/TROUBLESHOOTING_LAB_LEDGER.md) · [Qualification coverage matrix](docs/validation/COVERAGE.md) · [Multicast source qualification](docs/multicast-source-qualification.md) · [LLDP source qualification](docs/lldp-source-qualification.md) · [Per-lens validation notes](docs/operators/README.md#protocol-analysis-workbenches).

### Cisco Validated Agent Dependency Mapping (December 8, 2026)

![Deployed Atlas Agent dependencies view for the NetClaw lookup](docs/screenshots/readme/21-netclaw-agent-map.png)

![Deployed Atlas Network Trace showing the session-verified reply, return flow and ACI observation](docs/screenshots/readme/21-netclaw-aci-validation.png)

At 23:08:00 Eastern (December 9, 04:08:00 UTC), BridgeIT's `gpt-5-nano` selected the registered `aci_query_class` tool in the regular NetClaw pod on MicroK8s. The tool used a managed read-only APIC account and received **HTTP 200 in 109 ms**. The pod used managed egress with zero temporary NetClaw firewall rules. Replay trace `774797da2183b5ea876f757f29f0c0de` in **Map → Agent dependencies**.

| Evidence | What the validation confirmed |
| --- | --- |
| Pod ownership | Splunk Cloud indexed snapshot `2163698f-35c2-403c-ae98-1d4daeb25561`. All 68 owner records matched the manifest checksum. The NetClaw pod UID and IP were bound for 04:07:55–04:08:27 UTC, covering the APIC client span. |
| Node egress | A TCP header capture matched the handshake on the pod interface and the node uplink before and after source NAT. The translated connection retained source port 34632 and reached APIC on TCP 443. |
| vSphere and ACI | VDS IPFIX recorded both directions of the translated connection. ACI NetFlow recorded its outbound direction on **leaf101, ingress VLAN 341**, input ifIndex 369098753. APIC inventory independently identified that exporter. The lookup returned the inventory entry for leaf102. The same session recorded NetClaw’s final reply to the user as `nyc-aci-fabric-01-leaf102`. On the return flow, the VDS saw APIC TCP 443 → node TCP 34632. The ACI leaf observation covers the request direction only. |
| Atlas Network map | The qualified application graph returned the NetClaw node. The standalone **Network → Trace** view rendered bounded capture `cv-netclaw-774797da2183b5ea876f757f29f0c0de-reply` with the session-verified final answer in its capture notes in routing scope `CV`. The node, VDS and leaf each have an independent observation. Atlas reported **3 observed hops from 3 sources** and **Partial · 2 gaps**. Spine traversal is unresolved. |

The earlier `Qualified identity evidence is incomplete` error occurred while the publisher lacked a fresh ownership snapshot. Repairing publisher access to the Splunk clock, ingest endpoint and Kubernetes API restored publication. The NetClaw namespace is included in the Cloud identity profile, and the tool spans carry the matching `CV` environment. A later clock check retried successfully and the publisher resumed emitting snapshots. Ownership coverage is finite and can have gaps between intervals. Splunk Web also displayed a generic dashboard JavaScript warning during replay. The service graph and standalone trace were verified separately. This run qualifies one connection. Continuous physical-path coverage and production load and recovery tests remain open. [Agent validation history](docs/validation/AGENT_OBSERVABILITY.md) · [Network path evidence contract](docs/operators/live-path-evidence.md).

## Data sources

Splunk is required; add sources for the questions you need answered. Full matrix, versions and indexes: [operator guides](docs/operators/README.md).

| Source | What it adds |
| --- | --- |
| [Splunk Enterprise 10.6.0.5 / Cloud](docs/operators/splunk-platform.md) ([support matrix](docs/operators/SUPPORT_MATRIX.md)) | Search, summaries, correlation and the Atlas UI |
| [Splunk Stream NetFlow/IPFIX & wire capture](docs/operators/network-stream.md) | Observed conversations, ACI leaf/port "Seen", plus optional wire TCP RTT/TLS (`stream:tcp`), DNS, ICMP, ARP, and HTTP |
| [Stream IPFIX from VMware VDS](docs/operators/network-stream.md#vmware-vds-ipfix) | VDS hop observations on traces and Device pages |
| [Cisco ACI / APIC classes](docs/operators/aci-network.md) | Endpoints, EPG/BD, fabric links, contracts, ACL-log drops, vPC, L3Out |
| [ACI VMM / adjacency classes](docs/operators/ACI_VMM_ADJACENCY_CLASSES.md) | ESXi hosts, VDS ports, host uplinks, UCS FI hop (via LLDP) |
| [Splunk Add-on for VMware](docs/operators/INTERSIGHT_VMWARE_LAB_SETUP.md) | VDS port and host uplink (vmnic) names |
| SC4S / SC4SNMP | HEC-backed switch/firewall syslog (`cisco:ios`, `cisco:aci`) and IF-MIB interface names for NetFlow ifIndex values |
| [Cisco Intersight](docs/operators/INTERSIGHT_VMWARE_LAB_SETUP.md) | Not read yet; FI hop currently comes from APIC LLDP |
| [Nexus Dashboard / NX-OS & Smart Switches](docs/operators/aci-network.md#nexus-dashboard-inputs) | Fabric flows, endpoint history, device and interface context, and Nexus 9300 Smart Switch telemetry (DPU IPFIX & Hypershield enforcement feed in [Smart Switch research](docs/research/hyperfabric-capabilities.md)) |
| [Kubernetes + Splunk OTel Collector](docs/operators/kubernetes-platform.md) | Pod, Service and node identity history; service calls |
| [Cilium / Hubble](docs/operators/cilium-isovalent.md) | Pod flows, Service-to-backend handoff, policy drops |
| [Cisco FMC / FTD](docs/operators/firewall-security.md) | Firewall observations and NAT |
| Optional | [AppDynamics](docs/operators/appdynamics-evidence.md), [ThousandEyes](docs/operators/thousandeyes.md), [Catalyst Center / Meraki](docs/operators/cisco-enterprise-networking.md), [DNS](docs/operators/dns-evidence.md), [Observability Cloud](docs/operators/o11y-health.md) |

Observed traffic and inferred topology are always labeled separately; missing data stays unresolved.

## Get started

**Demo locally** (Node 22.13+ within 22.x, 24.x or 26+; no Splunk needed):

```sh
git clone --recurse-submodules https://github.com/chambear2809/splunk-adm.git
cd splunk-adm
npm ci --registry=https://registry.npmjs.org --ignore-scripts
npm run dev
```

Presenter scripts: [networking SE](docs/demos/NETWORKING_SE.md) · [Splunk SE](docs/demos/SPLUNK_SE.md) · [presenter guide](docs/demos/README.md).

**Use your data:** follow the [Splunk setup guide](docs/operators/splunk-setup-guide.md). Pinned setup automation for Claude Code, Cursor and Codex lives in `vendor/splunk-cisco-skills` ([instructions](AGENTS.md#operator-setup-skills)).

**Develop and package:** `npm run lint`, `npm test`, `npm run package` (output in `dist/`). See [build and lab requirements](docs/PILOT.md) and [CI](docs/CI.md).

## Project status

| Area | Status |
| --- | --- |
| Splunk Enterprise 10.6.0.5 | Lab-qualified with synthetic data (standalone, V2 migration, bounded SHC) |
| Splunk Enterprise 10.6.1.1 | Live validation lab (read-only views, 11 protocol lenses, multicast/LLDP spikes, bounded settings CAS, 2026-11); full installed qualification pending |
| Splunk Cloud 10.6 | Live lab validation of read-only views (2026-11); Setup writes, Cases, Baselines and recovery refuse Cloud |
| Production capacity, customer pilots, Splunk Cloud app vetting | Not yet qualified |

Details: [support matrix by feature and platform](docs/operators/SUPPORT_MATRIX.md) · [qualification evidence and limits](docs/ATLAS_FINAL_QUALIFICATION.md) · [optional integrations](docs/OPTIONAL_INTEGRATIONS_QUALIFICATION.md).

**Upgrading?** Atlas now restricts app and derived-lookup read access to the `adm_viewer` role. Existing non-admin users lose access until an administrator grants it; see [Upgrades](docs/UPGRADES.md#action-required-atlas-viewer-role).

## Links

[Data layer](docs/DATA_LAYER.md) · [Deployment health](docs/DEPLOYMENT_HEALTH.md) · [Upgrades](docs/UPGRADES.md) · [Backup/restore](docs/BACKUP_RESTORE.md) · [Recovery](docs/RECOVERY.md) · [Contributing](AGENTS.md) · [Security](docs/SECURITY.md)

Licensed under [Apache 2.0](LICENSE); see [NOTICE](NOTICE).
