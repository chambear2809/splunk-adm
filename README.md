# Application Atlas

Application Atlas maps application dependencies in Splunk. Follow a connection from a workload into the network, find the device that blocked it, or estimate which applications would lose service if a switch failed. Each trace identifies what telemetry observed, what topology suggests and where visibility ends.

[Feature walkthrough](#what-you-can-do) · [AppDynamics](#map-appdynamics-applications) · [Original scenario collection](https://github.com/chambear2809/splunk-adm/blob/c74ca37b68db3f8aac9ba26154a002e9d7817ef6/README.md#what-you-can-do) · [Run the local demo](#get-started) · [Connect your Splunk data](docs/operators/splunk-setup-guide.md) · [Check supported platforms and features](docs/operators/SUPPORT_MATRIX.md)

## What you can do

The application, device and protocol examples below use demo data unless labeled as live or replayed.

### 1. Map an application

Follow the frontend through checkout and payment to the database. The red connection identifies a blocked dependency worth investigating.

![Application map for frontend with sources, entry points, services and dependencies; one red blocked line to orders-db-01](docs/screenshots/readme/03-app-map.png)

### 2. Trace a connection

Follow a client across its virtual switch and into the fabric. Each hop shows whether Atlas observed traffic there or inferred the path from topology.

![Explore trace win-client-01 to orders-db-01: VM, VDS vmm-shop, leaf-103, inferred spine-201, inferred leaf-102, inferred VDS, VM, with the VDS hop details open](docs/screenshots/readme/01-trace.png)

### 3. Inspect a device

On ESXi host esx-03, the conversation table shows the two peers and the input and output interfaces for their flow.

![Device page for esx-03: 1 flow, 2 peers, 0 blocked, conversation table with In ifIndex 18 and Out ifIndex 14](docs/screenshots/readme/02-device.png)

### 4. Where did the database connection fail?

In this synthetic demo, the application map highlights the blocked connection from `win-client-01` to `orders-db-01`. Selecting the red hop reveals the cause: an ACI contract on **leaf-103** dropped TCP traffic to port **5432**. The detail panel names the ACI ACL log as the evidence.

![Red database connection on the application map with leaf-103 selected and its ACI contract drop visible](docs/screenshots/readme/04-blocked.png)

### 5. What happens if a leaf switch goes down?

Before taking **leaf-101** offline, an operator can model the impact. In this demo, Atlas predicts two application outages and four degraded applications. The table shows why: payment has a single path, while orders can use **leaf-102**. One application has insufficient evidence for a prediction.

![Leaf-101 failure simulation showing application outages, degraded services and alternate paths](docs/screenshots/readme/05-impact.png)

### 6. Find devices carrying application traffic

Compare leaves and Kubernetes nodes by peers, traffic volume and blocked conversations, then open a device to inspect its flows.

![Map Devices tab grouped into Leaf and Kubernetes node sections with conversation, peer, byte and blocked counts](docs/screenshots/readme/06-devices.png)

### 7. Diagnose multicast delivery

Group 239.1.2.4 has receiver interest but no observed sender. Start there when a receiver joins a group and receives no traffic.

![Multicast Overview listing groups 239.1.2.4 and 239.1.2.3, with 239.1.2.4 flagged Interest, no sender seen](docs/screenshots/readme/12-multicast-overview.png)

**Follow multicast forwarding.** This sanitized NX-OS replay shows four supported links across two spines. The leaf tunnel next hops remain unresolved.

![Atlas multicast tree with four supported links from leaf-a through spine-a and spine-b to leaf-b and leaf-c, whose nve1 next hops are both unresolved](docs/screenshots/readme/11-multicast-forwarding-tree.png)

### 8. Investigate protocol health

Compare the affected peers, interfaces or tunnels over the same time window. Expand a workbench below to see the finding in context. [Protocol guides](docs/operators/README.md#protocol-analysis-workbenches)

<details>
<summary>TCP and TLS</summary>

Compare client and server round-trip times alongside resets and certificate expiry.

![TCP Health & TLS lens showing flow filter bar, Server/Client RTT p95, retransmits, resets, TLS certificate posture, and RTT p50/p95 bars](docs/screenshots/readme/15-protocols-tcp-tls.png)

</details>

<details>
<summary>Routing control plane</summary>

Find the down BGP adjacency in the peer matrix and identify which sessions remain established.

![Routing Control Plane Matrix view showing device-to-peer adjacency graph and BGP Established/Down grid](docs/screenshots/readme/16-protocols-routing-matrix.png)

</details>

<details>
<summary>EVPN overlay</summary>

Identify down tunnel peers and inspect the VNI and VRF bindings for the affected overlay.

![EVPN Overlay lens showing NVE tunnel peers down, VNI-VRF bindings, peak EVPN route scale, and overlay timeline](docs/screenshots/readme/17-protocols-evpn-overlay.png)

</details>

<details>
<summary>Optics and hardware</summary>

Locate the degraded receive-power reading and the device reporting a power supply fault.

![Optics & Hardware lens showing degraded optical Rx power in dBm, PSU fault, honest Not covered KPIs, and DOM timeline](docs/screenshots/readme/18-protocols-optics-hardware.png)

</details>

<details>
<summary>Fabric congestion</summary>

Inspect which interfaces reported congestion and where additional counter samples are needed.

![Fabric Congestion & PFC/ECN lens showing Nexus Dashboard ECN/PFC/congestionScore signals and single-sample counter honesty](docs/screenshots/readme/19-protocols-fabric-congestion.png)

</details>

<details>
<summary>WAN tunnel performance</summary>

Find the tunnel breaching its loss or latency target before investigating the affected site.

![WAN Tunnels & SLA lens showing Meraki and Catalyst SD-WAN loss and latency breaches with honest Not covered jitter and flap indicators](docs/screenshots/readme/20-protocols-wan-tunnels.png)

</details>

<details>
<summary>Interface health · live Cisco Validated</summary>

Compare Ethernet1/22 across devices. The leaves report up while the same port number on the spines reports down.

![Live Atlas interface health showing Ethernet1/22 on both leaves and both spines](docs/screenshots/readme/23-cv-aci-interface-health.png)

</details>

<details>
<summary>Endpoint mobility · live Cisco Validated</summary>

Check whether address movement could explain an interruption. This window shows 12 steady endpoints.

![Live Atlas Endpoint Mobility results for the validated fabric](docs/screenshots/readme/23-cv-endpoint-mobility.png)

</details>

### 9. What did the agent call, and did it get a reply?

<a id="cisco-validated-agent-dependency-mapping-december-8-2026"></a>

In the live Cisco Validated environment, the NetClaw dependency map connects the agent to its runtime pod, the BridgeIT model and the read-only ACI tool. Selecting `aci_query_class` shows the APIC endpoint it contacted.

![NetClaw linked to its pod, BridgeIT model and selected ACI tool, with the APIC HTTPS endpoint shown](docs/screenshots/readme/21-netclaw-agent-map.png)

**Which service handled model access?** The live application map shows NetClaw calling its BridgeIT OAuth proxy.

![Live Atlas Network map with the NetClaw entry service connected to its BridgeIT proxy](docs/screenshots/readme/22-netclaw-runtime.png)

A subsequent lookup shows the outcome. The tool span records **HTTP 200 in 111 ms**. Hubble independently recorded **five forwarded request records and three reply records** for the same pod socket on `appd-k8-1`. [Agent validation history](docs/validation/AGENT_OBSERVABILITY.md) · [Full Cisco Validated walkthrough](https://github.com/chambear2809/splunk-adm/blob/c74ca37b68db3f8aac9ba26154a002e9d7817ef6/README.md#cisco-validated-agent-dependency-mapping-december-8-2026)

![Live tool waterfall showing HTTP 200 and the matching Hubble request and reply on pod port 47276](docs/screenshots/readme/22-netclaw-automatic.png)

<a id="which-esxi-uplink-carried-the-apic-reply"></a>
<a id="automatic-netclaw-nat-correlation-on-the-network-map"></a>

**What can Atlas confirm without an extra collector?** On December 14, Cisco Validated recorded the BridgeIT selection and ACI tool call. The Network map showed **five forward and three reverse Hubble records**. NAT collection is disabled. Nine NetFlow records showed the node-side connection, but Atlas cannot prove the translation from the pod socket. [Validation details](docs/validation/AGENT_OBSERVABILITY.md#december-14-2026--cisco-validated-without-nat-collection)

**Earlier pilot with NAT collection.** In a separate run, ESXi recorded the reply on VDS port 7 (**vmnic7**) and ACI leaf102 recorded the outbound socket on VLAN 341. This pilot used a **custom Linux conntrack collector** to establish the pod-to-node NAT translation. Atlas marked the exporter associations **inferred** because their timestamps required a clock allowance. The outbound ESXi uplink and selected spine remain unresolved. [Replay this connection in Splunk Cloud](https://prd-shw-328c3dced6b93f.splunkcloud.com/en-US/app/splunk_adm/map?trace_src=10.245.2.194&trace_dst=10.110.7.110&trace_scope=CV&earliest=1796834223&latest=1796834250)

![Live Atlas Network trace for NetClaw showing the pod request and reply, source NAT, ESXi reply ports and ACI leaf102](docs/screenshots/readme/24-netclaw-automatic-nat.png)

### Map AppDynamics applications

In **Map**, open **AppDynamics**, choose a Controller application, and select **Open on Map**. Switch applications from the selector while keeping the APM time window. Pan and zoom the topology canvas, then select a tier, node, or backend to see its details. Dashed connectors identify application-scoped dependencies modeled by the Controller.

- **AppDynamics APM** shows indexed calls per minute, average response time, and errors per minute for qualified business transactions. Atlas uses the sample timestamps in the selected window.
- **Network** links a Controller node to a verified Kubernetes pod and shows the Hubble observations for that pod. Select a blocked connection to see its verdict and supporting evidence, or use the table to inspect individual flow records.

The Splunk Cloud setup uses the supported AppDynamics add-on on the heavy forwarder for APM metrics and a separately qualified inventory feed. An administrator enables the Atlas catalog with an app-shared profile tied to the verified Controller and index. [AppDynamics setup and evidence guide](docs/operators/appdynamics-evidence.md)

## Verified on a live lab

| Environment | What operators verified |
| --- | --- |
| Cisco ACI, vSphere and Splunk Cloud | VM-to-VM paths, contract drops, vPC failover and Kubernetes pod rescheduling. [Live scenarios](docs/demos/LIVE_LAB_SCENARIOS.md) |
| Nexus, Secure Firewall and Kubernetes on Splunk Enterprise | Firewall allow/block/restore, Hubble policy drops, multicast forwarding state and 11 protocol workbenches. [Lab ledger](docs/validation/TROUBLESHOOTING_LAB_LEDGER.md) |
| Cisco Validated Agent Dependency Mapping | Model-selected APIC lookups, bidirectional pod traffic and scoped fabric observations. [Fabric evidence and replay links](docs/validation/CV_FABRIC_PROTOCOLS.md) |
| AppDynamics and TeaStore on Splunk Cloud | AD-Ecommerce topology, APM metrics and Hubble drop drill-down, plus packet forwarding on ACI leaf 102 for both applications. [Live demo and ELAM traces](docs/demos/CV_ATLAS_LIVE_DEMO.md) |

For a specific investigation, see the [protocol workbenches](docs/operators/README.md#protocol-analysis-workbenches), [multicast guide](docs/operators/multicast.md) or [data source guides](docs/operators/README.md).

## Get started

**Local demo.** Use Node.js 22.13+ within 22.x, 24.x or 26+. The demo runs with synthetic data and needs no Splunk instance.

```sh
git clone --recurse-submodules https://github.com/chambear2809/splunk-adm.git
cd splunk-adm
npm ci --registry=https://registry.npmjs.org --ignore-scripts
npm run dev
```

**Use your data.** Start with the Splunk setup guide and enable the sources needed for your investigation. When upgrading, grant existing users the `adm_viewer` role for app and derived-lookup access. [Setup](docs/operators/splunk-setup-guide.md) · [Upgrade instructions](docs/UPGRADES.md#action-required-atlas-viewer-role)

**Qualification.** Splunk Enterprise 10.6.0.5 has standalone and bounded search head cluster lab coverage. Enterprise 10.6.1.1 and Splunk Cloud have feature-specific live validation. Production capacity and customer deployment qualification remain open. [Qualification evidence](docs/ATLAS_FINAL_QUALIFICATION.md) · [Coverage matrix](docs/validation/COVERAGE.md) · [Browser performance](docs/BROWSER_PERFORMANCE.md)

[Presenter guide](docs/demos/README.md) · [Build and package](docs/PILOT.md) · [Contributing](AGENTS.md) · [Security](docs/SECURITY.md) · [Apache 2.0 license](LICENSE) · [Notices](NOTICE)
