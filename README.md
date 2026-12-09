# Application Atlas

Application Atlas maps application dependencies in Splunk. Follow a connection from a workload into the network, find the device that blocked it, or estimate which applications would lose service if a switch failed. Each trace identifies what telemetry observed, what topology suggests and where visibility ends.

[All feature scenarios and screenshots](https://github.com/chambear2809/splunk-adm/blob/c74ca37b68db3f8aac9ba26154a002e9d7817ef6/README.md#what-you-can-do) · [Run the local demo](#get-started) · [Connect your Splunk data](docs/operators/splunk-setup-guide.md) · [Check supported platforms and features](docs/operators/SUPPORT_MATRIX.md)

## Where did the database connection fail?

In this synthetic demo, the application map highlights the blocked connection from `win-client-01` to `orders-db-01`. Selecting the red hop reveals the cause: an ACI contract on **leaf-103** dropped TCP traffic to port **5432**. The detail panel names the ACI ACL log as the evidence.

![Red database connection on the application map with leaf-103 selected and its ACI contract drop visible](docs/screenshots/readme/04-blocked.png)

## What happens if a leaf switch goes down?

Before taking **leaf-101** offline, an operator can model the impact. In this demo, Atlas predicts two application outages and four degraded applications. The table shows why: payment has a single path, while orders can use **leaf-102**. One application has insufficient evidence for a prediction.

![Leaf-101 failure simulation showing application outages, degraded services and alternate paths](docs/screenshots/readme/05-impact.png)

## What did the agent call, and did it get a reply?

<a id="cisco-validated-agent-dependency-mapping-december-8-2026"></a>

In the live Cisco Validated environment, the NetClaw dependency map connects the agent to its runtime pod, the BridgeIT model and the read-only ACI tool. Selecting `aci_query_class` shows the APIC endpoint it contacted.

![NetClaw linked to its pod, BridgeIT model and selected ACI tool, with the APIC HTTPS endpoint shown](docs/screenshots/readme/21-netclaw-agent-map.png)

A subsequent lookup shows the outcome. The tool span records **HTTP 200 in 111 ms**. Hubble independently recorded **five forwarded request records and three reply records** for the same pod socket on `appd-k8-1`. [Agent validation history](docs/validation/AGENT_OBSERVABILITY.md) · [Full Cisco Validated walkthrough](https://github.com/chambear2809/splunk-adm/blob/c74ca37b68db3f8aac9ba26154a002e9d7817ef6/README.md#cisco-validated-agent-dependency-mapping-december-8-2026)

![Live tool waterfall showing HTTP 200 and the matching Hubble request and reply on pod port 47276](docs/screenshots/readme/22-netclaw-automatic.png)

<a id="which-esxi-uplink-carried-the-apic-reply"></a>
<a id="automatic-netclaw-nat-correlation-on-the-network-map"></a>

**How far into the fabric can Atlas follow it?** In a separate run, ESXi recorded the reply on VDS port 7 (**vmnic7**) and ACI leaf102 recorded the outbound socket on VLAN 341. This pilot used a **custom Linux conntrack collector** to establish the pod-to-node NAT translation. Atlas marked the exporter associations **inferred** because their timestamps required a clock allowance. The outbound ESXi uplink and selected spine remain unresolved. [Live Network map screenshot](docs/screenshots/readme/24-netclaw-automatic-nat.png) · [Replay this connection in Splunk Cloud](https://prd-shw-328c3dced6b93f.splunkcloud.com/en-US/app/splunk_adm/map?trace_src=10.245.2.194&trace_dst=10.110.7.110&trace_scope=CV&earliest=1796834223&latest=1796834250)

## Verified on a live lab

| Environment | What operators verified |
| --- | --- |
| Cisco ACI, vSphere and Splunk Cloud | VM-to-VM paths, contract drops, vPC failover and Kubernetes pod rescheduling. [Live scenarios](docs/demos/LIVE_LAB_SCENARIOS.md) |
| Nexus, Secure Firewall and Kubernetes on Splunk Enterprise | Firewall allow/block/restore, Hubble policy drops, multicast forwarding state and 11 protocol workbenches. [Lab ledger](docs/validation/TROUBLESHOOTING_LAB_LEDGER.md) |
| Cisco Validated Agent Dependency Mapping | Model-selected APIC lookups, bidirectional pod traffic and scoped fabric observations. [Fabric evidence and replay links](docs/validation/CV_FABRIC_PROTOCOLS.md) |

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
