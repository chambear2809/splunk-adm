# Application Atlas live demo on cisco-cvd-lab

Use `CV` for network investigations and `K8-Fabrix-AI` for Kubernetes identity. Open the current window before presenting. ACI inventory, NetFlow and Hubble describe different parts of the path. AppDynamics reports controller inventory and APM aggregates. OpenTelemetry supplies service and transaction evidence. [Application Atlas](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/applications?mode=live)

## Start with the two applications

| Demo | How to open it | What to show |
| --- | --- | --- |
| TeaStore | In Explore, select **Open map for teastore-webui**. Use `CV`, `K8-Fabrix-AI`, and `teastore`. | The Network, Services, Devices and Table tabs share the selected service and time window. Open a pod or an edge, then use Filters and Findings to explain unknown endpoints and incomplete windows. The December 10 check showed four services, four unknown identities and two warnings. [TeaStore Map](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/map?mode=live&service=teastore-webui&environment=CV&cluster=K8-Fabrix-AI&namespace=teastore) |
| AD-Ecommerce topology | In Map, select **AppDynamics**, choose **AD-Ecommerce · 22**, then select **Open on Map**. | Zoom and pan. Open a tier, a node, and the JDBC backend. The live snapshot contained the Ecommerce, Inventory and Order Processing tiers and a Controller-modeled MySQL dependency. [AppDynamics evidence guide](../operators/appdynamics-evidence.md) |
| AD-Ecommerce networking | In the application map, select **Network**, the current Ecommerce node, then **Check Hubble observations**. | Open a **Blocked** edge and read the Hubble verdict and timestamp. The December 10 check opened a `DROPPED` detail with ten observations on TCP/8080. Present the AppDynamics APM panel separately. The 15-minute window checked that evening had no AppDynamics metric samples. |
| Trace and device evidence | Enter an exact source and destination and select routing scope `CV`. Use a short time range around an actual connection. | Inspect each source separately, including interfaces, observed traffic, routing evidence and gaps. A packet-level spine demo requires the verified attachments and ELAM evidence described below. [Live Trace evidence guide](../operators/live-path-evidence.md) |

The existing TeaStore load generator and Web UI each had one ready replica. A request to the TeaStore VIP returned HTTP 200. The AD-Ecommerce Angular deployment had zero replicas. The Java API had one ready endpoint and returned HTTP 403 at `/` from the forwarder. Use an approved application route for a successful transaction demo.

## Run the seven configured Protocol lenses

Open **Protocols** and select **Check all** for the current `CV` window. Use the lens results to explain coverage before opening its detail view. [Protocols Hub](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/protocols?mode=live)

| Lens | Evidence to show | Coverage limits |
| --- | --- | --- |
| Blocked Traffic & Drops | ACI ACL deny attribution and Hubble drop verdicts as separate sources | Native rules and reasons appear when the source supplies them |
| Interface & Link Health | ACI interface identities, admin and operational state | CRC, utilization and flap counts need their own evidence |
| State-Change Timeline | ACI operational events and fault details | Event counts depend on the selected window |
| Endpoint Mobility & ARP | ACI endpoint attachment inventory and observed changes | ARP and port-flap evidence needs its own sources |
| QoS/DSCP & ICMP | NetFlow DSCP on observed flows | ICMP and path MTU are outside the current source profile |
| TCP Health & TLS | Observed NetFlow endpoint pairs | RTT and TLS measurements are outside the current source profile |
| HTTP & DB Transactions | OpenTelemetry HTTP and database activity, status and latency where present | Results depend on instrumented services and current traffic |

## Qualify the other Atlas surfaces

Use **Explore** for application discovery, then **Map** or **Investigate** for a specific dependency. **Data health** shows current receipts and configuration visibility. Its scheduler rows reported **Configuration unavailable** on this stack, so present that state as a coverage check. [Live Data Health](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/data_health?mode=live)

| Surface | Live readiness |
| --- | --- |
| Agents | **Investigate** found no OTel `gen_ai` or MCP spans in the checked 15-minute window. |
| Multicast | The workbench reported **Setup required** for a verified multicast source profile. |
| Shared Cases | The current case window reported shared storage unavailable and offered the portable handoff. |
| Impact, change verification, segmentation drafts and move groups | Live demonstration remains to be qualified for the selected `CV` service, window and Cloud mode. |

Use each feature's source requirements and supported Cloud mode when extending the live sequence. [Atlas operator feature reference](../operators/README.md#using-atlas) · [Cloud support matrix](../operators/SUPPORT_MATRIX.md)

## Cross-leaf packet trace readiness

| Endpoint | Live identity on December 10 | ACI attachment evidence |
| --- | --- | --- |
| AD-Ecommerce API VIP `10.110.96.20:80` | MetalLB announcer `appd-k8-2`; ready API pod on `appd-k8-4` | Both node MACs resolve to `protpaths-101-102` |
| TeaStore VIP `10.110.96.23:8080` | MetalLB announcer `appd-k8-4`; ready Web UI pod on `appd-k8-5` | Both node MACs resolve to `protpaths-101-102` |
| Candidate client `appd-test`, `10.110.97.2` | Host interface MAC matched to APIC `fvCEp` | `protpaths-101-102` |
| Heavy forwarder `10.110.253.20` | Routed control client. Fresh path probes reached the VIP announcers via `10.110.254.6`. | APIC maps this routed handoff to leaf 102 `eth1/24`. The application VIPs remain on the shared leaf pair. ELAM must qualify the forwarding path of each application packet. |

The only single-leaf endpoint in the sampled `CV-Tenant-01` inventory was the router adjacent to leaf 102 `eth1/24` on `CV-L3Out-01`. The other eight sampled endpoints used a vPC pair. The heavy forwarder reaches the fabric from behind that router.

### Verified ELAM captures

The routed client sent one GET per VIP after an exact TCP-tuple ELAM trigger had armed on leaf 102. Both packets entered on `eth1/24` with VLAN 304. ELAM reported local forwarding and no drop for both packets.

| App | Controlled request time (ET) | Leaf 102 output | Application response |
| --- | --- | --- | --- |
| AD-Ecommerce | December 10, 11:59:16 p.m. | `Po1`, physical `eth1/22` | HTTP 403 at the API root. [Atlas Live Trace](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/applications?mode=live&trace_src=10.110.253.20&trace_dst=10.110.96.20&trace_scope=CV&earliest=1796965140&latest=1796965260) |
| TeaStore | December 11, 12:00:42 a.m. | `Po2`, physical `eth1/21` | HTTP 200. [Atlas Live Trace](https://cisco-cvd-lab.splunkcloud.com/en-US/app/splunk_adm/applications?mode=live&trace_src=10.110.253.20&trace_dst=10.110.96.23&trace_scope=CV&earliest=1796965140&latest=1796965260) |

Atlas shows one observed leaf hop per capture and marks each end-to-end route **Partial**. Both captured forward packets stayed on leaf 102. The reports cover the matching forward-direction packets. Reverse direction and forwarding beyond the leaf require separate evidence.

The two captures are indexed in `cisco_aci` as `adm:path:evidence:v1` from `atlas:cv:apic:elam`. The `adm_path_evidence(3)` macro reads that exact source and filters the JSON by scope and ordered IP pair. Readback returned one record per capture ID. A different scope and reversed pair returned zero. To disable presentation, restore the previous macro definition `makeresults | where 1=0 | fields _raw` and retain the indexed receipts.

Complete the cross-leaf demo with an independently attached client or ingress and verify the exact endpoint attachment and routing domain. Use one successful read-only request per application. Record ELAM ingress and hardware-selected egress for the matching packet, then verify the same packet at the next observer before claiming that handoff. Preserve direction, the tuple, absolute times and capture references. Show each verified hop and label evidence gaps in Atlas. Clear the capture triggers after exporting the receipts. [Cisco ELAM operator reference](https://www.cisco.com/c/en/us/support/docs/cloud-systems-management/application-policy-infrastructure-controller-apic/217995-troubleshoot-aci-intra-fabric-forwarding.html) · [Bounded evidence envelope](../operators/live-path-evidence.md#envelope)
