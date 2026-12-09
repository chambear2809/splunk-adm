# Cisco Validated fabric protocol validation

This record captures the protocol evidence available for the NetClaw workload in
the Cisco Validated environment. The checks use the read-only Splunk Cloud
collection, for **2026-12-09 05:48–06:03 UTC** (epochs 1796795280 through 1796796180, end exclusive).
They do not change APIC, MicroK8s, Cilium, or vSphere configuration.

## Results

| Protocol or class | Live result | Atlas interpretation |
| --- | --- | --- |
| IS-IS (`isisAdjEp`) | 24 events representing 8 distinct adjacency DNs. All 8 latest states were `up`. Leaf 101 and leaf 102 each have two recorded overlay adjacencies, and spines 201 and 202 each have two. | Confirms the fabric control-plane adjacencies were healthy in the observation window. This establishes possible spine links, not the spine selected by the NetClaw APIC flow. |
| LLDP (`lldpAdjEp`) | 75 events representing 25 distinct adjacency DNs. Leaf 102 Ethernet1/22 identified Cisco-Validated-NYC-DC-B Ethernet1/4. | Confirms an operational neighbor record exists at the relevant leaf interface. The LLDP record alone does not prove that this particular TCP connection used that interface. |
| LACP / port-channel (`pcAggrIf`, `pcRsMbrIfs`) | 12 aggregate-interface events representing 4 aggregate objects and 12 member relationship events. On leaf 102, Ethernet1/22 is a member of po1, policy group `vpc-1-22-UCS-FI`. Its partner aggregate in the same policy group on leaf 101 is po2. The aggregate records report `pcMode=active` and `mode=trunk`. | Confirms aggregate configuration and membership telemetry. The indexed class does not expose a complete per-member synchronized/collecting/distributing verdict for the NetClaw flow, so this is configuration/state evidence rather than a packet-path proof. |

## Reproducible searches

The deployed Atlas searches below reproduced the joins in Splunk Cloud. The fabric search returned two spine peers (201 and 202) for each leaf and both leaf peers for each spine. The vSphere search produced eight hypervisor adjacency links and sixteen LLDP links across the returned topology. The port-channel search produced four aggregate rows, all with `after_window=0`. These counts describe topology. Endpoint-pair forwarding requires separate flow evidence.

```spl
| `adm_fabric_path_evidence(10.245.2.194,10.110.7.110)`
| stats count values(peer_node) AS peer_nodes by evidence_kind node
```

```spl
| `adm_vsphere_uplinks(2)` | stats count by link_source
```

```spl
| `adm_impact_port_channels` | table node port_channel policy members snapshot_time after_window
```

![Live port-channel membership on leaf101 and leaf102 in Splunk Search](../screenshots/readme/23-cv-vpc.png)

For the underlying APIC objects, set the same absolute search bounds:

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class"
  component IN (isisAdjEp,lldpAdjEp,pcAggrIf,pcRsMbrIfs)
| stats count dc(dn) AS objects values(operSt) AS oper_st
  values(adjSt) AS adj_st values(pcMode) AS pc_mode values(mode) AS mode by component
```

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class" component=isisAdjEp
| stats latest(operSt) AS operSt by dn
| stats count by operSt
```

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class" component=lldpAdjEp
| search dn="*node-102*eth1/22*"
| table _time dn chassisIdV portIdV sysName
```

The documented vSphere-to-ACI correlation remains the stronger per-flow
evidence: the VDS observed the APIC reply entering the NetClaw VM on **vmnic7**
and VM port 9, while ACI observed the outbound tuple on leaf 102. The protocol
records above provide fabric context around that observation. They do not close
the unresolved outbound-vmnic, fabric-interconnect-port, or selected-spine
gaps. See [the VMM adjacency class guide](../operators/ACI_VMM_ADJACENCY_CLASSES.md)
and the [README validation record](../../README.md#which-esxi-uplink-carried-the-apic-reply).


## Interface Health

The 15-minute replay contained 408 physical-interface configuration records and 408 operational health records. For Ethernet1/22, the scoped interface query grouped records by APIC, pod, node and port. Leaves 101 and 102 reported operationally up. The same-numbered interface on spines 201 and 202 reported down. The shared forwarder hostname would have merged these four interfaces. The opt-in `aci_class` source uses the controller address and APIC distinguished name to keep them separate. [Replay Ethernet1/22](https://prd-shw-328c3dced6b93f.splunkcloud.com/en-US/app/splunk_adm/protocols?p_v=1&p_lens=interface_health&p_scope=CV&p_iface=eth1%2F22&p_earliest=1796795280&p_latest=1796796180).

## Agent, network and fabric correlation

For the **06:08:07 UTC** NetClaw lookup, the unique registered Hubble scope was `CV`. The scoped path query returned two network observations, forward and reverse at `appd-k8-1`. Atlas can run this query automatically after one tool span and one routing scope have been matched. Its window covers the span rounded outward to whole seconds. The independent tool-to-Hubble match uses both ports and the original span timestamps.

A separate exporter search found the node-side tuple `10.110.96.3:59266 ↔ 10.110.7.110:443`. The ESXi reply entered on VDS uplink 7 (vmnic7) and left on VM port 9. The outbound VDS record had output index 0. Leaf101 recorded input ifIndex 369098753 and VLAN 341. Pod traffic is observed before source NAT, so the matching client port and close timestamps alone cannot prove the translation for this run. The agent returned **leaf102** as inventory data. Neither that value nor an IS-IS adjacency selects a forwarding hop.

```spl
search index=* sourcetype=stream:netflow earliest=1796796400 latest=1796796800 "59266" "10.110.7.110"
| where (src_ip="10.110.96.3" AND src_port=59266 AND dest_ip="10.110.7.110" AND dest_port=443)
    OR (src_ip="10.110.7.110" AND src_port=443 AND dest_ip="10.110.96.3" AND dest_port=59266)
| stats count values(input_snmpidx) AS input values(output_snmpidx) AS output values(ingress_vlan) AS vlan by exporter_ip src_ip dest_ip
```

Four shared CV protocol profiles select the APIC index for Drops, State Events, Interface Health and Endpoint Mobility. Their validity starts at the replay window and ends on January 8, 2027 at 04:58:45 UTC, the existing NetClaw pilot observer expiry. The links above preserve the exact validation interval. Confirm continued index ownership and collection before extending the profiles.

## Routing and neighbor protocols without indexed evidence

In the 24 hours ending December 9 at 06:03 UTC, the APIC index returned zero rows for `bgpPeerEntry`, `ospfAdjEp`, `bfdSess`, `lacpAdjEp` and `cdpAdjEp`. It also returned no ACI syslog in either supported sourcetype. BGP, OSPF, BFD, negotiated LACP partner state and CDP remain unqualified here. The collection result leaves the actual configuration of those protocols open.

```spl
search index=cisco_aci sourcetype=cisco:dc:aci:class earliest=1796709780 latest=1796796180
    component IN (bgpPeerEntry,ospfAdjEp,bfdSess,lacpAdjEp,cdpAdjEp)
| stats count by component
```
