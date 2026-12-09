# Cisco Validated ACI drop evidence

Inventory window **2026-12-09 05:03–06:03 UTC**. The Protocols replay below uses its final 15 minutes. This note records a read-only search of the Cisco Validated Splunk Cloud data and the limits of the evidence.

## Observed

The `cisco_aci` index contains `cisco:dc:aci:class` records for
`acllogDropL3Pkt`. A bounded one-hour search returned **24,000** records. The
records cover five source addresses, including MicroK8s node
addresses (`10.110.96.3` through `.6`), and three destinations. A representative
record has source EPG `CV-Tenant-01:CV-App-Profile-01:Test-epg`, destination EPG
`CV-Tenant-01:CV-App-Profile-01:CV-EPG-02`, TCP destination port `47003`, and
source interface `port-channel2` on leaf 101.

The records are repeated APIC inventory/ACL-log observations. Their Splunk
`_time` is current, while `timeStamp` and the DN encode older packet times. For
example, the NetClaw node address `10.110.96.3` had 72 records in the window,
but the packet timestamps were November 4. Atlas can display this as observed
ACI drop evidence, but it must not label it a fresh denial for the current
NetClaw lookup.

The same window contained APIC `faultInst` records, including critical
`port-down` and high `equipment-psu-down` faults. These are fabric health/state
records and are useful in the State Events lens. They are not evidence that the
NetClaw APIC request was denied. The health feed's sample records are also
state snapshots with historical transition timestamps.

## Reproduction searches

For the inventory totals, use epochs 1796792580 through 1796796180 (end exclusive). For the lens comparison, use 1796795280 through 1796796180.

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class" component=acllogDropL3Pkt
| eval src=srcIp, dst=dstIp, sport=srcPort, dport=dstPort
| stats count values(dst) values(dport) values(srcEpgName) values(dstEpgName)
    values(srcIntf) values(timeStamp) by src
```

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class" component=faultInst
| stats count by code severity cause dn
```

For the NetClaw node specifically:

```spl
search index=cisco_aci sourcetype="cisco:dc:aci:class"
  component=acllogDropL3Pkt srcIp=10.110.96.3
| stats count values(dstIp) values(dstPort) values(srcEpgName)
    values(dstEpgName) values(srcIntf) values(timeStamp) values(dn)
```

## Validation result

In the 05:48–06:03 UTC replay the previous Drops lens showed six drops for `10.110.96.3 → 10.110.97.2:47003`. Applying APIC packet time before deduplication and the result cap returned zero matching packets for this node. This comparison covers polls present in the selected window. A packet first collected in a later poll requires a wider collection window for retrospective investigation. The historical packets had been polled again.

For the same interval the previous State Events view displayed 219 records. The corrected query groups repolls of each class record by controller, object DN and native timestamp. It returned **97 event records** by creation time and **six fault transitions** by transition time. The unpolled syslog sources retain their own event timestamps. [Replay State Events](https://prd-shw-328c3dced6b93f.splunkcloud.com/en-US/app/splunk_adm/protocols?p_v=1&p_lens=state_events&p_scope=CV&p_earliest=1796795280&p_latest=1796796180) · [Replay drops for the node](https://prd-shw-328c3dced6b93f.splunkcloud.com/en-US/app/splunk_adm/protocols?p_v=1&p_lens=drops&p_scope=CV&p_src=10.110.96.3&p_earliest=1796795280&p_latest=1796796180).

The deployed Atlas views reproduced zero matching node drops and 103 state changes. Splunk Web also displayed its generic dashboard JavaScript warning during these replays. The result tables loaded and were checked against the searches above.

This validation used existing events. A fresh denial attributed to a NetClaw tool call would need a matching packet timestamp, workload identity and socket. The demonstrated APIC lookup succeeded.
