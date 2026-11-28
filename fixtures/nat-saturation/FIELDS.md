# `nat_saturation` Synthetic Fixture Field Grounding

**Qualification status: UNQUALIFIED.** None of the vendor Splunk add-ons (`Splunk_TA_cisco-asa` `1620`, `Splunk_TA_paloalto` `7523`, `Fortinet FortiGate Add-On` `2846`, `Splunk_TA_f5-bigip` `2680`, `Splunk_TA_aws` `1876`) is extracted under `research/extracted/` in this checkout (`research/package-manifest.json`), and SC4SNMP `CISCO-FIREWALL-MIB.cfwConnectionStatValue` / `HOST-RESOURCES-MIB` session gauges are not yet verified in a live deployed SC4SNMP feed. Therefore, all sourcetypes, syslog codes, and metric names fail closed (`adm_index_nat_saturation=index=unconfigured_optional`, `adm_nat_saturation_schema_qualified=0`) until an administrator qualifies a live feed.

All hostnames, account IDs (`123456789012`), resource IDs (`nat-0fedcba9876543210`), NAT pool names, and documentation IPs (`10.40.1.15`, `198.51.100.*`, `203.0.113.*`) are synthetic.

## Primary-Source & Splunkbase References

| Source | Vendor / TA (`Splunkbase`, `UNQUALIFIED`) | Sourcetypes / Metrics (`UNQUALIFIED`) | Pinned Primary Documentation |
| --- | --- | --- | --- |
| `asa_nat` | [Splunk Add-on for Cisco ASA (`1620` v6.1.2)](https://splunkbase.splunk.com/app/1620) | `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog` | [Cisco ASA Syslog Messages Reference](https://www.cisco.com/c/en/us/td/docs/security/asa/syslog/b_syslog.html) (`201002`, `201003`, `201011`, `201012`, `202010`, `202011`, `305005`, `305006`, `321001`) |
| `pan_session` | [Splunk Add-on for Palo Alto Networks (`7523` v4.0.0)](https://splunkbase.splunk.com/app/7523) | `pan:system`, `pan:traffic` | [PAN-OS System & Traffic Log Fields](https://docs.paloaltonetworks.com/pan-os) (`subtype` != `general`, `resources-unavailable`) |
| `fortigate_session` | [Fortinet FortiGate Add-On for Splunk (`2846` v1.6.10)](https://splunkbase.splunk.com/app/2846) | `fortigate_event`, `fgt_event` | [FortiOS 7.6 Log Message Reference](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/0/intro) (`0100022800`/`01`, `0100022921`/`22`, `0100040704`) |
| `f5_snat` | [Splunk Add-on for F5 BIG-IP (`2680` v7.0.1)](https://splunkbase.splunk.com/app/2680) | `f5:bigip:syslog` (`01010029`), `f5:bigip:icontrol` | [F5 BIG-IP `01010029` SNAT Exhaustion & iControl REST](https://my.f5.com/manage/s/article/K13250) |
| `aws_natgw` | [Splunk Add-on for AWS (`1876`)](https://splunkbase.splunk.com/app/1876) | `aws:cloudwatch` (`AWS/NATGateway`) | [AWS NAT Gateway CloudWatch Metrics](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway-cloudwatch.html) (`ErrorPortAllocation`, `ActiveConnectionCount`) |
| `sc4snmp_session` | SC4SNMP (`splunk-connect-for-snmp`) | `sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue`, `sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad`, `sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed` | [CISCO-FIREWALL-MIB](https://oidref.com/1.3.6.1.4.1.9.9.147.1.2.2.2.1.5) & [RFC 2790 HOST-RESOURCES-MIB](https://datatracker.ietf.org/doc/html/rfc2790) |

## Fixture Inventory & Honesty / Overlap Notes

- `asa_nat.ndjson`: Cisco ASA/FTD operational NAT/PAT pool exhaustion (`202010`) and connection-limit saturation (`201011`). Explicitly excludes `713*` remote-access VPN messages and any message containing `Username=`.
- `pan_session.ndjson`: PAN-OS `pan:system` (`subtype` in `resource`/`dataplane`/`nat`/`session`) and `pan:traffic` (`session_end_reason="resources-unavailable"`). Explicitly excludes `pan:system` `subtype="general"` admin/config events and `src_user`/`dest_user`.
- `fortigate_session.ndjson`: FortiOS `fortigate_event` / `fgt_event` conserve-mode (`0100022800`) and NAT/IP pool exhaustion (`0100040704`) extracted with allowlisted `fortiRex` keys only (`msg`, `user`, `ui` never projected).
- `f5_snat.ndjson`: F5 BIG-IP `f5:bigip:syslog` code `01010029` (ephemeral SNAT port exhaustion; excludes `01070417` `AUDIT` and `01220002` iRule freeform) and `f5:bigip:icontrol` SNAT pool utilization. Note: `lb_health` and `state_events` also surface `f5:bigip:syslog` `01010029` as operational syslog context; `nat_saturation` correlates it alongside iControl capacity without cross-sensor summing.
- `aws_natgw.ndjson`: AWS CloudWatch `AWS/NATGateway` `ErrorPortAllocation` and `ActiveConnectionCount`. **Overlap note for Orchestrator:** `cloudTransit` (`aws_natgw`) also reads `AWS/NATGateway` `ErrorPortAllocation` and `ActiveConnectionCount`. `nat_saturation` restricts itself to exhaustion/saturation signals; Orchestrator UIs should treat both views as observing the same CloudWatch sensor and never double-count or sum across panels.
- `sc4snmp_session.ndjson`: SC4SNMP metrics points for `netmetrics` (`| mstats` summary without `span=`). `cfwConnectionStatValue` reports active/peak counts only; no connection-table limit MIB is present, so saturation `%` is never fabricated.
- `negative_unqualified.ndjson`: Leak-attempt and malformed rows (`ASA-6-713228` `Username=alice`, incomplete `ASA-3-202010`, `pan:system` `subtype="general"`, `fortigate_event` `0100032001`, `f5:bigip:syslog` `01070417` `AUDIT` and `01220002` iRule, and negative CloudWatch `Sum: -3`).

## Excluded Fields

`_raw`, `user`, `username`, `src_user`, `dest_user`, `url`, `http_url`, `cookie`, `msg`, `password`, `community`, `varbind_list`, `sql_statement`, and `form_data` are never projected in SPL or read during normalization.
