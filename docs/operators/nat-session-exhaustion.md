# NAT / CGNAT Port Exhaustion & Firewall Session-Table Saturation (`nat_saturation`)

**Status:** optional, on-demand supplemental evidence. **Unqualified.** None of the vendor Splunk add-ons (`1620`, `7523`, `2846`, `2680`, `1876`) is extracted under `research/extracted/`, and SC4SNMP `CISCO-FIREWALL-MIB` / `HOST-RESOURCES-MIB` session gauges have not been verified against a live deployed feed.

Both `adm_index_nat_saturation` (`index=unconfigured_optional`) and `adm_nat_saturation_schema_qualified` (`0`) ship **fail-closed** until an administrator completes the setup and qualification steps below.

## Covered isolated sensors

| Source ID           | Vendor / TA (`Splunkbase`, `UNQUALIFIED`) | Sourcetypes / Metrics (`UNQUALIFIED`)        | Key signals                                                                                                                                                |
| ------------------- | ----------------------------------------- | -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `asa_nat`           | Cisco ASA / FTD (`1620` v6.1.2)           | `cisco:asa`, `cisco:ftd`, `cisco:ftd:syslog` | Operational IDs `201002`, `201003`, `201011`, `201012`, `202010`, `202011`, `305005`, `305006`, `321001` (excludes `713*` and `Username=`)                 |
| `pan_session`       | Palo Alto Networks (`7523` v4.0.0)        | `pan:system`, `pan:traffic`                  | `nat-pool-exhausted`, `nat-oversubscription`, `dp-session-table-full`, `session-table-utilization`, `resources-unavailable` (excludes `subtype="general"`) |
| `fortigate_session` | Fortinet FortiGate (`2846` v1.6.10)       | `fortigate_event`, `fgt_event`               | Conserve mode (`0100022800`/`01`), session/NAT exhaustion (`0100022921`/`22`, `0100040704`); excludes VPN/admin logids and `msg`/`user`                    |
| `f5_snat`           | F5 BIG-IP (`2680` v7.0.1)                 | `f5:bigip:syslog`, `f5:bigip:icontrol`       | Operational `01010029` SNAT exhaustion (excludes `01070417` `AUDIT` and `01220002` iRule) + iControl SNAT pool capacity                                    |
| `aws_natgw`         | AWS NAT Gateway (`1876`)                  | `aws:cloudwatch` (`AWS/NATGateway`)          | `ErrorPortAllocation` (`Sum`), `ActiveConnectionCount` (`Maximum`, `Unknown` without CloudWatch limit; `dimensions.NatGatewayId` shape unverified) |
| `sc4snmp_session`   | SC4SNMP (`netmetrics`)                    | `| mstats` (`CISCO-FIREWALL-MIB.cfwConnectionStatValue`, `HOST-RESOURCES-MIB.hrProcessorLoad`, `hrStorageUsed`) | Bounded per-host active/peak connection count and CPU/storage context (requires `metricsIndex`; `Unknown` without limit MIB) |

## Honest evidence boundaries & UI overlap

- **Per-device saturation only:** Port allocation errors and high-water connection counts are evidence of saturation on **that** firewall, ADC, or NAT Gateway only. They never prove traffic was dropped elsewhere or create map dependency edges.
- **No cross-vendor summing:** ASA, PAN-OS, FortiGate, F5 BIG-IP, AWS NATGW, and SC4SNMP are queried and rendered separately. Exhaustion counts and session totals are never summed across distinct sensors.
- **Translation ≠ identity:** Any matched NAT/XLAT IP is context only and never establishes workload identity.
- **Overlap with `cloud_transit` (`aws_natgw`) and `lb_health` (`01010029`):** `cloud_transit`'s `aws_natgw` also reads `AWS/NATGateway` `ErrorPortAllocation` and `ActiveConnectionCount`, and `lb_health` / `state_events` also surface F5 syslog `01010029`. Do not double-count those alerts across panels.
- **AWS CloudWatch NATGW limits & dimensions:** CloudWatch `AWS/NATGateway` does not emit `connection_limit` or `port_limit`, so `ActiveConnectionCount` (`Maximum` preferred) returns `Unknown` without fabricating saturation %. Nested `dimensions.NatGatewayId` is unverified (`Splunk_TA_aws` emits `metric_dimensions`), keeping `aws_natgw` `UNQUALIFIED`.
- **SC4SNMP metrics index & limits:** `sc4snmp_session` requires an explicit `metricsIndex` (`adm_index_netmetrics`) and returns `Not covered` when absent/unconfigured so `| mstats` never queries the `nat_saturation` event index. `CISCO-FIREWALL-MIB.cfwConnectionStatValue` is indexed by `(cfwConnectionStatService, cfwConnectionStatType)` (exact SC4SNMP dimension/enum mappings remain unverified live) and reports connection counts without a table-limit OID, so `sc4snmp_session` returns `Unknown` (unless `hrProcessorLoad >= 90%`, `Attention`) and never fabricates a saturation percentage.
- **Bounded search & lower-bound honesty:** Source-identifying predicates (message IDs, namespaces, metric names) are pushed into the base search before `| head 10001`, and `input_count` is computed over all rows read right after `| head 10001` (before `| where nat_source_match=1`) so `input_capped` reflects actual rows read. ASA limit-ratio `rex` extraction is anchored to `limit exceeded N/M` (`201003`, `201011`, `201012`, `202011`) so `IP/port` tuples (`202010`, `305005`) are never misparsed as limits, and fallback timestamps use epoch `tostring(_time)` rather than TZ-dependent `strftime(...Z)`. When `isLowerBound(result)` is true (non-`complete` state, `inputCapped`, `outputCapped`, `rejected > 0`, `oversized > 0`, or `configurationChanged`) and no `Attention` signal is visible in the 64 newest rows, summary status downgrades from `OK` / `None observed` to `Unknown` (partial result) so older exhaustion is never masked.

## Operator setup

1. Install and configure the vendor TAs (`1620`, `7523`, `2846`, `2680`, `1876`) and/or SC4SNMP polling (`CISCO-FIREWALL-MIB`, `HOST-RESOURCES-MIB`) into reviewed literal index(es).
2. Set `adm_index_nat_saturation` in `local/macros.conf` (replacing `index=unconfigured_optional`).
3. Register one `verified` entry per collecting Splunk `host` in `adm_observer_scope` with `observer_kind = "nat_gateway"`, lowercase `observer`, and matching `scope` (plus `account_id` and `region` for `aws_natgw`).
4. Select `nat_saturation` in Setup, verify sanitized Splunk readback matches vendor device telemetry, and set `adm_nat_saturation_schema_qualified = 1`.
