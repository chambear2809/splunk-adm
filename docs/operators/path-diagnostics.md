# Path MTU Audit & Asymmetric Routing / ECMP Polarization

Application Atlas Path Diagnostics (`frontend/src/trace/pathDiagnostics/`) annotates existing `TraceHop` objects with **Hop MTU Mismatch**, **Asymmetric Firewall Path**, and **ECMP Hash Polarization** signals without inventing hops, summing traffic across sensors, or claiming unproven packet order or delivery.

> **UI & Search Wiring Status:** `auditPathMtu()` and `auditAsymmetricRouting()` run in `usePathTrace.ts` (`attachPathDiagnostics`) over rows already loaded by Path Trace, attaching `mtuAudit` / `routingDiagnostics` metadata to hops and appending summary lines to `trace.notes`. However, `TraceView.tsx` does **not** yet render dedicated MTU/asymmetric/ECMP badge chips, and the SPL search builders in `frontend/src/trace/pathDiagnostics/search.ts` (`buildDmeMtuSearch`, `buildVmwareVdsMtuSearch`, `buildSc4snmpMtuSearch`, `buildGnmiMtuSearch`, `buildIcmpPtbSearch`, `buildTcpStallSearch`, `buildObserverDirectionSearch`) as well as the gNMI builders in `frontend/src/trace/gnmi/search.ts` (`buildGnmiMstatsSearch`, `buildGnmiEventSearch`) are **library/lab-verified only** with no production UI callers yet.

## 1. End-to-End Path MTU Audit (`pathMtuAudit.ts`)

### Supported MTU Sources

| Source           | Sourcetype / Collector                                           | Field / Metric                                                                   | Live Verification Status                                                                       |
| ---------------- | ---------------------------------------------------------------- | -------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| NX-OS / ACI DME  | `cisco:dc:nexus9k:dme`, `cisco:dc:aci:class`, `cisco:dc:nexus9k` | `l1PhysIf.mtu` / `eth_mtu`                                                       | Grounded in Cisco DC Networking 2.0.10 TA; verify `l1PhysIf` polling in scope                  |
| VMware VDS       | `vmware:inv:hostsystem` (`Splunk_TA_vmware` 4.2.1)               | `changeSet.config.network.proxySwitch.HostProxySwitch[].mtu` (`proxySwitch.mtu`) | **Unverified live** (requires `hostsystem_inv_config = config.network`, off by default)        |
| SC4SNMP `IF-MIB` | `sc4snmp_metrics` (`\| mstats`) or `sc4snmp:event`               | `sc4snmp.IF-MIB.ifMtu` / `IF-MIB.ifMtu` (OID `1.3.6.1.2.1.2.2.1.4.<ifIndex>`)    | **Unverified live** for `ifMtu`; caller-supplied index fails closed on `unconfigured_optional` |
| OTel gNMI        | `otel:gnmi` (`atlas:gnmi:pilot`)                                 | `openconfig.interfaces.interface.state.mtu`                                      | **Unverified live**; gated by exact `atlas.scope` and bounded time window                      |

### Correlated Wire Signals (`stream:icmp` PTB & `stream:tcp` Stalls)

- **`stream:icmp` Packet Too Big (PTB):** IPv4 `type=3 code=4` (_Fragmentation Needed_) and IPv6 `type=2` (_Packet Too Big_).
  - Remember that in Splunk App for Stream 8.1.6 (`default/streams/icmp`), `icmp` ships in **Estimate mode (`statsOnly: true`)**. Switch `icmp` to **Enabled (`statsOnly: false`)** on the Stream forwarder to index `stream:icmp` events.
- **`stream:tcp` Stalls:** Duplicate/retransmit packets (`duplicate_packets_in`, `duplicate_packets_out`), missing packet gaps (`missing_packets_in`, `missing_packets_out`), `tcp_status=1` (RESET), `canceled`, `refused`, or zero-payload reply stalls (`bytes_out > 0`, `bytes_in == 0`, `time_taken >= 1s`).

### How Path Trace Badges `Hop MTU Mismatch`

- Path-level MTU differences (a hop below the path maximum, for example leaf `1500` vs overlay `9000`) attach `mtuAudit.badge = "Hop MTU Mismatch"` only when `stream:icmp` Packet Too Big or `stream:tcp` stall telemetry corroborates the constriction.
- Intra-hop disagreement from the **same** source still badges as a mismatch. Mixed-source jumbo conventions (`9216` vs `9000`, spread `<= 256` and both `>= 9000`) are not a mismatch.
- When all covered hops report matching MTUs (all hops covered), `status` is `"ok"`; when only some hops have matching MTU telemetry and others lack it, `status` is `"partial"`; when hop MTUs differ without wire corroboration, no mismatch badge is emitted.
- When no MTU telemetry matches a hop, `mtuAudit.coverage` is `"not_covered"` (`status: "not_covered"`); **no hop or MTU value is ever invented**.
- MTU readings require a valid timestamp (within `[earliest, latest]` when bounded) and matching `scope` when a routing scope is supplied; interface-level readings require an exact interface name or `ifIndex` match on the hop before intra-hop comparison.
- **Honest wording:** A `Hop MTU Mismatch` badge with ICMP Type 3 Code 4 / ICMPv6 Type 2 identifies a **candidate PMTUD constriction**. It does **not** prove packet delivery or confirm an active blackhole where ICMP PTB itself is silently dropped.

## 2. Cross-Observer Asymmetric Routing & ECMP Polarization (`asymmetricRouting.ts`)

Extends the investigation workflows in `docs/demos/ATLAS_TROUBLESHOOTING_HANDOFF.md` (**Scenario A2** — return path vs request path — and **Scenario A3** — alternate equal-cost fabric paths):

| Source Family          | Sourcetype                         | Observer Identity      | Security / Sampling Rules                                                                 |
| ---------------------- | ---------------------------------- | ---------------------- | ----------------------------------------------------------------------------------------- |
| Stream NetFlow / IPFIX | `stream:netflow`                   | `exporter_ip` / `host` | Never summed across exporters or merged with sFlow                                        |
| Stream sFlow v5        | `stream:sflow`                     | `exporter_ip` / `host` | Retains `sflow_sampling_rate`; never projects `http_url`, `src_user`, `dest_user`, `_raw` |
| Cisco Secure Firewall  | `cisco:sfw:estreamer`              | `Device` / `DeviceIP`  | Checks `AC_RuleAction` and `ResponderPackets`/`ResponderBytes`                            |
| Palo Alto Networks     | `pan:traffic`                      | `dvc_name` / `host`    | Checks `vendor_action` and `bytes_in`/`packets_in`                                        |
| Fortinet FortiGate     | `fortigate_traffic`, `fgt_traffic` | `devname` / `host`     | Checks `action` and `rcvdbyte`/`rcvdpkt`                                                  |

### Asymmetric Stateful-Firewall Paths (Scenario A2 Extension)

- Compares `forward` (`src → dst`) and `reverse` (`dst → src`) observer sets per firewall.
- When only one direction is observed (no reverse observations and no bidirectional observer / responder counters), `status` is `"partial"`, never `"symmetric_observed"`.
- An FTD `ConnectionEvent` is one bidirectional session (`InitiatorIP`/`ResponderIP`). Path-trace observation rows therefore stay `direction=forward` for the trace pair; return traffic is confirmed from `responder_bytes` / `responder_packets` (or raw `ResponderBytes` / `ResponderPackets`), not from a second reverse observation.
- If a firewall observed forward traffic (for example, FTD `AC_RuleAction="Allow"`) while reverse observations at that firewall are absent **and** responder counters are explicitly `0`, Atlas attaches **Asymmetric Firewall Path** (`isDropClaim: false`).
- Missing responder counters fail closed: Atlas does **not** claim an asymmetric path.
- **Honest wording:** Missing reverse observation at a stateful firewall indicates **asymmetric return routing or incomplete reverse telemetry** — **never** a packet drop claim.

### ECMP Hash Polarization (Scenario A3 Extension)

- Evaluates equal-cost hop candidate sets (`TraceHop.alternatives`, `TraceHop.device` + `notSeen`, or explicit `ecmpCandidateGroups`) **strictly within a single observer family** (`stream:netflow` alone or `stream:sflow` alone).
- When one candidate accounts for `>= 80%` (default threshold) of observations across `>= 5` total observations in that family, Atlas attaches **ECMP Hash Polarization** (`isFault: false`, `severity: "advisory"`).
- **Honest wording:** Polarization is an **advisory** reflecting uneven 5-tuple hash distribution or sampling skew — **not a link fault or packet drop**, and observations never prove which spine forwarded individual packets.

### Never Sum Traffic Across Sensors

- `auditAsymmetricRouting()` never sums bytes or packets across distinct sensors and never merges `stream:netflow` with `stream:sflow` or firewall counters (`crossSensorSummed: false`, `packetOrderProven: false`).

## 3. Fail-Closed Index & SPL Contract

- All search builders in `frontend/src/trace/pathDiagnostics/search.ts` require a caller-supplied index validated by `literal()`, reject `"unconfigured_optional"` and `"unconfigured_dns"`, enforce `| head <maxRows + 1>` before `| table`, and omit `_raw`, `http_url`, `src_user`, `dest_user`, credentials, and SNMP community/varbind fields.
