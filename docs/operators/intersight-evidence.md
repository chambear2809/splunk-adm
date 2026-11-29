# Cisco Intersight Fabric Interconnect Evidence

This guide explains how Application Atlas correlates Cisco Intersight Add-on for Splunk (Splunkbase **7828**) inventory pinning onto UCS Fabric Interconnect (FI) hops in Path Trace (`frontend/src/trace/intersight/`).

> **UI & Search Wiring Status:** `buildIntersightPinSearch()` (`frontend/src/trace/intersight/search.ts`) is **library/lab-verified only** and has **no production UI caller yet** — Path Trace does not automatically dispatch an Intersight SPL query. `attachIntersightFiHops()` and `extractIntersightRedundancyFlags()` run inside `usePathTrace.ts` (`attachPathDiagnostics`) on rows already present in trace results, adding `hop.intersight` annotations and appending single-fabric notes to `trace.notes`. Blast Radius Impact (`ImpactPage.tsx`) does not yet consume `extractIntersightRedundancyFlags()` in the UI, and `TraceView.tsx` does not yet render dedicated Intersight UI badges.

## Add-on Versions and Deployment Split

In a Splunk Cloud + Heavy Forwarder (HF) deployment (see `docs/operators/INTERSIGHT_VMWARE_LAB_SETUP.md`):

- **Heavy Forwarder (`splunk-ta`):** Runs `Splunk_TA_Cisco_Intersight` **v3.2.2** modular inputs against `intersight.com` (`ports_and_interfaces`: `adapter/HostEthInterfaces`, `ether/PhysicalPorts`, `ether/PortChannels`; plus `inventory`/`profiles` for `fabric/SwitchProfiles` and `fabric/SwitchClusterProfiles`).
- **Splunk Cloud search tier:** Runs `Splunk_TA_Cisco_Intersight` **v3.1.1** (installed via ACS; 3.2.2 metadata targets platforms through 10.5 without `--accept-unsupported-platform`). Sourcetypes and JSON payload structures used by Atlas are identical across 3.1.1 and 3.2.2.

## Sourcetypes and the `cisco:intersight:fabric` Trap

Atlas queries only the canonical sourcetypes produced by `Splunk_TA_Cisco_Intersight`:

- `cisco:intersight:networkobjects` and `cisco:intersight:networkObjects` with `source IN ("adapterHostEthInterface", "etherPhysicalPort", "etherPortChannel")`
- `cisco:intersight:profiles` with `source IN ("fabricSwitchProfile", "fabricSwitchClusterProfile")`
- (Supplemental inventory/telemetry sourcetypes when present: `cisco:intersight:networkelements`, `cisco:intersight:alarms`, `cisco:intersight:metrics`)

**NEVER query `cisco:intersight:fabric`.** In `Splunk_TA_Cisco_Intersight/default/props.conf`, `[cisco:intersight:fabric]` defines `rename = cisco:intersight:profiles`. Any search filtering on `sourcetype="cisco:intersight:fabric"` returns zero results once the TA's search-time rename is active, and mixing raw pre-rename assumptions leads to silent misses. Always query `cisco:intersight:profiles`.

## Index Configuration (`adm_index_intersight`) — Fail-Closed Default

`adm_index_intersight` ships with a **fail-closed default**:

```ini
[adm_index_intersight]
definition = index=unconfigured_optional
```

Until an operator configures `adm_index_intersight` in `local/macros.conf` (for example, `index=intersight`) or registers the Intersight index in Atlas setup, `buildIntersightPinSearch()` rejects `"unconfigured_optional"`. In `attachIntersightFiHops()`, when Intersight rows are absent, UCS FI hops stay at their baseline `inferred` state with `intersight.coverage = "not_covered"`. Atlas never invents FI hops when telemetry is absent.

## Routing Scope (`adm_observer_scope`)

Intersight `adapterHostEthInterface`, `etherPhysicalPort`, `etherPortChannel`, and `fabricSwitchProfile` events do not carry an explicit Atlas tenant/fabric scope tag natively unless enriched or filtered by `RegisteredDevice.Moid` / `AccountMoid` and VMware ESXi `vmnic` MAC correlation:

- Map the Intersight domain (`RegisteredDevice.Moid` / `AccountMoid`) to the same `adm_observer_scope` (for example, `dc1:prod`) used by the host's VMware ESXi `vmnic` inventory (`vmware:inv:hostsystem`) and NetFlow/ACI path trace.
- If an Intersight row carries an explicit `scope` field that differs from the active trace `scope`, `attachIntersightFiHops()` ignores it.
- If a MAC maps to multiple `adapterHostEthInterface` `Moid`s or conflicting FI physical ports / port channels, Atlas **fails closed** (`coverage: "ambiguous_mac"`) and keeps the FI hop `inferred`.

## Interpreting Inventory Pinning and Single-Fabric Flags

`attachIntersightFiHops()` evaluates **all** `vmnic`s present for the ESXi host in `vmware:inv:hostsystem` inventory (not only the single uplink observed on the virtual switch hop):

- **Uplinks vs. all host `vmnic`s:** Host inventory `vmnic`s are used only when the virtual switch hop names its ESXi host (`on host <name>`) and that host matches the inventory row; otherwise only the `vmnic`s on the hop itself are evaluated. When several Intersight polls describe the same MAC, the newest poll wins.
- **Dual-fabric (`A` + `B`):** Requires the **virtual switch's own uplinks** to resolve to both fabrics; another vSwitch's `vmnic` on the opposite fabric (for example, a storage vSwitch) does not make a data vSwitch redundant. If the hop does not name its uplinks, redundancy is `partial`. The FI hop keeps its existing `evidence` class (e.g., `evidence: "inferred"`) — inventory pinning never upgrades a hop to packet-`observed` — and attaches `intersight` with `coverage: "covered"`, `redundancy: "dual_fabric"`, and no single-fabric flag.
- **Single-fabric (`A` only or `B` only, with all host `vmnic`s resolved):** Emitted **only** when every host `vmnic` resolves to its Intersight `adapterHostEthInterface` and active/explicitly-`down` fabric port/port-channel and all active uplinks pin to one fabric side. The hop keeps its existing `evidence` class (`inferred`) and attaches `intersight` with `redundancy: "single_fabric"` and a `singleFabricFlag` (`blastRadiusSeverity: "outage"`, `risk: "outage_risk"`, `degraded: true`) indicating that an FI failure on the active fabric removes all verified server uplinks for that host.
- **Partial (`coverage: "partial"` / `redundancy: "partial"`):** When any host `vmnic` lacks a matching Intersight `adapterHostEthInterface` or `etherPhysicalPort`/`etherPortChannel` record, Atlas does **not** infer a single-fabric outage risk from missing evidence; it marks the hop `partial` and omits `singleFabricFlag`.

### Honest Evidence Boundaries

Intersight FI pinning is **inventory pinning, not packet observation**:

- It proves which UCS FI physical port (`SlotId`/`PortId`), port-channel (`PortChannelId`), and fabric side (`A`/`B`) a host `vmnic` MAC is pinned to in Intersight inventory at the sampled `ModTime`/`updated_at`.
- It does **not** prove packet forwarding, packet delivery, end-to-end reachability, or absence of silent hardware drops on the FI or upstream fabric. Packet observation still requires wire/flow telemetry (such as Splunk Stream NetFlow or Nexus Dashboard flows).
