import type { TraceHop } from "../../data/pathTrace";
import {
  INTERSIGHT_FORBIDDEN_SOURCETYPE,
  INTERSIGHT_NETWORK_SOURCETYPES,
  INTERSIGHT_PROFILE_SOURCETYPE,
  normalizeMac,
} from "./search";
import type {
  IntersightAttachOptions,
  IntersightFabricId,
  IntersightHopAnnotation,
  IntersightPinDetail,
  IntersightRedundancyFlag,
  IntersightTraceHop,
} from "./types";

const MAX_EPOCH_SECONDS = 253402300799;
const SCOPE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}$/;
const UNMAPPED_SCOPE_RE = /^(unmapped|unknown|reserved)(:|$)/i;
const DOWN_STATES = new Set([
  "down",
  "link-down",
  "disabled",
  "failed",
  "offline",
  "admin-down",
]);
const NETWORK_SOURCETYPE_SET = new Set<string>(INTERSIGHT_NETWORK_SOURCETYPES);

interface ParsedEsxiVmnic {
  vmnic: string;
  mac: string;
  host?: string;
}

interface ParsedAdapterHostEth {
  moid: string;
  mac: string;
  name?: string;
  operState?: string;
  switchId?: IntersightFabricId;
  pinnedMoid?: string;
  pinnedSlotId?: number;
  pinnedPortId?: number;
  pinnedDn?: string;
  portChannelId?: number;
  regDeviceMoid?: string;
  accountMoid?: string;
  ambiguous: boolean;
  ts: number;
}

interface ParsedEtherPhysicalPort {
  moid: string;
  switchId: IntersightFabricId;
  slotId?: number;
  portId?: number;
  portChannelId?: number;
  dn?: string;
  operState?: string;
  regDeviceMoid?: string;
  parentMoid?: string;
  accountMoid?: string;
}

interface ParsedEtherPortChannel {
  moid: string;
  switchId: IntersightFabricId;
  portChannelId: number;
  name?: string;
  dn?: string;
  operState?: string;
  regDeviceMoid?: string;
  parentMoid?: string;
  accountMoid?: string;
}

interface ParsedSwitchProfile {
  moid: string;
  name: string;
  switchId: IntersightFabricId;
  clusterProfileMoid?: string;
  assignedSwitchMoid?: string;
  associatedSwitchMoid?: string;
  accountMoid?: string;
}

interface ParsedClusterProfile {
  moid: string;
  name: string;
  switchProfileMoids: string[];
  switchProfilesCount?: number;
  accountMoid?: string;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function firstValue(value: unknown): unknown {
  return Array.isArray(value) ? value[0] : value;
}

function readRawPath(row: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(row, path)) return row[path];
  const parts = path.split(".");
  let cur: unknown = row;
  for (const part of parts) {
    if (!isObject(cur)) {
      cur = undefined;
      break;
    }
    cur = cur[part];
  }
  if (cur !== undefined) return cur;
  if (path.includes("{}")) {
    const withoutBraces = path.replace(/\{\}/g, "");
    if (Object.hasOwn(row, withoutBraces)) return row[withoutBraces];
  }
  return undefined;
}

function text(
  row: Record<string, unknown>,
  ...paths: string[]
): string | undefined {
  for (const path of paths) {
    const raw = firstValue(readRawPath(row, path));
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (trimmed && trimmed.length <= 512) return trimmed;
    } else if (typeof raw === "number" && Number.isFinite(raw)) {
      return String(raw);
    }
  }
  return undefined;
}

function integer(
  row: Record<string, unknown>,
  ...paths: string[]
): number | undefined {
  const s = text(row, ...paths);
  if (s === undefined || !/^-?\d+$/.test(s)) return undefined;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : undefined;
}

function stringList(
  row: Record<string, unknown>,
  ...paths: string[]
): string[] {
  for (const path of paths) {
    const raw = readRawPath(row, path);
    if (raw === undefined) continue;
    const arr = Array.isArray(raw) ? raw : [raw];
    const values = arr
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (typeof item === "number" && Number.isFinite(item))
          return String(item);
        return "";
      })
      .filter((s) => s.length > 0 && s.length <= 512);
    if (values.length) return values;
  }
  return [];
}

function parseSwitchId(
  raw: string | undefined,
): IntersightFabricId | undefined {
  if (!raw) return undefined;
  const upper = raw.trim().toUpperCase();
  if (upper === "A" || upper === "B") return upper;
  return undefined;
}

function parseTimestamp(value: unknown): number {
  const first = firstValue(value);
  if (typeof first === "number") return first;
  if (typeof first !== "string" || !first.trim()) return NaN;
  const trimmed = first.trim();
  const num = Number(trimmed);
  if (Number.isFinite(num)) return num;
  const parsed = Date.parse(trimmed);
  return Number.isFinite(parsed) ? parsed / 1000 : NaN;
}

function rowTime(row: Record<string, unknown>): number {
  const candidates = [row._time, row.updated_at, row.ModTime, row.time];
  for (const candidate of candidates) {
    const ts = parseTimestamp(candidate);
    if (Number.isFinite(ts)) return ts;
  }
  return NaN;
}

function validScope(scope: unknown): scope is string {
  return (
    typeof scope === "string" &&
    SCOPE_RE.test(scope) &&
    !UNMAPPED_SCOPE_RE.test(scope)
  );
}

function validWindow(earliest: number, latest: number): boolean {
  return (
    Number.isFinite(earliest) &&
    Number.isFinite(latest) &&
    earliest >= 0 &&
    latest > earliest &&
    latest <= MAX_EPOCH_SECONDS
  );
}

function isDown(operState: string | undefined): boolean {
  return !!operState && DOWN_STATES.has(operState.trim().toLowerCase());
}

function extractEsxiVmnics(
  row: Record<string, unknown>,
  out: ParsedEsxiVmnic[],
): void {
  const rowType = text(row, "row_type");
  const source = text(row, "source");
  const sourcetype = text(row, "sourcetype");
  const rowHost = text(row, "host", "hypervisor", "hypervisor_name");

  if (rowType === "esxi_vmnic" || source === "esxi_vmnic") {
    const vmnic = text(row, "vmnic", "device", "interface");
    const mac = normalizeMac(text(row, "mac", "MacAddress"));
    if (vmnic && /^vmnic\d+$/i.test(vmnic) && mac) {
      out.push({ vmnic: vmnic.toLowerCase(), mac, host: rowHost });
    }
    return;
  }

  if (sourcetype === "vmware:inv:hostsystem") {
    const hostName = text(row, "hypervisor_name", "changeSet.name", "host");
    const rawPnic =
      readRawPath(row, "changeSet.config.network.pnic.PhysicalNic") ??
      readRawPath(row, "changeSet.config.network.pnic") ??
      readRawPath(row, "pnic");
    const items = Array.isArray(rawPnic)
      ? rawPnic
      : isObject(rawPnic) && Array.isArray(rawPnic.PhysicalNic)
        ? rawPnic.PhysicalNic
        : [];
    for (const item of items) {
      if (!isObject(item)) continue;
      const dev = text(item, "device");
      const mac = normalizeMac(text(item, "mac"));
      if (dev && /^vmnic\d+$/i.test(dev) && mac) {
        out.push({ vmnic: dev.toLowerCase(), mac, host: hostName });
      }
    }
    return;
  }

  if (
    sourcetype === "cisco:dc:aci:class" &&
    text(row, "component") === "compHpNic"
  ) {
    const vmnic = text(row, "name", "displayName");
    const mac = normalizeMac(text(row, "mac"));
    if (vmnic && /^vmnic\d+$/i.test(vmnic) && mac) {
      out.push({ vmnic: vmnic.toLowerCase(), mac, host: rowHost });
    }
    return;
  }

  if (rowType === "link" && text(row, "link_kind") === "uplink") {
    const vmnic = text(row, "a_interface", "uplink");
    const mac = normalizeMac(text(row, "mac"));
    if (vmnic && /^vmnic\d+$/i.test(vmnic) && mac) {
      out.push({ vmnic: vmnic.toLowerCase(), mac, host: rowHost });
    }
  }
}

function isIntersightFiHop(
  hop: TraceHop,
  adjacentVswitch: TraceHop | undefined,
  switchProfileNames: ReadonlySet<string>,
): boolean {
  if (hop.kind !== "switch" || hop.evidence !== "inferred") return false;
  const label = hop.label.trim();
  const detail = (hop.detail ?? "").trim();
  const combined = `${label} ${detail} ${hop.device ?? ""} ${(hop.alternatives ?? []).map((a) => `${a.device} ${a.label}`).join(" ")}`;

  if (
    /fabric interconnect|\bFI\b|\bucs-fi\b|\bfi[-_]?[ab]\b|network_device/i.test(
      combined,
    )
  ) {
    return true;
  }
  if (
    (hop.device && switchProfileNames.has(hop.device.toLowerCase())) ||
    switchProfileNames.has(label.toLowerCase()) ||
    (hop.alternatives ?? []).some(
      (a) =>
        switchProfileNames.has(a.device.toLowerCase()) ||
        switchProfileNames.has(a.label.toLowerCase()),
    )
  ) {
    return true;
  }
  if (
    adjacentVswitch &&
    /\bvmnic\d+\b/i.test(
      `${adjacentVswitch.out ?? ""} ${adjacentVswitch.in ?? ""}`,
    ) &&
    /\bhost uplinks\b/i.test(detail) &&
    !/\b(leaf|spine)\b/i.test(label)
  ) {
    return true;
  }
  return false;
}

function adjacentVirtualSwitch(
  hops: readonly TraceHop[],
  index: number,
): TraceHop | undefined {
  const prev = index > 0 ? hops[index - 1] : undefined;
  if (prev?.kind === "virtual_switch") return prev;
  const next = index + 1 < hops.length ? hops[index + 1] : undefined;
  if (next?.kind === "virtual_switch") return next;
  return undefined;
}

function vswitchHostAndVmnics(vswitch: TraceHop | undefined): {
  host?: string;
  vmnics: Set<string>;
} {
  const vmnics = new Set<string>();
  if (!vswitch) return { vmnics };
  const portText = `${vswitch.out ?? ""} ${vswitch.in ?? ""} ${vswitch.seen.join(" ")}`;
  for (const m of portText.matchAll(/\b(vmnic\d+)\b/gi)) {
    vmnics.add(m[1].toLowerCase());
  }
  const hostMatch = /\bon\s+([A-Za-z0-9._-]+)\b/.exec(vswitch.detail ?? "");
  return {
    host: hostMatch?.[1],
    vmnics,
  };
}

function hopInlineVmnics(hop: TraceHop, vswitch?: TraceHop): ParsedEsxiVmnic[] {
  const out: ParsedEsxiVmnic[] = [];
  const texts = [
    ...hop.seen,
    hop.detail ?? "",
    ...(vswitch ? [...vswitch.seen, vswitch.detail ?? ""] : []),
  ];
  const pairRe =
    /\b(vmnic\d+)\s*[([]\s*((?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})\s*[)\]]/gi;
  for (const t of texts) {
    for (const match of t.matchAll(pairRe)) {
      const mac = normalizeMac(match[2]);
      if (mac) out.push({ vmnic: match[1].toLowerCase(), mac });
    }
  }
  return out;
}

function domainCompatible(
  aReg?: string,
  bReg?: string,
  aAcct?: string,
  bAcct?: string,
): boolean {
  if (aReg && bReg && aReg !== bReg) return false;
  if (aAcct && bAcct && aAcct !== bAcct) return false;
  return true;
}

function markNotCovered(
  hop: TraceHop,
  reason: string,
  coverage: "not_covered" | "ambiguous_mac" = "not_covered",
): IntersightTraceHop {
  const annotation: IntersightHopAnnotation = {
    coverage,
    redundancy: "not_covered",
    fabrics: [],
    pins: [],
    basis: "inventory_pinning",
    reason,
  };
  return { ...hop, intersight: annotation };
}

/**
 * Annotate inferred UCS Fabric Interconnect hops with inventory pinning
 * (`hop.intersight`) when Cisco Intersight `adapterHostEthInterface` MACs match
 * ESXi `vmnic`s and resolve unambiguously to `etherPhysicalPort` and/or
 * `etherPortChannel` objects. Preserves the hop's existing evidence class
 * (e.g. `inferred`); inventory pinning never upgrades a hop to packet-`observed`.
 *
 * Emits single-fabric redundancy flags (`singleFabricFlag`) for Blast Radius
 * Impact when pinning resolves to only fabric A or only fabric B.
 * Fails closed on ambiguous MACs and marks missing telemetry `not_covered`
 * without ever inventing hops.
 */
export function attachIntersightFiHops(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  opts: IntersightAttachOptions,
): IntersightTraceHop[] {
  if (hops.length === 0) return [];

  if (!validScope(opts.scope) || !validWindow(opts.earliest, opts.latest)) {
    return hops.map((hop) =>
      isIntersightFiHop(hop, undefined, new Set())
        ? markNotCovered(
            hop,
            "Missing or unverified routing scope or time window for Intersight pinning.",
          )
        : hop,
    );
  }

  const esxiVmnics: ParsedEsxiVmnic[] = [];
  const hostEthByMac = new Map<string, ParsedAdapterHostEth[]>();
  const physicalPorts: ParsedEtherPhysicalPort[] = [];
  const portChannels: ParsedEtherPortChannel[] = [];
  const switchProfiles: ParsedSwitchProfile[] = [];
  const clusterProfiles: ParsedClusterProfile[] = [];

  for (const raw of rows) {
    if (!isObject(raw)) continue;
    const st = text(raw, "sourcetype");
    if (st === INTERSIGHT_FORBIDDEN_SOURCETYPE) continue;

    const rowScope = text(raw, "scope");
    if (rowScope !== undefined && rowScope !== opts.scope) continue;

    const ts = rowTime(raw);
    if (!Number.isFinite(ts) || ts < opts.earliest || ts > opts.latest) {
      continue;
    }

    extractEsxiVmnics(raw, esxiVmnics);

    const src = text(raw, "source");
    const objType = text(raw, "ObjectType");

    if (st && NETWORK_SOURCETYPE_SET.has(st)) {
      if (
        src === "adapterHostEthInterface" ||
        objType === "adapter.HostEthInterface"
      ) {
        const mac = normalizeMac(text(raw, "MacAddress"));
        const moid = text(raw, "Moid");
        if (!mac || !moid) continue;

        let switchId = parseSwitchId(
          text(raw, "Vethernet.NetworkElement.SwitchId"),
        );
        let pinnedSlotId = integer(raw, "Vethernet.PinnedInterface.SlotId");
        let pinnedPortId = integer(raw, "Vethernet.PinnedInterface.PortId");
        const pinnedMoid = text(raw, "Vethernet.PinnedInterface.Moid");
        const pinnedDn = text(raw, "Vethernet.PinnedInterfaceDn");
        let portChannelId = integer(
          raw,
          "Vethernet.BoundInterface.PortChannelId",
        );

        let ambiguous = false;
        const extSwitches = [
          ...new Set(
            stringList(
              raw,
              "AdapterUnit.ExtEthIfs{}.SwitchId",
              "AdapterUnit.ExtEthIfs.SwitchId",
            )
              .map(parseSwitchId)
              .filter((x): x is IntersightFabricId => !!x),
          ),
        ];
        if (!switchId) {
          if (extSwitches.length === 1) switchId = extSwitches[0];
          else if (extSwitches.length > 1) ambiguous = true;
        }

        const extSlots = stringList(
          raw,
          "AdapterUnit.ExtEthIfs{}.SlotId",
          "AdapterUnit.ExtEthIfs.SlotId",
        );
        const extPorts = stringList(
          raw,
          "AdapterUnit.ExtEthIfs{}.PortId",
          "AdapterUnit.ExtEthIfs.PortId",
        );
        const extPcs = stringList(
          raw,
          "AdapterUnit.ExtEthIfs{}.PortChannelId",
          "AdapterUnit.ExtEthIfs.PortChannelId",
        );

        // Fallback to ExtEthIfs only when Vethernet lacks coordinates and ExtEthIfs is unambiguous.
        if (pinnedSlotId === undefined && pinnedPortId === undefined) {
          const uniqueSlot = [...new Set(extSlots)];
          const uniquePort = [...new Set(extPorts)];
          if (
            uniqueSlot.length === 1 &&
            uniquePort.length === 1 &&
            /^\d+$/.test(uniqueSlot[0]) &&
            /^\d+$/.test(uniquePort[0])
          ) {
            pinnedSlotId = Number(uniqueSlot[0]);
            pinnedPortId = Number(uniquePort[0]);
          } else if (uniqueSlot.length > 1 || uniquePort.length > 1) {
            ambiguous = true;
          }
        }
        if (portChannelId === undefined) {
          const uniquePc = [...new Set(extPcs)];
          if (uniquePc.length === 1 && /^\d+$/.test(uniquePc[0])) {
            portChannelId = Number(uniquePc[0]);
          } else if (uniquePc.length > 1) {
            ambiguous = true;
          }
        }

        const entry: ParsedAdapterHostEth = {
          moid,
          mac,
          name: text(raw, "Name"),
          operState: text(raw, "OperState"),
          switchId,
          pinnedMoid,
          pinnedSlotId,
          pinnedPortId,
          pinnedDn,
          portChannelId,
          regDeviceMoid: text(raw, "RegisteredDevice.Moid"),
          accountMoid: text(raw, "AccountMoid"),
          ambiguous,
          ts,
        };
        const list = hostEthByMac.get(mac) ?? [];
        list.push(entry);
        hostEthByMac.set(mac, list);
      } else if (
        src === "etherPhysicalPort" ||
        objType === "ether.PhysicalPort"
      ) {
        const moid = text(raw, "Moid");
        const switchId = parseSwitchId(text(raw, "SwitchId"));
        if (!moid || !switchId) continue;
        physicalPorts.push({
          moid,
          switchId,
          slotId: integer(raw, "SlotId"),
          portId: integer(raw, "PortId"),
          portChannelId: integer(raw, "PortChannelId"),
          dn: text(raw, "Dn"),
          operState: text(raw, "OperState"),
          regDeviceMoid: text(raw, "RegisteredDevice.Moid"),
          parentMoid: text(raw, "Parent.Moid", "DeviceMoId"),
          accountMoid: text(raw, "AccountMoid"),
        });
      } else if (
        src === "etherPortChannel" ||
        objType === "ether.PortChannel"
      ) {
        const moid = text(raw, "Moid");
        const switchId = parseSwitchId(text(raw, "SwitchId"));
        const portChannelId = integer(raw, "PortChannelId");
        if (!moid || !switchId || portChannelId === undefined) continue;
        portChannels.push({
          moid,
          switchId,
          portChannelId,
          name: text(raw, "Name"),
          dn: text(raw, "Dn"),
          operState: text(raw, "OperState"),
          regDeviceMoid: text(raw, "RegisteredDevice.Moid"),
          parentMoid: text(raw, "Parent.Moid", "DeviceMoId"),
          accountMoid: text(raw, "AccountMoid"),
        });
      }
    } else if (st === INTERSIGHT_PROFILE_SOURCETYPE) {
      if (src === "fabricSwitchProfile" || objType === "fabric.SwitchProfile") {
        const moid = text(raw, "Moid");
        const name = text(raw, "Name");
        const switchId = parseSwitchId(text(raw, "SwitchId"));
        if (!moid || !name || !switchId) continue;
        switchProfiles.push({
          moid,
          name,
          switchId,
          clusterProfileMoid: text(raw, "SwitchClusterProfile.Moid"),
          assignedSwitchMoid: text(raw, "AssignedSwitch.Moid"),
          associatedSwitchMoid: text(raw, "AssociatedSwitch.Moid"),
          accountMoid: text(raw, "AccountMoid"),
        });
      } else if (
        src === "fabricSwitchClusterProfile" ||
        objType === "fabric.SwitchClusterProfile"
      ) {
        const moid = text(raw, "Moid");
        const name = text(raw, "Name");
        if (!moid || !name) continue;
        const rawProfiles = readRawPath(raw, "SwitchProfiles");
        const fromObjects = Array.isArray(rawProfiles)
          ? rawProfiles
              .map((p) => (isObject(p) ? text(p, "Moid") : undefined))
              .filter((x): x is string => !!x)
          : [];
        const fromFlat = stringList(
          raw,
          "SwitchProfiles{}.Moid",
          "SwitchProfiles.Moid",
        );
        clusterProfiles.push({
          moid,
          name,
          switchProfileMoids: [...new Set([...fromObjects, ...fromFlat])],
          switchProfilesCount: integer(raw, "SwitchProfilesCount"),
          accountMoid: text(raw, "AccountMoid"),
        });
      }
    }
  }

  // Deduplicate repeated polls of identical physical ports & port channels,
  // while flagging conflicting Moids on the same port coordinate as ambiguous.
  const dedupedPhysPorts = new Map<string, ParsedEtherPhysicalPort>();
  const ambiguousPhysPortMoids = new Set<string>();
  const physCoords = new Map<string, Set<string>>();
  for (const p of physicalPorts) {
    const prev = dedupedPhysPorts.get(p.moid);
    if (
      prev &&
      (prev.switchId !== p.switchId ||
        prev.slotId !== p.slotId ||
        prev.portId !== p.portId ||
        prev.dn !== p.dn)
    ) {
      ambiguousPhysPortMoids.add(p.moid);
    }
    dedupedPhysPorts.set(p.moid, p);
    if (p.slotId !== undefined && p.portId !== undefined) {
      const ck = `${p.accountMoid ?? ""}|${p.regDeviceMoid ?? ""}|${p.switchId}|${p.slotId}|${p.portId}`;
      const set = physCoords.get(ck) ?? new Set<string>();
      set.add(p.moid);
      physCoords.set(ck, set);
    }
  }
  const uniquePhysPorts = [...dedupedPhysPorts.values()];

  const dedupedPortChannels = new Map<string, ParsedEtherPortChannel>();
  const ambiguousPcMoids = new Set<string>();
  const pcCoords = new Map<string, Set<string>>();
  for (const pc of portChannels) {
    const prev = dedupedPortChannels.get(pc.moid);
    if (
      prev &&
      (prev.switchId !== pc.switchId ||
        prev.portChannelId !== pc.portChannelId ||
        prev.dn !== pc.dn)
    ) {
      ambiguousPcMoids.add(pc.moid);
    }
    dedupedPortChannels.set(pc.moid, pc);
    const ck = `${pc.accountMoid ?? ""}|${pc.regDeviceMoid ?? ""}|${pc.switchId}|${pc.portChannelId}`;
    const set = pcCoords.get(ck) ?? new Set<string>();
    set.add(pc.moid);
    pcCoords.set(ck, set);
  }
  const uniquePortChannels = [...dedupedPortChannels.values()];

  const switchProfileByMoid = new Map<string, ParsedSwitchProfile>();
  for (const sp of switchProfiles) switchProfileByMoid.set(sp.moid, sp);
  const switchProfileNames = new Set(
    [...switchProfileByMoid.values()].map((sp) => sp.name.toLowerCase()),
  );
  const clusterProfileByMoid = new Map<string, ParsedClusterProfile>();
  for (const cp of clusterProfiles) clusterProfileByMoid.set(cp.moid, cp);

  // Detect ambiguous MACs in adapterHostEthInterface rows.
  const resolvedHostEthByMac = new Map<string, ParsedAdapterHostEth>();
  const ambiguousMacs = new Set<string>();
  for (const [mac, entries] of hostEthByMac) {
    if (entries.some((e) => e.ambiguous)) {
      ambiguousMacs.add(mac);
      continue;
    }
    const distinctMoids = new Set(entries.map((e) => e.moid));
    if (distinctMoids.size > 1) {
      ambiguousMacs.add(mac);
      continue;
    }
    const pinSignatures = new Set(
      entries.map(
        (e) =>
          `${e.switchId ?? ""}|${e.pinnedMoid ?? ""}|${e.pinnedSlotId ?? ""}|${e.pinnedPortId ?? ""}|${e.pinnedDn ?? ""}|${e.portChannelId ?? ""}|${e.regDeviceMoid ?? ""}`,
      ),
    );
    if (pinSignatures.size > 1) {
      ambiguousMacs.add(mac);
      continue;
    }
    // Rows arrive newest first; keep the newest poll, first row on ties.
    const newest = entries.reduce((best, e) => (e.ts > best.ts ? e : best));
    resolvedHostEthByMac.set(mac, newest);
  }

  return hops.map((hop, idx) => {
    const vswitch = adjacentVirtualSwitch(hops, idx);
    if (!isIntersightFiHop(hop, vswitch, switchProfileNames)) {
      return hop;
    }

    const { host: vswitchHost, vmnics: vswitchVmnics } =
      vswitchHostAndVmnics(vswitch);
    // Inventory vmnics are host-wide; without a known host they could belong
    // to any ESXi host, so only hop-inline vmnic(MAC) pairs are usable.
    const hostScopedEsxi = vswitchHost
      ? esxiVmnics.filter(
          (item) =>
            !!item.host &&
            item.host.toLowerCase() === vswitchHost.toLowerCase(),
        )
      : [];
    const fromHostInventory = hostScopedEsxi.length > 0;
    const relevantVmnics = fromHostInventory
      ? hostScopedEsxi
      : hopInlineVmnics(hop, vswitch);

    if (relevantVmnics.length === 0) {
      return markNotCovered(
        hop,
        "No ESXi vmnic MAC bindings available to match against Intersight adapterHostEthInterface.",
      );
    }

    // Check ESXi-side ambiguity: one (host, vmnic) claiming multiple MACs,
    // or one MAC claimed by multiple distinct vmnic names.
    const macsByVmnic = new Map<string, Set<string>>();
    const vmnicsByMac = new Map<string, Set<string>>();
    for (const item of relevantVmnics) {
      const key = `${(item.host ?? "").toLowerCase()}|${item.vmnic}`;
      const mset = macsByVmnic.get(key) ?? new Set<string>();
      mset.add(item.mac);
      macsByVmnic.set(key, mset);

      const vset = vmnicsByMac.get(item.mac) ?? new Set<string>();
      vset.add(key);
      vmnicsByMac.set(item.mac, vset);
    }
    if (
      [...macsByVmnic.values()].some((s) => s.size > 1) ||
      [...vmnicsByMac.values()].some((s) => s.size > 1)
    ) {
      return markNotCovered(
        hop,
        "Ambiguous ESXi vmnic-to-MAC mapping; failing closed without upgrading FI hop.",
        "ambiguous_mac",
      );
    }

    const uniqueBindings = [
      ...new Map(
        relevantVmnics.map((item) => [`${item.vmnic}|${item.mac}`, item]),
      ).values(),
    ];

    if (uniqueBindings.some((b) => ambiguousMacs.has(b.mac))) {
      return markNotCovered(
        hop,
        "Ambiguous Intersight adapterHostEthInterface MAC maps to multiple vNICs or FI ports; failing closed.",
        "ambiguous_mac",
      );
    }

    const knownVmnicNames = new Set(uniqueBindings.map((b) => b.vmnic));
    const unresolvedVmnics: string[] = [...vswitchVmnics].filter(
      (v) => !knownVmnicNames.has(v),
    );
    const confirmedDownVmnics: string[] = [];

    const pins: IntersightPinDetail[] = [];
    for (const binding of uniqueBindings) {
      const hostEth = resolvedHostEthByMac.get(binding.mac);
      if (!hostEth || !hostEth.switchId) {
        unresolvedVmnics.push(binding.vmnic);
        continue;
      }
      if (isDown(hostEth.operState)) {
        confirmedDownVmnics.push(binding.vmnic);
        continue;
      }

      // Match etherPhysicalPort
      const matchedPhys = uniquePhysPorts.filter((p) => {
        if (
          !domainCompatible(
            hostEth.regDeviceMoid,
            p.regDeviceMoid,
            hostEth.accountMoid,
            p.accountMoid,
          )
        ) {
          return false;
        }
        if (hostEth.pinnedMoid && p.moid === hostEth.pinnedMoid) return true;
        if (hostEth.pinnedDn && p.dn === hostEth.pinnedDn) return true;
        if (
          p.switchId === hostEth.switchId &&
          hostEth.pinnedSlotId !== undefined &&
          hostEth.pinnedPortId !== undefined &&
          p.slotId === hostEth.pinnedSlotId &&
          p.portId === hostEth.pinnedPortId
        ) {
          return true;
        }
        return false;
      });

      if (matchedPhys.length > 1) {
        return markNotCovered(
          hop,
          `Ambiguous MAC ${binding.mac} matched multiple Intersight etherPhysicalPort records; failing closed.`,
          "ambiguous_mac",
        );
      }
      if (
        matchedPhys.some((p) => {
          if (ambiguousPhysPortMoids.has(p.moid)) return true;
          if (p.slotId !== undefined && p.portId !== undefined) {
            const ck = `${p.accountMoid ?? ""}|${p.regDeviceMoid ?? ""}|${p.switchId}|${p.slotId}|${p.portId}`;
            if ((physCoords.get(ck)?.size ?? 0) > 1) return true;
          }
          return false;
        })
      ) {
        return markNotCovered(
          hop,
          `Ambiguous etherPhysicalPort identity for MAC ${binding.mac}; failing closed.`,
          "ambiguous_mac",
        );
      }

      const phys = matchedPhys[0];
      const activePhys = phys && !isDown(phys.operState) ? phys : undefined;

      const pcId = hostEth.portChannelId ?? activePhys?.portChannelId;
      const matchedPcs =
        pcId !== undefined
          ? uniquePortChannels.filter(
              (pc) =>
                pc.switchId === hostEth.switchId &&
                pc.portChannelId === pcId &&
                domainCompatible(
                  hostEth.regDeviceMoid,
                  pc.regDeviceMoid,
                  hostEth.accountMoid,
                  pc.accountMoid,
                ),
            )
          : [];

      if (matchedPcs.length > 1) {
        return markNotCovered(
          hop,
          `Ambiguous MAC ${binding.mac} matched multiple Intersight etherPortChannel records; failing closed.`,
          "ambiguous_mac",
        );
      }
      if (
        matchedPcs.some((pc) => {
          if (ambiguousPcMoids.has(pc.moid)) return true;
          const ck = `${pc.accountMoid ?? ""}|${pc.regDeviceMoid ?? ""}|${pc.switchId}|${pc.portChannelId}`;
          return (pcCoords.get(ck)?.size ?? 0) > 1;
        })
      ) {
        return markNotCovered(
          hop,
          `Ambiguous etherPortChannel identity for MAC ${binding.mac}; failing closed.`,
          "ambiguous_mac",
        );
      }

      const pc = matchedPcs[0];
      const activePc = pc && !isDown(pc.operState) ? pc : undefined;

      // Require at least one active etherPhysicalPort or etherPortChannel match.
      // Missing port/port-channel records leave the vmnic unresolved; explicit
      // down states confirm the uplink is inactive without blaming missing data.
      if (!activePhys && !activePc) {
        if (!phys && !pc) {
          unresolvedVmnics.push(binding.vmnic);
        } else {
          confirmedDownVmnics.push(binding.vmnic);
        }
        continue;
      }

      // Correlate fabricSwitchProfile & fabricSwitchClusterProfile if available.
      const switchMoid = activePhys?.parentMoid ?? activePc?.parentMoid;
      const matchingProfiles = [...switchProfileByMoid.values()].filter(
        (sp) => {
          if (sp.switchId !== hostEth.switchId) return false;
          if (
            !domainCompatible(
              undefined,
              undefined,
              hostEth.accountMoid,
              sp.accountMoid,
            )
          ) {
            return false;
          }
          if (
            switchMoid &&
            (sp.associatedSwitchMoid || sp.assignedSwitchMoid) &&
            sp.associatedSwitchMoid !== switchMoid &&
            sp.assignedSwitchMoid !== switchMoid
          ) {
            return false;
          }
          return true;
        },
      );
      const profile =
        matchingProfiles.length === 1 ? matchingProfiles[0] : undefined;
      const cluster = profile?.clusterProfileMoid
        ? clusterProfileByMoid.get(profile.clusterProfileMoid)
        : undefined;

      pins.push({
        vmnic: binding.vmnic,
        mac: binding.mac,
        switchId: hostEth.switchId,
        ...(activePhys?.slotId !== undefined
          ? { slotId: activePhys.slotId }
          : hostEth.pinnedSlotId !== undefined
            ? { slotId: hostEth.pinnedSlotId }
            : {}),
        ...(activePhys?.portId !== undefined
          ? { portId: activePhys.portId }
          : hostEth.pinnedPortId !== undefined
            ? { portId: hostEth.pinnedPortId }
            : {}),
        ...(pcId !== undefined ? { portChannelId: pcId } : {}),
        ...(activePc?.name ? { portChannelName: activePc.name } : {}),
        ...((activePhys?.dn ?? hostEth.pinnedDn)
          ? { physicalPortDn: activePhys?.dn ?? hostEth.pinnedDn }
          : {}),
        ...(profile ? { switchProfileName: profile.name } : {}),
        ...(cluster ? { clusterProfileName: cluster.name } : {}),
      });
    }

    if (pins.length === 0) {
      return markNotCovered(
        hop,
        "No matching active Intersight adapterHostEthInterface + etherPhysicalPort/etherPortChannel telemetry found.",
      );
    }

    const fabrics = [...new Set(pins.map((p) => p.switchId))].sort() as
      ["A"] | ["B"] | ["A", "B"];
    const uniqueUnresolved = [...new Set(unresolvedVmnics)].sort();
    const allVmnicsResolved = uniqueUnresolved.length === 0;
    // Every resolved host vmnic on one fabric means the vSwitch uplinks (a
    // subset) are too. Dual-fabric must come from this vSwitch's own uplinks:
    // another vSwitch's vmnic on the other FI gives this path no redundancy.
    const singleFabric = fabrics.length === 1 && allVmnicsResolved;
    const uplinkPins =
      vswitchVmnics.size > 0
        ? pins.filter((p) => p.vmnic && vswitchVmnics.has(p.vmnic))
        : fromHostInventory
          ? []
          : pins;
    const uplinkFabricCount = new Set(uplinkPins.map((p) => p.switchId)).size;
    const dualFabric = uplinkFabricCount === 2;
    const uplinksUnknown = vswitchVmnics.size === 0 && fromHostInventory;
    const presentFabric = fabrics[0];
    const missingFabric: IntersightFabricId = presentFabric === "A" ? "B" : "A";

    const singleFabricFlag: IntersightRedundancyFlag | undefined = singleFabric
      ? {
          status: "single_fabric",
          presentFabric,
          missingFabric,
          blastRadiusSeverity: "outage",
          risk: "outage_risk",
          degraded: true,
          reason: `All host vmnics resolved and pin only to Fabric Interconnect ${presentFabric}; ${
            confirmedDownVmnics.length > 0
              ? `uplink(s) ${confirmedDownVmnics.join(", ")} are down and `
              : ""
          }no active FI-${missingFabric} pin verified (inventory pinning, not packet observation).`,
        }
      : undefined;

    const pinSummaries = pins.map((p) => {
      const portLabel =
        p.slotId !== undefined && p.portId !== undefined
          ? `Eth${p.slotId}/${p.portId}`
          : undefined;
      const pcLabel =
        p.portChannelId !== undefined ? `Po${p.portChannelId}` : undefined;
      const iface = [portLabel, pcLabel].filter(Boolean).join("/");
      const fiLabel = p.switchProfileName ?? `FI-${p.switchId}`;
      return `${fiLabel} ${iface || "pinned"} (${p.vmnic ?? p.mac})`;
    });

    const seenSet = new Set([...hop.seen, ...pinSummaries]);
    const sourcesSet = new Set([...hop.sources, "Cisco Intersight"]);
    const uplinkLabel = [...vswitchVmnics].sort().join(", ");
    const partialReason =
      !singleFabric && !dualFabric
        ? uplinksUnknown
          ? "Host vmnics pin to FI-A and FI-B, but the adjacent vSwitch uplinks are unknown; dual-fabric redundancy for this path is unverified."
          : fabrics.length === 2
            ? `Host vmnics pin to FI-A and FI-B, but vSwitch uplink(s) ${uplinkLabel || "(none listed)"} do not resolve to both fabrics; other vmnics may serve a different vSwitch, so dual-fabric redundancy for this path is unverified.`
            : `Resolved vmnics pin to FI-${presentFabric} only, but ${uniqueUnresolved.join(", ")} lack complete ESXi/Intersight pinning telemetry; single-fabric status is unverified.`
        : !allVmnicsResolved
          ? `Dual-fabric pinning observed across FI-A and FI-B, though ${uniqueUnresolved.join(", ")} lack complete ESXi/Intersight pinning telemetry.`
          : undefined;
    const redundancyNote = singleFabric
      ? `Single-fabric pinning (FI-${presentFabric} only): no redundant FI-${missingFabric} path verified; FI-${presentFabric} failure poses an outage risk.`
      : (partialReason ?? "Dual-fabric pinning verified across FI-A and FI-B.");

    const detailParts = [
      hop.detail,
      `Intersight inventory pinning: ${pinSummaries.join("; ")}`,
      redundancyNote,
      "Inventory pinning from Cisco Intersight (not packet observation).",
    ].filter(Boolean);

    const redundancy: IntersightHopAnnotation["redundancy"] = dualFabric
      ? "dual_fabric"
      : singleFabric
        ? "single_fabric"
        : "partial";
    const coverage: IntersightHopAnnotation["coverage"] =
      allVmnicsResolved && redundancy !== "partial" ? "covered" : "partial";

    const annotation: IntersightHopAnnotation = {
      coverage,
      redundancy,
      ...(singleFabricFlag ? { singleFabricFlag } : {}),
      fabrics,
      pins,
      basis: "inventory_pinning",
      ...(partialReason ? { reason: partialReason } : {}),
    };

    const inInterfaces = [
      ...new Set(
        pins
          .map((p) =>
            p.slotId !== undefined && p.portId !== undefined
              ? `FI-${p.switchId} Eth${p.slotId}/${p.portId}`
              : p.portChannelId !== undefined
                ? `FI-${p.switchId} Po${p.portChannelId}`
                : undefined,
          )
          .filter((x): x is string => !!x),
      ),
    ];

    return {
      ...hop,
      sources: [...sourcesSet],
      seen: [...seenSet],
      ...(!hop.in && inInterfaces.length
        ? { in: inInterfaces.join(", ") }
        : {}),
      detail: detailParts.join(" · "),
      intersight: annotation,
    };
  });
}

/** Extract single-fabric Blast Radius risk flags from annotated TraceHops. */
export function extractIntersightRedundancyFlags(
  hops: readonly IntersightTraceHop[],
): IntersightRedundancyFlag[] {
  return hops
    .map((h) => h.intersight?.singleFabricFlag)
    .filter((f): f is IntersightRedundancyFlag => !!f);
}
