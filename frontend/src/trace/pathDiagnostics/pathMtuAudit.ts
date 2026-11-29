import { normalizeIp } from "../../data/evidence";
import type { TraceHop } from "../../data/pathTrace";
import { DIAGNOSTIC_DEFAULT_MAX_ROWS } from "./search";
import type {
  DiagnosticScopeOptions,
  DiagnosticTraceHop,
  HopMtuAnnotation,
  HopMtuReading,
  IcmpPtbObservation,
  PathMtuAuditResult,
  TcpStallObservation,
} from "./types";

const MAX_MTU = 65535;
const MIN_MTU = 68;
/** Cisco 9216 vs IEEE/VMware 9000 jumbo conventions on the same hop are not a mismatch. */
const JUMBO_FAMILY_MIN_MTU = 9000;
const JUMBO_FAMILY_SPREAD_BYTES = 256;
const UNMAPPED_SCOPE_RE = /^(unmapped|unknown|reserved)(:|$)/i;
const SCOPE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}$/;

function sameInterface(a: HopMtuReading, b: HopMtuReading): boolean {
  if (a.sourceKind === "vmware_vds" && b.sourceKind === "vmware_vds") {
    return a.device.trim().toLowerCase() === b.device.trim().toLowerCase();
  }
  const aIface = canonicalIface(a.interfaceName);
  const bIface = canonicalIface(b.interfaceName);
  if (aIface && bIface) {
    if (aIface !== bIface) return false;
    if (a.ifIndex && b.ifIndex && a.ifIndex !== b.ifIndex) return false;
    return true;
  }
  if (a.ifIndex && b.ifIndex) {
    return a.ifIndex === b.ifIndex;
  }
  return false;
}

function intraHopMtuMismatch(readings: readonly HopMtuReading[]): boolean {
  if (readings.length < 2) return false;
  for (let i = 0; i < readings.length; i++) {
    for (let j = i + 1; j < readings.length; j++) {
      const a = readings[i];
      const b = readings[j];
      if (!sameInterface(a, b)) continue;
      if (a.mtu === b.mtu) continue;
      if (a.sourceKind === b.sourceKind) return true;
      const min = Math.min(a.mtu, b.mtu);
      const max = Math.max(a.mtu, b.mtu);
      if (
        min >= JUMBO_FAMILY_MIN_MTU &&
        max - min <= JUMBO_FAMILY_SPREAD_BYTES
      ) {
        continue;
      }
      return true;
    }
  }
  return false;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function firstValue(value: unknown): unknown {
  return Array.isArray(value) ? value[0] : value;
}

function readPath(row: Record<string, unknown>, path: string): unknown {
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
  return cur;
}

function text(
  row: Record<string, unknown>,
  ...paths: string[]
): string | undefined {
  for (const path of paths) {
    const raw = firstValue(readPath(row, path));
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (trimmed && trimmed.length <= 512) return trimmed;
    } else if (typeof raw === "number" && Number.isFinite(raw)) {
      return String(raw);
    }
  }
  return undefined;
}

function finiteNumber(
  row: Record<string, unknown>,
  ...paths: string[]
): number | undefined {
  for (const path of paths) {
    const raw = firstValue(readPath(row, path));
    if (typeof raw === "number" && Number.isFinite(raw)) return raw;
    if (typeof raw === "string" && raw.trim()) {
      const n = Number(raw.trim());
      if (Number.isFinite(n)) return n;
    }
  }
  return undefined;
}

function parseMtu(value: unknown): number | undefined {
  const raw = firstValue(value);
  const n =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim()
        ? Number(raw.trim())
        : NaN;
  if (!Number.isInteger(n) || n < MIN_MTU || n > MAX_MTU) return undefined;
  return n;
}

function parseTimestamp(row: Record<string, unknown>): number | undefined {
  for (const key of ["_time", "timestamp", "time"]) {
    const raw = firstValue(row[key]);
    if (typeof raw === "number" && Number.isFinite(raw) && raw >= 0) {
      return raw;
    }
    if (typeof raw === "string" && raw.trim()) {
      const num = Number(raw.trim());
      if (Number.isFinite(num) && num >= 0) return num;
      const ms = Date.parse(raw.trim());
      if (Number.isFinite(ms) && ms >= 0) return ms / 1000;
    }
  }
  return undefined;
}

function safeNormIp(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  try {
    return normalizeIp(raw);
  } catch {
    return undefined;
  }
}

function validScopeOption(scope: string | undefined): boolean {
  if (scope === undefined) return true;
  return SCOPE_RE.test(scope) && !UNMAPPED_SCOPE_RE.test(scope);
}

function inTimeWindow(
  ts: number | undefined,
  earliest?: number,
  latest?: number,
): boolean {
  if (ts === undefined) return false;
  if (earliest === undefined && latest === undefined) return true;
  if (
    earliest === undefined ||
    latest === undefined ||
    !Number.isFinite(earliest) ||
    !Number.isFinite(latest) ||
    latest <= earliest
  ) {
    return false;
  }
  return ts >= earliest && ts <= latest;
}

function canonicalIface(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return undefined;
  if (trimmed.startsWith("ethernet")) return `eth${trimmed.slice(8)}`;
  if (trimmed.startsWith("port-channel")) return `po${trimmed.slice(12)}`;
  if (trimmed.startsWith("tengigabitethernet")) return `te${trimmed.slice(18)}`;
  if (trimmed.startsWith("twentyfivegige")) return `twe${trimmed.slice(14)}`;
  if (trimmed.startsWith("gigabitethernet")) return `gi${trimmed.slice(15)}`;
  return trimmed;
}

function parseAciNodeFromDn(dn: string | undefined): string | undefined {
  if (!dn) return undefined;
  const match = /(pod-\d+\/node-\d+)/i.exec(dn);
  return match?.[1]?.toLowerCase();
}

function parseAciIfaceFromDn(dn: string | undefined): string | undefined {
  if (!dn) return undefined;
  const match = /phys-\[([^\]]+)\]/i.exec(dn);
  return match?.[1]?.trim();
}

/** Which bounded MTU/wire-signal search (see search.ts builders) a row came from. */
function mtuSearchFamily(row: Record<string, unknown>): string | undefined {
  const st = text(row, "sourcetype")?.toLowerCase() ?? "";
  const metric = text(row, "metric_name") ?? "";
  if (st === "otel:gnmi" || st === "otel:gnmireverse") {
    return metric.endsWith(".mtu") ? "otel_gnmi" : undefined;
  }
  if (
    st === "sc4snmp:event" ||
    st === "sc4snmp_metrics" ||
    metric === "sc4snmp.IF-MIB.ifMtu"
  ) {
    return "sc4snmp_ifmib";
  }
  if (st === "vmware:inv:hostsystem") return "vmware_vds";
  if (
    st === "cisco:dc:nexus9k:dme" ||
    st === "cisco:dc:aci:class" ||
    st === "cisco:dc:nexus9k"
  ) {
    return "dme_l1physif";
  }
  if (st === "stream:icmp") return "stream_icmp";
  if (st === "stream:tcp") return "stream_tcp";
  return undefined;
}

/** Families whose search returned more than `limit` rows (builders read limit+1). */
function truncatedMtuFamilies(
  rows: readonly unknown[],
  limit: number,
): string[] {
  const counts = new Map<string, number>();
  for (const raw of rows) {
    if (!isObject(raw)) continue;
    const family = mtuSearchFamily(raw);
    if (family) counts.set(family, (counts.get(family) ?? 0) + 1);
  }
  return [...counts]
    .filter(([, n]) => n > limit)
    .map(([family]) => family)
    .sort();
}

function extractGnmiAuthority(
  endpoint: string | undefined,
): string | undefined {
  if (!endpoint) return undefined;
  const hostPort =
    /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(endpoint)?.[1] ??
    /^\[([0-9a-fA-F:]+)\]:\d+$/.exec(endpoint)?.[1] ??
    endpoint;
  return safeNormIp(hostPort);
}

/**
 * Extract configured interface/switch MTUs from NX-OS/ACI DME (`l1PhysIf.mtu`),
 * VMware VDS (`proxySwitch.mtu`), SC4SNMP (`IF-MIB.ifMtu`), and OTel gNMI samples.
 */
export function extractMtuReadings(
  rows: readonly unknown[],
  opts: DiagnosticScopeOptions = {},
): HopMtuReading[] {
  if (!validScopeOption(opts.scope)) return [];

  const readings: HopMtuReading[] = [];
  for (const raw of rows) {
    if (!isObject(raw)) continue;

    const rowScope = text(raw, "atlas.scope", "scope");
    if (opts.scope && rowScope !== opts.scope) {
      continue;
    }

    const ts = parseTimestamp(raw);
    if (!inTimeWindow(ts, opts.earliest, opts.latest)) continue;

    const st = text(raw, "sourcetype")?.toLowerCase() ?? "";
    const comp = text(raw, "component")?.toLowerCase() ?? "";
    const metric = text(raw, "metric_name") ?? "";
    const nonDash = (v: string | undefined) => (v && v !== "-" ? v : undefined);

    // 1. OTel gNMI MTU (requires verified scope + bounded window, matching gnmiContext.ts)
    if (
      (st === "otel:gnmi" || st === "otel:gnmireverse") &&
      (metric === "openconfig.interfaces.interface.state.mtu" ||
        metric === "openconfig.interfaces.interface.config.mtu")
    ) {
      if (
        !opts.scope ||
        opts.earliest === undefined ||
        opts.latest === undefined ||
        rowScope !== opts.scope ||
        ts === undefined
      ) {
        continue;
      }
      const authority = extractGnmiAuthority(
        nonDash(text(raw, "server.address")) ??
          nonDash(text(raw, "gnmi.target")),
      );
      const iface = nonDash(text(raw, "atlas.interface"));
      const ifIndex = nonDash(text(raw, "atlas.ifindex"));
      const mtu = parseMtu(raw.value ?? raw.mtu);
      if (!authority || mtu === undefined) continue;
      readings.push({
        sourceKind: "otel_gnmi",
        sourcetype: st,
        mtu,
        device: authority,
        ...(iface ? { interfaceName: iface } : {}),
        ...(ifIndex ? { ifIndex } : {}),
        sampledAt: ts,
        unverifiedLive: true,
      });
      continue;
    }

    // 2. SC4SNMP IF-MIB.ifMtu (mstats or sc4snmp:event)
    if (
      st === "sc4snmp:event" ||
      st === "sc4snmp_metrics" ||
      metric === "sc4snmp.IF-MIB.ifMtu" ||
      raw.ifMtu !== undefined ||
      readPath(raw, "IF-MIB.ifMtu") !== undefined
    ) {
      const mtu = parseMtu(
        readPath(raw, "IF-MIB.ifMtu.value") ??
          readPath(raw, "IF-MIB.ifMtu") ??
          raw.ifMtu ??
          (metric === "sc4snmp.IF-MIB.ifMtu" ? raw.value : undefined),
      );
      if (mtu === undefined) continue;
      const rawHost = nonDash(text(raw, "host", "device"));
      const device = rawHost ? rawHost.replace(/:\d+$/, "") : undefined;
      if (!device) continue;
      const oid = text(raw, "IF-MIB.ifMtu.oid", "ifMtuOid");
      const oidIfIndex = oid ? /\.(\d+)$/.exec(oid)?.[1] : undefined;
      const ifIndex =
        nonDash(text(raw, "ifIndex", "atlas.ifindex")) ?? oidIfIndex;
      const ifName = nonDash(text(raw, "ifName", "ifDescr", "interface"));
      readings.push({
        sourceKind: "sc4snmp_ifmib",
        sourcetype: st || "sc4snmp:event",
        mtu,
        device,
        ...(ifName ? { interfaceName: ifName } : {}),
        ...(ifIndex ? { ifIndex } : {}),
        ...(ts !== undefined ? { sampledAt: ts } : {}),
      });
      continue;
    }

    // 3. VMware VDS proxySwitch.mtu
    if (
      st === "vmware:inv:hostsystem" ||
      readPath(raw, "changeSet.config.network.proxySwitch") !== undefined ||
      readPath(raw, "proxySwitch.mtu") !== undefined
    ) {
      const hostName = text(raw, "hypervisor_name", "ip", "host");
      const proxyListRaw =
        readPath(raw, "changeSet.config.network.proxySwitch.HostProxySwitch") ??
        readPath(raw, "changeSet.config.network.proxySwitch") ??
        readPath(raw, "proxySwitch");
      const proxyEntries = Array.isArray(proxyListRaw)
        ? proxyListRaw
        : isObject(proxyListRaw)
          ? [proxyListRaw]
          : [];

      let addedNested = false;
      for (const entry of proxyEntries) {
        if (!isObject(entry)) continue;
        const mtu = parseMtu(entry.mtu ?? readPath(entry, "spec.maxMtu"));
        if (mtu === undefined) continue;
        const dvsName = text(entry, "dvsName", "name", "dvsUuid") ?? hostName;
        if (!dvsName) continue;
        readings.push({
          sourceKind: "vmware_vds",
          sourcetype: "vmware:inv:hostsystem",
          mtu,
          device: dvsName,
          ...(hostName ? { interfaceName: hostName } : {}),
          ...(ts !== undefined ? { sampledAt: ts } : {}),
          unverifiedLive: true,
        });
        addedNested = true;
      }

      if (!addedNested) {
        const flatMtu = parseMtu(raw.mtu);
        const dvsName = text(raw, "dvsName", "dvsUuid") ?? hostName;
        if (flatMtu !== undefined && dvsName) {
          readings.push({
            sourceKind: "vmware_vds",
            sourcetype: "vmware:inv:hostsystem",
            mtu: flatMtu,
            device: dvsName,
            ...(hostName ? { interfaceName: hostName } : {}),
            ...(ts !== undefined ? { sampledAt: ts } : {}),
            unverifiedLive: true,
          });
        }
      }
      continue;
    }

    // 4. NX-OS / ACI DME l1PhysIf.mtu (and nxinterface eth_mtu)
    if (
      st === "cisco:dc:nexus9k:dme" ||
      st === "cisco:dc:aci:class" ||
      st === "cisco:dc:nexus9k" ||
      st === "cisco:dc:nd:protocols" ||
      comp === "l1physif" ||
      comp === "nxinterface"
    ) {
      if (st === "cisco:dc:aci:class" && comp && comp !== "l1physif") {
        continue;
      }
      if (st === "cisco:dc:nexus9k" && comp && comp !== "nxinterface") {
        continue;
      }
      const mtu = parseMtu(
        raw.mtu ??
          raw.eth_mtu ??
          readPath(raw, "l1PhysIf.mtu") ??
          readPath(raw, "Row_info.mtu") ??
          readPath(raw, "Row_info.eth_mtu"),
      );
      if (mtu === undefined) continue;
      const dn = text(raw, "dn", "Row_info.dn");
      const aciNode = parseAciNodeFromDn(dn);
      const device =
        text(raw, "nodeName", "device", "host") ??
        aciNode ??
        text(raw, "apic_host");
      if (!device) continue;
      const iface =
        text(raw, "interface", "interface_name", "id", "Row_info.interface") ??
        parseAciIfaceFromDn(dn);
      readings.push({
        sourceKind: "dme_l1physif",
        sourcetype: st || "cisco:dc:nexus9k:dme",
        mtu,
        device: aciNode && !text(raw, "nodeName", "device") ? aciNode : device,
        ...(iface ? { interfaceName: iface } : {}),
        ...(ts !== undefined ? { sampledAt: ts } : {}),
      });
    }
  }

  return readings;
}

/**
 * Extract ICMP Packet Too Big signals (`stream:icmp` Type 3 Code 4 for IPv4,
 * Type 2 for IPv6) from bounded search rows.
 */
export function extractIcmpPtbObservations(
  rows: readonly unknown[],
  request: {
    src?: string;
    dst?: string;
    earliest?: number;
    latest?: number;
  } = {},
): IcmpPtbObservation[] {
  const reqSrc = safeNormIp(request.src);
  if (request.src !== undefined && !reqSrc) {
    return [];
  }
  const out: IcmpPtbObservation[] = [];

  for (const raw of rows) {
    if (!isObject(raw)) continue;
    if (text(raw, "sourcetype")?.toLowerCase() !== "stream:icmp") continue;
    const ts = parseTimestamp(raw);
    if (!inTimeWindow(ts, request.earliest, request.latest)) continue;

    const srcIp = safeNormIp(text(raw, "src_ip"));
    const destIp = safeNormIp(text(raw, "dest_ip"));
    if (!srcIp || !destIp) continue;

    // ICMP PTB is sent back toward the packet originator (the trace source).
    if (reqSrc && (destIp !== reqSrc || srcIp === reqSrc)) {
      continue;
    }

    const icmpType = finiteNumber(raw, "icmp_type", "type");
    if (icmpType === undefined) continue;
    const icmpCode = finiteNumber(raw, "icmp_code", "code") ?? 0;
    const isIpv6 =
      (srcIp.includes(":") && !srcIp.startsWith("::ffff:")) ||
      (destIp.includes(":") && !destIp.startsWith("::ffff:"));

    const isPtb = isIpv6 ? icmpType === 2 : icmpType === 3 && icmpCode === 4;
    if (!isPtb) continue;

    const nextHopMtu = parseMtu(raw.next_hop_mtu ?? raw.mtu);
    out.push({
      srcIp,
      destIp,
      icmpType: Math.trunc(icmpType),
      icmpCode: Math.trunc(icmpCode),
      isIpv6,
      ...(nextHopMtu !== undefined ? { nextHopMtu } : {}),
      ...(ts !== undefined ? { timestamp: ts } : {}),
      ...(text(raw, "host") ? { host: text(raw, "host") } : {}),
    });
  }
  return out;
}

/**
 * Extract `stream:tcp` stall / retransmission / missing-packet signals that
 * often accompany Path MTU blackholes.
 */
export function extractTcpStallObservations(
  rows: readonly unknown[],
  request: {
    src?: string;
    dst?: string;
    earliest?: number;
    latest?: number;
  } = {},
): TcpStallObservation[] {
  const reqSrc = safeNormIp(request.src);
  const reqDst = safeNormIp(request.dst);
  const out: TcpStallObservation[] = [];

  for (const raw of rows) {
    if (!isObject(raw)) continue;
    if (text(raw, "sourcetype")?.toLowerCase() !== "stream:tcp") continue;
    const ts = parseTimestamp(raw);
    if (!inTimeWindow(ts, request.earliest, request.latest)) continue;

    const srcIp = safeNormIp(text(raw, "src_ip"));
    const destIp = safeNormIp(text(raw, "dest_ip"));
    if (!srcIp || !destIp) continue;

    if (reqSrc && reqDst) {
      const matchesPair =
        (srcIp === reqSrc && destIp === reqDst) ||
        (srcIp === reqDst && destIp === reqSrc);
      if (!matchesPair) continue;
    }

    const dupIn = finiteNumber(raw, "duplicate_packets_in") ?? 0;
    const dupOut = finiteNumber(raw, "duplicate_packets_out") ?? 0;
    const missIn = finiteNumber(raw, "missing_packets_in") ?? 0;
    const missOut = finiteNumber(raw, "missing_packets_out") ?? 0;
    const tcpStatus = finiteNumber(raw, "tcp_status");
    const canceled = raw.canceled === true || raw.canceled === "true";
    const refused = raw.refused === true || raw.refused === "true";
    const bytesIn = finiteNumber(raw, "bytes_in");
    const bytesOut = finiteNumber(raw, "bytes_out");
    const timeTakenUs = finiteNumber(raw, "time_taken") ?? 0;

    const duplicatePackets = Math.max(0, dupIn) + Math.max(0, dupOut);
    const missingPackets = Math.max(0, missIn) + Math.max(0, missOut);
    const resets = tcpStatus === 1 ? 1 : 0;
    const retransmissionSignal = duplicatePackets >= 2;
    const zeroProgressStall =
      ((bytesOut ?? 0) > 0 &&
        (bytesIn ?? 0) === 0 &&
        timeTakenUs >= 1_000_000) ||
      ((bytesIn ?? 0) > 0 && (bytesOut ?? 0) === 0 && timeTakenUs >= 1_000_000);

    if (!retransmissionSignal && !zeroProgressStall) {
      continue;
    }

    const srcPort = finiteNumber(raw, "src_port");
    const destPort = finiteNumber(raw, "dest_port");
    out.push({
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort: Math.trunc(srcPort) } : {}),
      ...(destPort !== undefined ? { destPort: Math.trunc(destPort) } : {}),
      duplicatePackets,
      missingPackets,
      resets,
      canceled,
      refused,
      ...(bytesIn !== undefined ? { bytesIn } : {}),
      ...(bytesOut !== undefined ? { bytesOut } : {}),
      ...(ts !== undefined ? { timestamp: ts } : {}),
      ...(text(raw, "host") ? { host: text(raw, "host") } : {}),
    });
  }
  return out;
}

function hopIdentifiers(hop: TraceHop): {
  devices: Set<string>;
  interfaces: Set<string>;
  ifIndexes: Set<string>;
} {
  const devices = new Set<string>();
  const addDevice = (val: string | undefined) => {
    if (!val) return;
    const trimmed = val.trim();
    if (!trimmed) return;
    const normIp = safeNormIp(trimmed);
    if (normIp) {
      devices.add(normIp);
      return;
    }
    const lower = trimmed.toLowerCase();
    devices.add(lower);
    const short = lower.split(".")[0];
    if (short) devices.add(short);
    const nodeMatch = /node-(\d+)/.exec(lower);
    if (nodeMatch) {
      devices.add(`leaf-${nodeMatch[1]}`);
      devices.add(`spine-${nodeMatch[1]}`);
      devices.add(`node-${nodeMatch[1]}`);
    }
  };

  addDevice(hop.device);
  addDevice(hop.label);
  for (const alt of hop.alternatives ?? []) {
    addDevice(alt.device);
    addDevice(alt.label);
  }
  for (const ctx of hop.interfaceContext ?? []) {
    addDevice(ctx.authority);
  }
  if (hop.kind === "virtual_switch" && hop.detail) {
    const onHost = /\bon\s+([A-Za-z0-9._-]+)\b/i.exec(hop.detail);
    if (onHost) addDevice(onHost[1]);
  }

  const interfaces = new Set<string>();
  const ifIndexes = new Set<string>();
  const addIfaceTokens = (raw: string | undefined) => {
    if (!raw) return;
    for (const part of raw.split(/\s*,\s*/)) {
      const idxMatch = /^ifIndex\s+(\d+)$/i.exec(part.trim());
      if (idxMatch) {
        ifIndexes.add(idxMatch[1]);
        continue;
      }
      const clean = part.replace(/\s*\(inferred\)$/i, "").trim();
      const canon = canonicalIface(clean);
      if (canon) interfaces.add(canon);
    }
  };
  addIfaceTokens(hop.in);
  addIfaceTokens(hop.out);
  for (const s of hop.seen) addIfaceTokens(s);
  for (const ctx of hop.interfaceContext ?? []) {
    const canon = canonicalIface(ctx.interface);
    if (canon) interfaces.add(canon);
    if (ctx.ifIndex) ifIndexes.add(ctx.ifIndex);
  }

  return { devices, interfaces, ifIndexes };
}

function readingMatchesHop(reading: HopMtuReading, hop: TraceHop): boolean {
  const { devices, interfaces, ifIndexes } = hopIdentifiers(hop);
  const devTrimmed = reading.device.trim();
  const devNormIp = safeNormIp(devTrimmed);
  const devLower = devTrimmed.toLowerCase();

  let deviceMatched = devNormIp
    ? devices.has(devNormIp)
    : devices.has(devLower) || devices.has(devLower.split(".")[0]);
  if (
    !deviceMatched &&
    reading.sourceKind === "vmware_vds" &&
    reading.interfaceName
  ) {
    const hostTrimmed = reading.interfaceName.trim();
    const hostNormIp = safeNormIp(hostTrimmed);
    const hostLower = hostTrimmed.toLowerCase();
    deviceMatched = hostNormIp
      ? devices.has(hostNormIp)
      : devices.has(hostLower) || devices.has(hostLower.split(".")[0]);
  }
  if (!deviceMatched && !devNormIp) {
    const nodeMatch = /node-(\d+)/.exec(devLower);
    if (nodeMatch) {
      deviceMatched =
        devices.has(`node-${nodeMatch[1]}`) ||
        devices.has(`leaf-${nodeMatch[1]}`) ||
        devices.has(`spine-${nodeMatch[1]}`);
    }
  }
  if (!deviceMatched) return false;

  if (reading.sourceKind === "vmware_vds") {
    return true;
  }

  const hasHopIfaceCriteria = interfaces.size > 0 || ifIndexes.size > 0;
  if (!hasHopIfaceCriteria) return false;

  const readingIface = canonicalIface(reading.interfaceName);
  if (readingIface && interfaces.has(readingIface)) return true;
  if (reading.ifIndex && ifIndexes.has(reading.ifIndex)) return true;

  return false;
}

/**
 * Correlate configured MTU across existing Path Trace hops with `stream:icmp`
 * Packet Too Big and `stream:tcp` stall signals to annotate **Hop MTU Mismatch**
 * badges without inventing hops.
 */
export function auditPathMtu(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  opts: DiagnosticScopeOptions & { src?: string; dst?: string } = {},
): PathMtuAuditResult {
  if (!validScopeOption(opts.scope)) {
    const annotated = hops.map((hop): DiagnosticTraceHop => ({
      ...hop,
      mtuAudit: {
        coverage: "not_covered",
        status: "not_covered",
        readings: [],
        icmpPtbObserved: false,
        tcpStallObserved: false,
        basis: "configured_mtu_and_wire_signals",
        reason: "Unverified or missing routing scope; MTU audit failed closed.",
        limitations: ["Verify adm_observer_scope before auditing path MTU."],
      },
    }));
    return {
      status: "not_covered",
      hops: annotated,
      mismatchedHopCount: 0,
      icmpPtbCount: 0,
      tcpStallCount: 0,
      summary: "MTU audit not covered: unverified or missing routing scope.",
      limitations: ["Verify adm_observer_scope before auditing path MTU."],
    };
  }

  const readings = extractMtuReadings(rows, opts);
  const icmpPtb = extractIcmpPtbObservations(rows, {
    src: opts.src,
    dst: opts.dst,
    earliest: opts.earliest,
    latest: opts.latest,
  });
  const tcpStalls = extractTcpStallObservations(rows, {
    src: opts.src,
    dst: opts.dst,
    earliest: opts.earliest,
    latest: opts.latest,
  });

  const perHopReadings = hops.map((hop) =>
    readings.filter((r) => readingMatchesHop(r, hop)),
  );
  const perHopMinMtu = perHopReadings.map((list) =>
    list.length > 0 ? Math.min(...list.map((r) => r.mtu)) : undefined,
  );
  const coveredMtus = perHopMinMtu.filter(
    (mtu): mtu is number => mtu !== undefined,
  );

  const minPathMtu =
    coveredMtus.length > 0 ? Math.min(...coveredMtus) : undefined;
  const maxPathMtu =
    coveredMtus.length > 0 ? Math.max(...coveredMtus) : undefined;

  const icmpPtbObserved = icmpPtb.length > 0;
  const tcpStallObserved = tcpStalls.length > 0;
  const ptbHasExplicitNextHop =
    icmpPtb.length > 0 && icmpPtb.every((p) => p.nextHopMtu !== undefined);
  const upstreamJumboEdge = hops.some(
    (h, j) =>
      (h.kind === "virtual_switch" || h.kind === "endpoint") &&
      (perHopMinMtu[j] ?? 0) >= JUMBO_FAMILY_MIN_MTU,
  );

  let mismatchedHopCount = 0;

  const annotatedHops: DiagnosticTraceHop[] = hops.map((hop, idx) => {
    const matched = perHopReadings[idx];
    if (matched.length === 0) {
      const annotation: HopMtuAnnotation = {
        coverage: "not_covered",
        status: "not_covered",
        readings: [],
        icmpPtbObserved,
        tcpStallObserved,
        basis: "configured_mtu_and_wire_signals",
        reason:
          "No DME l1PhysIf.mtu, VMware VDS proxySwitch.mtu, SC4SNMP IF-MIB.ifMtu, or OTel gNMI MTU telemetry matched this hop.",
        limitations: [
          "Missing MTU telemetry leaves configured interface MTU unverified; no hop or MTU value was inferred.",
        ],
      };
      return { ...hop, mtuAudit: annotation };
    }

    const hopMinMtu = perHopMinMtu[idx]!;
    const hopMaxMtu = Math.max(...matched.map((r) => r.mtu));
    const intraHopMismatch = intraHopMtuMismatch(matched);

    const upstreamMtus: number[] = [];
    for (let j = 0; j < idx; j++) {
      const uMtu = perHopMinMtu[j];
      if (uMtu !== undefined) upstreamMtus.push(uMtu);
    }
    const effectiveRequirement =
      upstreamMtus.length > 0 ? Math.min(...upstreamMtus) : undefined;
    const belowEffectiveRequirement =
      effectiveRequirement !== undefined && hopMinMtu < effectiveRequirement;

    const matchingPtbs = icmpPtb.filter(
      (p) => p.nextHopMtu === undefined || p.nextHopMtu === hopMinMtu,
    );
    const hasMatchingPtb = matchingPtbs.length > 0;
    const normalEdgeVsFabric =
      hopMinMtu >= 1500 &&
      (hop.kind === "firewall" || hop.kind === "endpoint") &&
      !upstreamJumboEdge;
    const wireCorroborated =
      hasMatchingPtb ||
      (!ptbHasExplicitNextHop && tcpStallObserved && !normalEdgeVsFabric);

    const pathMismatch = belowEffectiveRequirement && wireCorroborated;
    const isMismatch = intraHopMismatch || pathMismatch;
    const heterogeneousPath =
      !isMismatch &&
      ((belowEffectiveRequirement && !wireCorroborated) ||
        (maxPathMtu !== undefined && hopMinMtu < maxPathMtu));

    if (isMismatch) mismatchedHopCount += 1;

    const expectedRequirement = effectiveRequirement ?? maxPathMtu;
    const signalParts: string[] = [];
    if (hasMatchingPtb) {
      const ptbTypes = [
        ...new Set(
          matchingPtbs.map((p) =>
            p.isIpv6
              ? "ICMPv6 Type 2 (Packet Too Big)"
              : "ICMP Type 3 Code 4 (Fragmentation Needed)",
          ),
        ),
      ];
      signalParts.push(
        `corroborated by ${matchingPtbs.length} ${ptbTypes.join(" / ")} observation${matchingPtbs.length === 1 ? "" : "s"}`,
      );
    }
    if (tcpStallObserved) {
      signalParts.push(
        `${tcpStalls.length} stream:tcp stall/retransmit signal${tcpStalls.length === 1 ? "" : "s"}`,
      );
    }

    const limitations: string[] = [];
    if (matched.some((r) => r.unverifiedLive)) {
      limitations.push(
        "One or more MTU sources (VMware proxySwitch.mtu or OTel gNMI MTU) rely on vendor-documented schemas unverified in live lab readback.",
      );
    }
    limitations.push(
      "Configured interface MTU and ICMP Packet Too Big signals identify a candidate PMTUD constriction; they do not prove packet delivery or an active blackhole without wire-level drop proof.",
    );
    if (heterogeneousPath) {
      limitations.push(
        "Path hop MTUs differ without a corroborated constriction below the effective path requirement; heterogeneous configured MTU is not treated as a mismatch.",
      );
    }

    const reason = isMismatch
      ? `Configured MTU ${hopMinMtu} B is below ${intraHopMismatch ? `intra-hop maximum ${hopMaxMtu} B` : `effective path requirement ${expectedRequirement} B`}${signalParts.length ? `; ${signalParts.join(" and ")}` : ""}.`
      : heterogeneousPath
        ? `Configured MTU ${hopMinMtu} B differs from path maximum ${maxPathMtu} B without a corroborated constriction below the effective path requirement.`
        : `Configured MTU ${hopMinMtu} B matches observed path MTU${signalParts.length ? ` (${signalParts.join(" and ")})` : ""}.`;

    const annotation: HopMtuAnnotation = {
      coverage: "covered",
      status: isMismatch ? "mismatch" : "ok",
      ...(isMismatch ? { badge: "Hop MTU Mismatch" as const } : {}),
      configuredMtu: hopMinMtu,
      ...(expectedRequirement !== undefined
        ? { expectedPathMtu: expectedRequirement }
        : {}),
      ...(minPathMtu !== undefined ? { minPathMtu } : {}),
      ...(maxPathMtu !== undefined ? { maxPathMtu } : {}),
      readings: matched,
      icmpPtbObserved:
        hasMatchingPtb || (!ptbHasExplicitNextHop && icmpPtbObserved),
      tcpStallObserved,
      basis: "configured_mtu_and_wire_signals",
      reason,
      limitations,
    };

    return {
      ...hop,
      mtuAudit: annotation,
    };
  });

  if (coveredMtus.length === 0) {
    return {
      status: "not_covered",
      hops: annotatedHops,
      mismatchedHopCount: 0,
      icmpPtbCount: icmpPtb.length,
      tcpStallCount: tcpStalls.length,
      summary:
        icmpPtb.length > 0
          ? `MTU audit not covered for hop interfaces, though ${icmpPtb.length} ICMP Packet Too Big event${icmpPtb.length === 1 ? " was" : "s were"} observed.`
          : "MTU audit not covered: no configured hop MTU telemetry available.",
      limitations: [
        "No DME, VMware VDS, SC4SNMP, or gNMI MTU telemetry matched the traced hops; no hops were invented.",
      ],
    };
  }

  const allHopsCovered = coveredMtus.length === hops.length;
  const truncatedFamilies = truncatedMtuFamilies(
    rows,
    opts.maxRows ?? DIAGNOSTIC_DEFAULT_MAX_ROWS,
  );
  const truncated = truncatedFamilies.length > 0;
  const status: PathMtuAuditResult["status"] =
    mismatchedHopCount > 0
      ? "mismatch"
      : !allHopsCovered || icmpPtbObserved || tcpStallObserved || truncated
        ? "partial"
        : "ok";

  const summary =
    status === "partial" && truncated && !icmpPtbObserved
      ? `Partial MTU audit: ${truncatedFamilies.join(", ")} search results exceeded the row limit, so MTU readings and wire signals are incomplete (${coveredMtus.length} of ${hops.length} hops covered).`
      : status === "partial" &&
          tcpStallObserved &&
          !icmpPtbObserved &&
          allHopsCovered
        ? `Attention — ${tcpStalls.length} stream:tcp stall/retransmit signal${tcpStalls.length === 1 ? "" : "s"} observed while all ${coveredMtus.length} hops report non-mismatched configured MTU (min ${minPathMtu} B, max ${maxPathMtu} B); PMTUD health is not confirmed.`
        : status === "mismatch"
          ? `Hop MTU mismatch detected across ${coveredMtus.length} of ${hops.length} hop${hops.length === 1 ? "" : "s"} (min ${minPathMtu} B vs max ${maxPathMtu} B)${icmpPtb.length ? ` with ${icmpPtb.length} ICMP Packet Too Big signal${icmpPtb.length === 1 ? "" : "s"}` : ""}${tcpStalls.length ? ` and ${tcpStalls.length} TCP stall indicator${tcpStalls.length === 1 ? "" : "s"}` : ""}.`
          : status === "partial"
            ? icmpPtbObserved
              ? `Attention — ICMP Packet Too Big observed (${icmpPtb.length} event${icmpPtb.length === 1 ? "" : "s"}) while ${coveredMtus.length} of ${hops.length} covered hops show non-mismatched configured MTU (min ${minPathMtu} B, max ${maxPathMtu} B); check uncovered or downstream segments.`
              : minPathMtu === maxPathMtu
                ? `Partial MTU audit: ${coveredMtus.length} of ${hops.length} hops covered with matching configured MTU (${minPathMtu} B).`
                : `Partial MTU audit: ${coveredMtus.length} of ${hops.length} hops covered with heterogeneous configured MTU (min ${minPathMtu} B vs max ${maxPathMtu} B) without a corroborated constriction below the effective path requirement; this is not a mismatch.`
            : minPathMtu === maxPathMtu
              ? `All ${coveredMtus.length} covered hop${coveredMtus.length === 1 ? "" : "s"} report matching configured MTU (${minPathMtu} B).`
              : `All ${coveredMtus.length} covered hops report heterogeneous configured MTU (min ${minPathMtu} B vs max ${maxPathMtu} B) without a corroborated constriction below the effective path requirement; this is not a mismatch.`;

  return {
    status,
    hops: annotatedHops,
    minConfiguredMtu: minPathMtu,
    maxConfiguredMtu: maxPathMtu,
    mismatchedHopCount,
    icmpPtbCount: icmpPtb.length,
    tcpStallCount: tcpStalls.length,
    summary,
    limitations: [
      "Configured MTU comparison covers only hops with matching DME, VMware VDS, SC4SNMP, or gNMI telemetry.",
      "ICMP Type 3 Code 4 / ICMPv6 Type 2 indicates a PMTUD candidate, not confirmed downstream packet loss.",
      ...(truncated
        ? [
            `Search results for ${truncatedFamilies.join(", ")} exceeded the row limit; missing rows may hold lower MTUs or Packet Too Big signals.`,
          ]
        : []),
    ],
  };
}
