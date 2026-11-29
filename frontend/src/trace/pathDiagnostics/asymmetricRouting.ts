import { normalizeIp } from "../../data/evidence";
import type { TraceHop } from "../../data/pathTrace";
import { DIAGNOSTIC_DEFAULT_MAX_ROWS } from "./search";
import type {
  AsymmetricFirewallFinding,
  AsymmetricRoutingAuditResult,
  AsymmetricRoutingOptions,
  DiagnosticTraceHop,
  EcmpCandidateShare,
  EcmpPolarizationFinding,
  HopRoutingDiagnosticAnnotation,
  ObserverNodeKind,
  ObserverSourceFamily,
  PerObserverDirectionStats,
} from "./types";

const DEFAULT_ECMP_DOMINANCE_THRESHOLD = 0.8;
const DEFAULT_MIN_OBS_FOR_POLARIZATION = 5;
const UNMAPPED_SCOPE_RE = /^(unmapped|unknown|reserved)(:|$)/i;
const SCOPE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}$/;

const PAN_ALLOW_ACTIONS = new Set(["allow", "allowed", "forward", "continue"]);
const FTD_ALLOW_RE = /^(?:allow|trust)/i;
const FORTI_ALLOW_ACTIONS = new Set([
  "accept",
  "allowed",
  "close",
  "start",
  "ip-conn",
  "dns",
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function firstValue(value: unknown): unknown {
  return Array.isArray(value) ? value[0] : value;
}

function text(
  row: Record<string, unknown>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const raw = firstValue(row[key]);
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (trimmed && trimmed.length <= 512) return trimmed;
    } else if (typeof raw === "number" && Number.isFinite(raw)) {
      return String(raw);
    }
  }
  return undefined;
}

function nonNegativeInt(
  row: Record<string, unknown>,
  ...keys: string[]
): number | undefined {
  for (const key of keys) {
    const raw = firstValue(row[key]);
    const n =
      typeof raw === "number"
        ? raw
        : typeof raw === "string" && raw.trim()
          ? Number(raw.trim())
          : NaN;
    if (Number.isInteger(n) && n >= 0) return n;
  }
  return undefined;
}

function flagSet(row: Record<string, unknown>, key: string): boolean {
  const raw = firstValue(row[key]);
  return raw === 1 || raw === "1" || raw === true || raw === "true";
}

/** adm_path_trace keeps only the top observers/records; capped rows are lower bounds. */
function rowCapped(row: Record<string, unknown>): boolean {
  return flagSet(row, "observers_capped") || flagSet(row, "records_capped");
}

const OBSERVER_SEARCH_FAMILY: Record<string, string> = {
  "stream:netflow": "stream_netflow",
  "stream:sflow": "stream_sflow",
  "cisco:sfw:estreamer": "cisco_estreamer",
  "pan:traffic": "pan_traffic",
  fortigate_traffic: "fortigate_traffic",
  fgt_traffic: "fortigate_traffic",
};

function parseTimestamp(row: Record<string, unknown>): number | undefined {
  for (const key of ["_time", "FirstPacketSecond", "timestamp", "time"]) {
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

function safeNormAddress(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    return normalizeIp(trimmed);
  } catch {
    return trimmed.toLowerCase();
  }
}

function validScope(scope: string | undefined): boolean {
  if (scope === undefined) return true;
  return SCOPE_RE.test(scope) && !UNMAPPED_SCOPE_RE.test(scope);
}

function inWindow(
  ts: number | undefined,
  earliest?: number,
  latest?: number,
): boolean {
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
  if (ts === undefined) return true;
  return ts >= earliest && ts <= latest;
}

interface ParsedObserverEvent {
  observerKey: string;
  observerLabel: string;
  aliases: string[];
  nodeKind: ObserverNodeKind;
  sourceFamily: ObserverSourceFamily;
  sourcetype: string;
  direction: "forward" | "reverse";
  weight: number;
  isFirewallAllow: boolean;
  bidirectionalFirewallConfirmed: boolean;
  /** True when FTD responder counters are missing, so one-way vs return is unknown. */
  firewallReturnUnknown: boolean;
  samplingRate?: number | null;
  /** observers_capped / records_capped on the source row: other observers may be missing. */
  capped?: boolean;
}

function ftdReturnTraffic(raw: Record<string, unknown>): {
  known: boolean;
  bidirectional: boolean;
} {
  const responderPackets = nonNegativeInt(
    raw,
    "responder_packets",
    "ResponderPackets",
  );
  const responderBytes = nonNegativeInt(
    raw,
    "responder_bytes",
    "ResponderBytes",
  );
  const known = responderPackets !== undefined || responderBytes !== undefined;
  return {
    known,
    bidirectional:
      known && ((responderPackets ?? 0) > 0 || (responderBytes ?? 0) > 0),
  };
}

function parseObserverRow(
  raw: unknown,
  srcNorm: string,
  dstNorm: string,
  opts: AsymmetricRoutingOptions,
): ParsedObserverEvent | undefined {
  if (!isObject(raw)) return undefined;

  const rowScope = text(raw, "scope", "atlas.scope");
  if (opts.scope && rowScope !== undefined && rowScope !== opts.scope) {
    return undefined;
  }
  const ts = parseTimestamp(raw);
  if (!inWindow(ts, opts.earliest, opts.latest)) return undefined;

  // Support normalized adm_path_trace observation rows as well as raw TA rows.
  if (raw.row_type === "observation") {
    const flowSource = text(raw, "flow_source");
    const dir = text(raw, "direction");
    const observer = text(raw, "observer_device", "observer");
    if (!observer || (dir !== "forward" && dir !== "reverse")) return undefined;
    const rowSrc = safeNormAddress(text(raw, "src"));
    const rowDst = safeNormAddress(text(raw, "dst"));
    if (!rowSrc || !rowDst) return undefined;
    const matchesFwd = rowSrc === srcNorm && rowDst === dstNorm;
    const matchesRev = rowSrc === dstNorm && rowDst === srcNorm;
    if (!matchesFwd && !matchesRev) return undefined;
    const weight = nonNegativeInt(raw, "records") ?? 1;
    const capped = rowCapped(raw);
    if (flowSource === "ftd") {
      const ret = ftdReturnTraffic(raw);
      const permits = nonNegativeInt(raw, "permits") ?? 0;
      return {
        observerKey: `cisco_estreamer|${observer.toLowerCase()}`,
        observerLabel: observer,
        aliases: [observer.toLowerCase()],
        nodeKind: "firewall",
        sourceFamily: "cisco_estreamer",
        sourcetype: "cisco:sfw:estreamer",
        direction: dir,
        weight: Math.max(1, weight),
        isFirewallAllow: permits > 0,
        bidirectionalFirewallConfirmed: permits > 0 && ret.bidirectional,
        firewallReturnUnknown: !ret.known,
        capped,
      };
    }
    if (flowSource === "netflow") {
      return {
        observerKey: `stream_netflow|${observer.toLowerCase()}`,
        observerLabel: observer,
        aliases: [observer.toLowerCase()],
        nodeKind: "switch",
        sourceFamily: "stream_netflow",
        sourcetype: "stream:netflow",
        direction: dir,
        weight: Math.max(1, weight),
        isFirewallAllow: false,
        bidirectionalFirewallConfirmed: false,
        firewallReturnUnknown: false,
        capped,
      };
    }
    return undefined;
  }

  const st = text(raw, "sourcetype")?.toLowerCase();
  if (!st) return undefined;

  if (st === "stream:netflow") {
    const rowSrc = safeNormAddress(text(raw, "src_ip"));
    const rowDst = safeNormAddress(text(raw, "dest_ip"));
    if (!rowSrc || !rowDst) return undefined;
    const direction =
      rowSrc === srcNorm && rowDst === dstNorm
        ? "forward"
        : rowSrc === dstNorm && rowDst === srcNorm
          ? "reverse"
          : undefined;
    if (!direction) return undefined;

    const exporter = text(raw, "exporter_ip", "host");
    if (!exporter) return undefined;
    const host = text(raw, "host");
    const aliases = [exporter, host]
      .filter((x): x is string => Boolean(x))
      .map((x) => x.toLowerCase());
    return {
      observerKey: `stream_netflow|${exporter.toLowerCase()}`,
      observerLabel: exporter,
      aliases,
      nodeKind: "switch",
      sourceFamily: "stream_netflow",
      sourcetype: "stream:netflow",
      direction,
      weight: 1,
      isFirewallAllow: false,
      bidirectionalFirewallConfirmed: false,
      firewallReturnUnknown: false,
    };
  }

  if (st === "stream:sflow") {
    const rowSrc = safeNormAddress(text(raw, "src_ip"));
    const rowDst = safeNormAddress(text(raw, "dest_ip"));
    if (!rowSrc || !rowDst) return undefined;
    const direction =
      rowSrc === srcNorm && rowDst === dstNorm
        ? "forward"
        : rowSrc === dstNorm && rowDst === srcNorm
          ? "reverse"
          : undefined;
    if (!direction) return undefined;

    const exporter = text(raw, "exporter_ip", "host");
    if (!exporter) return undefined;
    const host = text(raw, "host");
    const samplingRate = nonNegativeInt(raw, "sflow_sampling_rate") ?? null;
    const aliases = [exporter, host]
      .filter((x): x is string => Boolean(x))
      .map((x) => x.toLowerCase());
    return {
      observerKey: `stream_sflow|${exporter.toLowerCase()}`,
      observerLabel: exporter,
      aliases,
      nodeKind: "switch",
      sourceFamily: "stream_sflow",
      sourcetype: "stream:sflow",
      direction,
      weight: 1,
      isFirewallAllow: false,
      bidirectionalFirewallConfirmed: false,
      firewallReturnUnknown: false,
      samplingRate,
    };
  }

  if (st === "cisco:sfw:estreamer") {
    const rowSrc = safeNormAddress(text(raw, "InitiatorIP", "src_ip"));
    const rowDst = safeNormAddress(text(raw, "ResponderIP", "dest_ip"));
    if (!rowSrc || !rowDst) return undefined;
    const direction =
      rowSrc === srcNorm && rowDst === dstNorm
        ? "forward"
        : rowSrc === dstNorm && rowDst === srcNorm
          ? "reverse"
          : undefined;
    if (!direction) return undefined;

    const device = text(raw, "Device", "DeviceIP", "host");
    const deviceIp = text(raw, "DeviceIP");
    if (!device) return undefined;
    const action = text(raw, "AC_RuleAction") ?? "";
    const isFirewallAllow = FTD_ALLOW_RE.test(action);
    const ret = ftdReturnTraffic(raw);
    const aliases = [device, deviceIp, text(raw, "host")]
      .filter((x): x is string => Boolean(x))
      .map((x) => x.toLowerCase());

    return {
      observerKey: `cisco_estreamer|${device.toLowerCase()}`,
      observerLabel: device,
      aliases,
      nodeKind: "firewall",
      sourceFamily: "cisco_estreamer",
      sourcetype: "cisco:sfw:estreamer",
      direction,
      weight: 1,
      isFirewallAllow,
      bidirectionalFirewallConfirmed: isFirewallAllow && ret.bidirectional,
      firewallReturnUnknown: !ret.known,
    };
  }

  if (st === "pan:traffic") {
    const rowSrc = safeNormAddress(text(raw, "src_ip"));
    const rowDst = safeNormAddress(text(raw, "dest_ip"));
    if (!rowSrc || !rowDst) return undefined;
    const direction =
      rowSrc === srcNorm && rowDst === dstNorm
        ? "forward"
        : rowSrc === dstNorm && rowDst === srcNorm
          ? "reverse"
          : undefined;
    if (!direction) return undefined;

    const device = text(raw, "dvc_name", "host", "serial_number");
    if (!device) return undefined;
    const action = (text(raw, "vendor_action", "action") ?? "").toLowerCase();
    const isFirewallAllow = PAN_ALLOW_ACTIONS.has(action);
    const bytesIn = nonNegativeInt(raw, "bytes_in");
    const packetsIn = nonNegativeInt(raw, "packets_in");
    const countersPresent = bytesIn !== undefined || packetsIn !== undefined;
    const bidirectionalFirewallConfirmed =
      isFirewallAllow && ((bytesIn ?? 0) > 0 || (packetsIn ?? 0) > 0);

    return {
      observerKey: `pan_traffic|${device.toLowerCase()}`,
      observerLabel: device,
      aliases: [device, text(raw, "host")]
        .filter((x): x is string => Boolean(x))
        .map((x) => x.toLowerCase()),
      nodeKind: "firewall",
      sourceFamily: "pan_traffic",
      sourcetype: "pan:traffic",
      direction,
      weight: 1,
      isFirewallAllow,
      bidirectionalFirewallConfirmed,
      firewallReturnUnknown: !countersPresent,
    };
  }

  if (st === "fortigate_traffic" || st === "fgt_traffic") {
    const rowSrc = safeNormAddress(text(raw, "srcip", "src_ip"));
    const rowDst = safeNormAddress(text(raw, "dstip", "dest_ip"));
    if (!rowSrc || !rowDst) return undefined;
    const direction =
      rowSrc === srcNorm && rowDst === dstNorm
        ? "forward"
        : rowSrc === dstNorm && rowDst === srcNorm
          ? "reverse"
          : undefined;
    if (!direction) return undefined;

    const device = text(raw, "devname", "host", "devid");
    if (!device) return undefined;
    const action = (text(raw, "vendor_action", "action") ?? "").toLowerCase();
    const isFirewallAllow = FORTI_ALLOW_ACTIONS.has(action);
    const rcvdByte = nonNegativeInt(raw, "rcvdbyte");
    const rcvdPkt = nonNegativeInt(raw, "rcvdpkt");
    const countersPresent = rcvdByte !== undefined || rcvdPkt !== undefined;
    const bidirectionalFirewallConfirmed =
      isFirewallAllow && ((rcvdByte ?? 0) > 0 || (rcvdPkt ?? 0) > 0);

    return {
      observerKey: `fortigate_traffic|${device.toLowerCase()}`,
      observerLabel: device,
      aliases: [device, text(raw, "host"), text(raw, "devid")]
        .filter((x): x is string => Boolean(x))
        .map((x) => x.toLowerCase()),
      nodeKind: "firewall",
      sourceFamily: "fortigate_traffic",
      sourcetype: st,
      direction,
      weight: 1,
      isFirewallAllow,
      bidirectionalFirewallConfirmed,
      firewallReturnUnknown: !countersPresent || action === "start",
    };
  }

  return undefined;
}

function asNormalizedIp(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    return normalizeIp(trimmed);
  } catch {
    return undefined;
  }
}

function hopCandidateMatchesObserver(
  candidateTokens: readonly string[],
  aliases: readonly string[],
  observerLabel: string,
): boolean {
  const obsIps = new Set<string>();
  const obsHostTokens = new Set<string>();
  const addObs = (raw: string) => {
    const normIp = asNormalizedIp(raw);
    if (normIp) {
      obsIps.add(normIp);
      return;
    }
    const lower = raw.trim().toLowerCase();
    if (!lower) return;
    obsHostTokens.add(lower);
    const short = lower.split(".")[0];
    if (short) obsHostTokens.add(short);
  };
  addObs(observerLabel);
  for (const alias of aliases) addObs(alias);

  return candidateTokens.some((tok) => {
    const normIp = asNormalizedIp(tok);
    if (normIp) return obsIps.has(normIp);
    const t = tok.trim().toLowerCase();
    if (!t) return false;
    return obsHostTokens.has(t) || obsHostTokens.has(t.split(".")[0]);
  });
}

/**
 * Compare forward vs reverse observer sets across `stream:netflow`, `stream:sflow`,
 * `cisco:sfw:estreamer`, `pan:traffic`, and `fortigate_traffic` without ever
 * summing traffic across distinct sensors or claiming packet traversal order.
 */
export function auditAsymmetricRouting(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  options: AsymmetricRoutingOptions,
): AsymmetricRoutingAuditResult {
  if (!validScope(options.scope)) {
    return {
      status: "not_covered",
      hops: hops.map((h) => ({ ...h })),
      observers: [],
      asymmetricFirewallFindings: [],
      ecmpPolarizationFindings: [],
      forwardObserverCount: 0,
      reverseObserverCount: 0,
      crossSensorSummed: false,
      packetOrderProven: false,
      summary:
        "Routing diagnostics not covered: unverified or missing routing scope.",
      limitations: [
        "Verify adm_observer_scope before evaluating forward/reverse symmetry or ECMP polarization.",
      ],
    };
  }

  const srcNorm = safeNormAddress(options.src);
  const dstNorm = safeNormAddress(options.dst);
  if (!srcNorm || !dstNorm || srcNorm === dstNorm) {
    return {
      status: "not_covered",
      hops: hops.map((h) => ({ ...h })),
      observers: [],
      asymmetricFirewallFindings: [],
      ecmpPolarizationFindings: [],
      forwardObserverCount: 0,
      reverseObserverCount: 0,
      crossSensorSummed: false,
      packetOrderProven: false,
      summary:
        "Routing diagnostics not covered: valid distinct source and destination addresses are required.",
      limitations: [
        "Provide distinct source and destination addresses to compare forward vs reverse observers.",
      ],
    };
  }

  const threshold =
    options.ecmpDominanceThreshold ?? DEFAULT_ECMP_DOMINANCE_THRESHOLD;
  const minObs =
    options.minObservationsForPolarization ?? DEFAULT_MIN_OBS_FOR_POLARIZATION;

  interface ObserverAccum {
    observerKey: string;
    observerLabel: string;
    aliases: Set<string>;
    nodeKind: ObserverNodeKind;
    sourceFamily: ObserverSourceFamily;
    sourcetype: string;
    forwardObservations: number;
    reverseObservations: number;
    firewallAllowForwardCount: number;
    firewallAllowReverseCount: number;
    firewallBidirectionalConfirmed: boolean;
    firewallReturnUnknown: boolean;
    samplingRates: Set<number>;
  }

  const rowLimit = options.maxRows ?? DIAGNOSTIC_DEFAULT_MAX_ROWS;
  const rawRowsByFamily = new Map<string, number>();
  let observerSetCapped = false;
  for (const raw of rows) {
    if (!isObject(raw)) continue;
    const rowScope = text(raw, "scope", "atlas.scope");
    if (options.scope && rowScope !== undefined && rowScope !== options.scope) {
      continue;
    }
    if (rowCapped(raw)) observerSetCapped = true;
    if (raw.row_type === "observation") continue;
    const family =
      OBSERVER_SEARCH_FAMILY[text(raw, "sourcetype")?.toLowerCase() ?? ""];
    if (family) {
      rawRowsByFamily.set(family, (rawRowsByFamily.get(family) ?? 0) + 1);
    }
  }
  const truncatedFamilies = [...rawRowsByFamily]
    .filter(([, n]) => n > rowLimit)
    .map(([family]) => family)
    .sort();
  if (truncatedFamilies.length > 0) observerSetCapped = true;

  const byObserver = new Map<string, ObserverAccum>();
  for (const raw of rows) {
    const parsed = parseObserverRow(raw, srcNorm, dstNorm, options);
    if (!parsed) continue;
    if (parsed.capped) observerSetCapped = true;
    const acc = byObserver.get(parsed.observerKey) ?? {
      observerKey: parsed.observerKey,
      observerLabel: parsed.observerLabel,
      aliases: new Set<string>(),
      nodeKind: parsed.nodeKind,
      sourceFamily: parsed.sourceFamily,
      sourcetype: parsed.sourcetype,
      forwardObservations: 0,
      reverseObservations: 0,
      firewallAllowForwardCount: 0,
      firewallAllowReverseCount: 0,
      firewallBidirectionalConfirmed: false,
      firewallReturnUnknown: true,
      samplingRates: new Set<number>(),
    };
    for (const alias of parsed.aliases) acc.aliases.add(alias);
    if (parsed.direction === "forward") {
      acc.forwardObservations += parsed.weight;
      if (parsed.isFirewallAllow)
        acc.firewallAllowForwardCount += parsed.weight;
    } else {
      acc.reverseObservations += parsed.weight;
      if (parsed.isFirewallAllow)
        acc.firewallAllowReverseCount += parsed.weight;
    }
    if (parsed.bidirectionalFirewallConfirmed) {
      acc.firewallBidirectionalConfirmed = true;
    }
    if (!parsed.firewallReturnUnknown) {
      acc.firewallReturnUnknown = false;
    }
    if (parsed.samplingRate !== undefined && parsed.samplingRate !== null) {
      acc.samplingRates.add(parsed.samplingRate);
    }
    byObserver.set(parsed.observerKey, acc);
  }

  if (byObserver.size === 0) {
    return {
      status: "not_covered",
      hops: hops.map((hop): DiagnosticTraceHop => ({
        ...hop,
        routingDiagnostics: {
          coverage: "not_covered",
          asymmetricFirewallFlags: [],
          ecmpPolarizationFlags: [],
          badges: [],
          crossSensorSummed: false,
          packetOrderProven: false,
          summary:
            "No forward or reverse NetFlow, sFlow, or firewall observer records matched this pair.",
          limitations: [
            "Missing observations never establish absence of traffic or a packet drop.",
          ],
        },
      })),
      observers: [],
      asymmetricFirewallFindings: [],
      ecmpPolarizationFindings: [],
      forwardObserverCount: 0,
      reverseObserverCount: 0,
      crossSensorSummed: false,
      packetOrderProven: false,
      summary:
        "Routing diagnostics not covered: no NetFlow, sFlow, or firewall observer telemetry matched this pair.",
      limitations: [
        "Missing observer telemetry never proves packet drops or path absence.",
      ],
    };
  }

  const observers: PerObserverDirectionStats[] = [...byObserver.values()]
    .map((acc) => {
      const hasForward =
        acc.forwardObservations > 0 || acc.firewallBidirectionalConfirmed;
      const hasReverse =
        acc.reverseObservations > 0 || acc.firewallBidirectionalConfirmed;
      const directionRole: PerObserverDirectionStats["directionRole"] =
        hasForward && hasReverse
          ? "bidirectional"
          : hasForward
            ? "forward_only"
            : "reverse_only";
      const limitations: string[] = [
        "Per-observer observation count only; traffic is never summed across distinct sensors or flow families.",
      ];
      if (acc.sourceFamily === "stream_sflow") {
        const rates = [...acc.samplingRates].sort((a, b) => a - b);
        limitations.push(
          rates.length
            ? `sFlow sampled estimate (1-in-${rates.join("/")} sampling); not packet-accurate bytes.`
            : "sFlow sampled estimate (sampling rate unreported); not packet-accurate bytes.",
        );
      }
      return {
        observerKey: acc.observerKey,
        observerLabel: acc.observerLabel,
        nodeKind: acc.nodeKind,
        sourceFamily: acc.sourceFamily,
        sourcetype: acc.sourcetype,
        forwardObservations: acc.forwardObservations,
        reverseObservations: acc.reverseObservations,
        directionRole,
        firewallAllowForwardCount: acc.firewallAllowForwardCount,
        firewallAllowReverseCount: acc.firewallAllowReverseCount,
        firewallBidirectionalConfirmed: acc.firewallBidirectionalConfirmed,
        firewallReturnUnknown: acc.firewallReturnUnknown,
        ...(acc.sourceFamily === "stream_sflow"
          ? {
              samplingRateReported:
                acc.samplingRates.size === 1 ? [...acc.samplingRates][0] : null,
            }
          : {}),
        crossSensorSummed: false as const,
        limitations,
      };
    })
    .sort((a, b) => a.observerKey.localeCompare(b.observerKey));

  const forwardObserverCount = observers.filter(
    (o) => o.forwardObservations > 0 || o.firewallBidirectionalConfirmed,
  ).length;
  const reverseObserverCount = observers.filter(
    (o) => o.reverseObservations > 0 || o.firewallBidirectionalConfirmed,
  ).length;

  // 1. Asymmetric stateful-firewall paths (Scenario A2 extension)
  const asymmetricFirewallFindings: AsymmetricFirewallFinding[] = [];
  for (const obs of observers) {
    if (obs.nodeKind !== "firewall") continue;
    if (obs.firewallReturnUnknown) continue;
    const forwardSeen = obs.forwardObservations > 0;
    const reverseSeenAtThisFw =
      obs.reverseObservations > 0 || obs.firewallBidirectionalConfirmed;

    if (
      forwardSeen &&
      obs.firewallAllowForwardCount > 0 &&
      !reverseSeenAtThisFw
    ) {
      const allowNote = " (Allow observed)";
      asymmetricFirewallFindings.push({
        kind: "asymmetric_firewall",
        observerKey: obs.observerKey,
        observerLabel: obs.observerLabel,
        sourcetype: obs.sourcetype,
        directionObserved: "forward",
        missingDirection: "reverse",
        isDropClaim: false,
        severity: "attention",
        summary: `Asymmetric firewall path: ${obs.observerLabel} (${obs.sourcetype}) observed forward traffic${allowNote} for ${options.src} → ${options.dst}, while reverse observations at ${obs.observerLabel} are absent. This indicates asymmetric return routing or missing reverse telemetry — not a packet drop.`,
        limitations: [
          "Absence of reverse firewall observation does not prove a dropped reply; verify return-path observers and firewall logging coverage.",
        ],
      });
    } else if (
      !forwardSeen &&
      !obs.firewallBidirectionalConfirmed &&
      obs.reverseObservations > 0 &&
      obs.firewallAllowReverseCount > 0
    ) {
      asymmetricFirewallFindings.push({
        kind: "asymmetric_firewall",
        observerKey: obs.observerKey,
        observerLabel: obs.observerLabel,
        sourcetype: obs.sourcetype,
        directionObserved: "reverse",
        missingDirection: "forward",
        isDropClaim: false,
        severity: "attention",
        summary: `Asymmetric firewall path: ${obs.observerLabel} (${obs.sourcetype}) observed reverse traffic for ${options.dst} → ${options.src}, while forward observations at ${obs.observerLabel} are absent. This indicates asymmetric forward routing or missing forward telemetry — not a packet drop.`,
        limitations: [
          "Absence of forward firewall observation does not prove a dropped request; verify forward-path observers and firewall logging coverage.",
        ],
      });
    }
  }

  // 2. ECMP hash polarization (Scenario A3 extension) — evaluated strictly per sourceFamily
  interface EcmpGroupSpec {
    hopIndex?: number;
    hopLabel: string;
    candidates: Array<{ id: string; label: string; tokens: string[] }>;
  }
  const ecmpGroups: EcmpGroupSpec[] = [];

  hops.forEach((hop, idx) => {
    if (hop.alternatives && hop.alternatives.length >= 2) {
      ecmpGroups.push({
        hopIndex: idx,
        hopLabel: hop.label,
        candidates: hop.alternatives.map((a) => ({
          id: a.device,
          label: a.label,
          tokens: [a.device, a.label],
        })),
      });
    } else if (hop.device && hop.notSeen && hop.notSeen.length >= 1) {
      ecmpGroups.push({
        hopIndex: idx,
        hopLabel: hop.label,
        candidates: [
          { id: hop.device, label: hop.label, tokens: [hop.device, hop.label] },
          ...hop.notSeen.map((n) => ({
            id: n.device,
            label: n.label,
            tokens: [n.device, n.label],
          })),
        ],
      });
    }
  });

  for (const extra of options.ecmpCandidateGroups ?? []) {
    if (extra.candidates.length >= 2) {
      ecmpGroups.push({
        hopLabel: extra.groupLabel,
        candidates: extra.candidates.map((c) => ({
          id: c,
          label: c,
          tokens: [c],
        })),
      });
    }
  }

  const ecmpPolarizationFindings: EcmpPolarizationFinding[] = [];
  const findingsByHopIndex = new Map<number, EcmpPolarizationFinding[]>();
  const families: ObserverSourceFamily[] = ["stream_netflow", "stream_sflow"];

  for (const group of ecmpGroups) {
    for (const family of families) {
      const familyObservers = [...byObserver.values()].filter(
        (o) => o.sourceFamily === family,
      );
      if (familyObservers.length === 0) continue;

      const candidateShares: EcmpCandidateShare[] = group.candidates.map(
        (c) => {
          const matched = familyObservers.filter((o) =>
            hopCandidateMatchesObserver(
              c.tokens,
              [...o.aliases],
              o.observerLabel,
            ),
          );
          const obsCount = matched.reduce(
            (sum, m) => sum + m.forwardObservations + m.reverseObservations,
            0,
          );
          return {
            observer: c.label,
            observations: obsCount,
            share: 0,
          };
        },
      );

      const familyTotal = candidateShares.reduce(
        (sum, c) => sum + c.observations,
        0,
      );
      if (familyTotal < minObs) continue;

      for (const c of candidateShares) {
        c.share = c.observations / familyTotal;
      }

      const sorted = [...candidateShares].sort(
        (a, b) => b.observations - a.observations,
      );
      const top = sorted[0];
      if (!top || top.share < threshold) continue;

      const pct = Math.round(top.share * 100);
      const sourcetype = familyObservers[0].sourcetype;
      const finding: EcmpPolarizationFinding = {
        kind: "ecmp_polarization",
        hopLabel: group.hopLabel,
        dominantObserver: top.observer,
        dominantShare: top.share,
        sourceFamily: family,
        sourcetype,
        candidates: sorted,
        isFault: false,
        severity: "advisory",
        summary: `ECMP hash polarization advisory (${sourcetype}): ${top.observer} carried ${pct}% (${top.observations}/${familyTotal}) of per-family observations across ${group.candidates.length} equal-cost candidates. This reflects uneven ECMP hash distribution or sampling skew, not a link fault or packet drop.`,
        limitations: [
          "Evaluated strictly within one observer family without summing NetFlow and sFlow counts.",
          "Observed dominance does not prove a fault on the less-observed equal-cost member or which member forwarded individual packets.",
        ],
      };
      ecmpPolarizationFindings.push(finding);
      if (group.hopIndex !== undefined) {
        const list = findingsByHopIndex.get(group.hopIndex) ?? [];
        list.push(finding);
        findingsByHopIndex.set(group.hopIndex, list);
      }
    }
  }

  // Annotate existing TraceHops without inventing hops.
  const annotatedHops: DiagnosticTraceHop[] = hops.map((hop, idx) => {
    const hopTokens = [
      hop.device,
      hop.label,
      ...(hop.alternatives ?? []).flatMap((a) => [a.device, a.label]),
    ].filter((x): x is string => Boolean(x));

    const matchedFwFindings = asymmetricFirewallFindings.filter((f) => {
      const acc = byObserver.get(f.observerKey);
      return (
        hop.kind === "firewall" &&
        acc !== undefined &&
        hopCandidateMatchesObserver(
          hopTokens,
          [...acc.aliases],
          acc.observerLabel,
        )
      );
    });
    const matchedEcmpFindings = findingsByHopIndex.get(idx) ?? [];
    const badges: string[] = [];
    if (matchedFwFindings.length > 0) badges.push("Asymmetric Firewall Path");
    if (matchedEcmpFindings.length > 0) badges.push("ECMP Hash Polarization");

    const matchedObs = observers.filter((o) => {
      const acc = byObserver.get(o.observerKey);
      return (
        acc !== undefined &&
        hopCandidateMatchesObserver(
          hopTokens,
          [...acc.aliases],
          acc.observerLabel,
        )
      );
    });

    const summary =
      matchedFwFindings[0]?.summary ??
      matchedEcmpFindings[0]?.summary ??
      (matchedObs.length
        ? `Observed by ${matchedObs.map((o) => `${o.observerLabel} (${o.directionRole})`).join(", ")}.`
        : "No directional observer records matched this hop.");

    const annotation: HopRoutingDiagnosticAnnotation = {
      coverage:
        matchedObs.length > 0 || matchedEcmpFindings.length > 0
          ? "covered"
          : "not_covered",
      asymmetricFirewallFlags: matchedFwFindings,
      ecmpPolarizationFlags: matchedEcmpFindings,
      badges,
      crossSensorSummed: false,
      packetOrderProven: false,
      summary,
      limitations: [
        "Observations are per-observer and do not prove packet traversal order.",
      ],
    };
    return {
      ...hop,
      routingDiagnostics: annotation,
    };
  });

  const hasFwAsym = asymmetricFirewallFindings.length > 0;
  const hasPolar = ecmpPolarizationFindings.length > 0;
  // Forward-only and reverse-only observers together are the signature of
  // asymmetric switching, so symmetry needs every observer to see both ways.
  // A capped observer set may have dropped exactly the one-way observer.
  const hasBidirectionalCoverage =
    !observerSetCapped &&
    observers.length > 0 &&
    observers.every((o) => o.directionRole === "bidirectional");
  const status: AsymmetricRoutingAuditResult["status"] =
    hasFwAsym && hasPolar
      ? "asymmetric_and_polarized"
      : hasFwAsym
        ? "asymmetric_firewall"
        : hasPolar
          ? "ecmp_polarization"
          : hasBidirectionalCoverage
            ? "symmetric_observed"
            : "partial";

  const summaryParts: string[] = [];
  if (hasFwAsym) {
    summaryParts.push(asymmetricFirewallFindings[0].summary);
  }
  if (hasPolar) {
    summaryParts.push(ecmpPolarizationFindings[0].summary);
  }
  if (status === "partial" && observerSetCapped) {
    summaryParts.push(
      `Observer telemetry is capped (${truncatedFamilies.length ? `more than ${rowLimit} ${truncatedFamilies.join(", ")} rows` : "observers_capped/records_capped"}); ${observers.length} observer${observers.length === 1 ? "" : "s"} shown (${forwardObserverCount} forward, ${reverseObserverCount} reverse) are a lower bound, so symmetry cannot be confirmed.`,
    );
  } else if (status === "partial") {
    summaryParts.push(
      `Observed one-way telemetry only (${forwardObserverCount} forward, ${reverseObserverCount} reverse) across ${observers.length} observer${observers.length === 1 ? "" : "s"}; bidirectional symmetry cannot be confirmed without reverse observations or responder counters.`,
    );
  } else if (status === "symmetric_observed") {
    summaryParts.push(
      `Observed ${observers.length} independent observer${observers.length === 1 ? "" : "s"} (${forwardObserverCount} forward, ${reverseObserverCount} reverse) with no asymmetric firewall or ECMP polarization flags.`,
    );
  }

  return {
    status,
    hops: annotatedHops,
    observers,
    asymmetricFirewallFindings,
    ecmpPolarizationFindings,
    forwardObserverCount,
    reverseObserverCount,
    crossSensorSummed: false,
    packetOrderProven: false,
    summary: summaryParts.join(" "),
    limitations: [
      "Traffic counters are never summed across distinct sensors or across NetFlow, sFlow, and firewall families.",
      "Observations are per-observer and never prove packet traversal order or silent drops.",
      ...(observerSetCapped
        ? [
            "Observer or record set was capped; unseen observers may carry one-way traffic, so symmetric_observed is never reported.",
          ]
        : []),
      ...(observers.some(
        (o) => o.nodeKind === "firewall" && o.firewallReturnUnknown,
      )
        ? [
            "FTD path-trace observations without responder_bytes/responder_packets cannot confirm or deny return traffic; Asymmetric Firewall Path is not claimed.",
          ]
        : []),
    ],
  };
}
