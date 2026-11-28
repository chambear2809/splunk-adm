import type { TraceHop } from "../../data/pathTrace";
import { normalizeGnmiRows } from "./normalize";
import { GNMI_RECEIVER_MATURITY } from "./search";
import type {
  GnmiAnnotatedTraceHop,
  GnmiContextRequest,
  GnmiInterfaceHealthSample,
} from "./types";

function observedHopIfIndexes(hop: TraceHop): string[] {
  return [
    ...new Set(
      [hop.in, hop.out, ...hop.seen]
        .flatMap((label) => label?.split(/\s*,\s*/) ?? [])
        .flatMap((label) => /^ifIndex ([1-9]\d{0,9})$/.exec(label)?.[1] ?? []),
    ),
  ];
}

function isEligibleNetflowHop(hop: TraceHop): boolean {
  return (
    hop.kind === "switch" &&
    hop.evidence === "observed" &&
    hop.sources.includes("Stream NetFlow") &&
    Boolean(hop.device)
  );
}

function toInterfaceContextEntry(
  sample: GnmiInterfaceHealthSample,
): NonNullable<TraceHop["interfaceContext"]>[number] {
  return {
    interface: sample.interface,
    ...(sample.ifIndex ? { ifIndex: sample.ifIndex } : {}),
    authority: sample.authority,
    ...(sample.operStatus ? { operStatus: sample.operStatus } : {}),
    counters: sample.counters,
  };
}

/**
 * Add exact interface health to observed NetFlow switch hops without ever
 * creating or ordering Path Trace hops. Preserves the pilot `gnmiContext.ts`
 * contract (`maxSampleAge = 30`, exact `atlas.scope`, fail-closed ambiguity).
 */
export function attachGnmiContext(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  request: GnmiContextRequest,
): TraceHop[] {
  if (
    !request.scope ||
    request.earliest === undefined ||
    request.latest === undefined
  ) {
    return [...hops];
  }

  const normalized = normalizeGnmiRows(rows, request);
  const byAuthorityAndIndex = new Map<string, GnmiInterfaceHealthSample>();
  for (const sample of normalized.interfaces) {
    if (!sample.ifIndex) continue;
    byAuthorityAndIndex.set(`${sample.authority}|${sample.ifIndex}`, sample);
  }

  return hops.map((hop) => {
    if (!isEligibleNetflowHop(hop)) return hop;
    const indexes = observedHopIfIndexes(hop);
    const contexts = indexes.flatMap((index) => {
      const sample = byAuthorityAndIndex.get(`${hop.device}|${index}`);
      return sample ? [toInterfaceContextEntry(sample)] : [];
    });
    return contexts.length ? { ...hop, interfaceContext: contexts } : hop;
  });
}

/**
 * Graduated multi-vendor attachment that preserves `TraceHop.interfaceContext`
 * and adds optional `gnmiTelemetry` (BGP neighbors, transceiver DOM, QoS queues,
 * vendor, transport mode, and explicit qualification status) to existing observed
 * hops without creating or ordering hops.
 */
export function attachGnmiExtendedContext(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  request: GnmiContextRequest,
): GnmiAnnotatedTraceHop[] {
  if (
    !request.scope ||
    request.earliest === undefined ||
    request.latest === undefined
  ) {
    return [...hops];
  }

  const normalized = normalizeGnmiRows(rows, request);
  const byAuthorityAndIndex = new Map<string, GnmiInterfaceHealthSample>();
  const ifacesByAuthority = new Map<string, GnmiInterfaceHealthSample[]>();
  for (const sample of normalized.interfaces) {
    if (sample.ifIndex) {
      byAuthorityAndIndex.set(`${sample.authority}|${sample.ifIndex}`, sample);
    }
    const list = ifacesByAuthority.get(sample.authority) ?? [];
    list.push(sample);
    ifacesByAuthority.set(sample.authority, list);
  }

  return hops.map((hop) => {
    if (hop.kind !== "switch" || hop.evidence !== "observed" || !hop.device) {
      return hop;
    }

    const authority = hop.device;
    const indexes = observedHopIfIndexes(hop);
    const matchedIfaces = isEligibleNetflowHop(hop)
      ? indexes.flatMap((index) => {
          const sample = byAuthorityAndIndex.get(`${authority}|${index}`);
          return sample ? [sample] : [];
        })
      : [];
    const matchedIfaceNames = new Set(matchedIfaces.map((i) => i.interface));

    const bgpNeighbors = normalized.bgpNeighbors.filter(
      (b) => b.authority === authority,
    );
    const transceiverDom = normalized.transceiverDom.filter(
      (d) =>
        d.authority === authority &&
        (!d.interface ||
          matchedIfaceNames.size === 0 ||
          matchedIfaceNames.has(d.interface)),
    );
    const qosQueues = normalized.qosQueues.filter(
      (q) =>
        q.authority === authority &&
        (matchedIfaceNames.size === 0 || matchedIfaceNames.has(q.interface)) &&
        (!q.ifIndex || indexes.length === 0 || indexes.includes(q.ifIndex)),
    );

    const contexts = matchedIfaces.map(toInterfaceContextEntry);
    const hasExtended =
      bgpNeighbors.length > 0 ||
      transceiverDom.length > 0 ||
      qosQueues.length > 0;

    if (contexts.length === 0 && !hasExtended) {
      return hop;
    }

    const allIfaces = ifacesByAuthority.get(authority) ?? [];
    const vendors = [
      ...new Set([
        ...matchedIfaces.map((i) => i.vendor),
        ...bgpNeighbors.map((b) => b.vendor),
        ...transceiverDom.map((d) => d.vendor),
        ...qosQueues.map((q) => q.vendor),
      ]),
    ].filter((v) => v !== "unknown");
    const transports = [
      ...new Set([
        ...matchedIfaces.map((i) => i.transport),
        ...bgpNeighbors.map((b) => b.transport),
        ...transceiverDom.map((d) => d.transport),
        ...qosQueues.map((q) => q.transport),
      ]),
    ];

    const qualification =
      !hasExtended &&
      matchedIfaces.length > 0 &&
      matchedIfaces.every((i) => i.qualification === "qualified_pilot") &&
      allIfaces.every((i) => i.qualification === "qualified_pilot")
        ? "qualified_pilot"
        : "unqualified";

    return {
      ...hop,
      ...(contexts.length ? { interfaceContext: contexts } : {}),
      ...(hasExtended ||
      matchedIfaces.some((i) => i.qualification === "unqualified")
        ? {
            gnmiTelemetry: {
              qualification,
              maturity: GNMI_RECEIVER_MATURITY,
              vendors: vendors.length ? vendors : ["unknown"],
              transports: transports.length ? transports : ["dial_in"],
              bgpNeighbors,
              transceiverDom,
              qosQueues,
              note:
                qualification === "qualified_pilot"
                  ? "gNMI pilot interface context only; never creates or orders hops."
                  : "Unqualified OpenConfig gNMI context (alpha receiver; unverified in live multi-vendor feed); never creates or orders hops.",
            },
          }
        : {}),
    };
  });
}
