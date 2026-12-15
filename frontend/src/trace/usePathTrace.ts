import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DEMO_PATH_TRACE_PAIR,
  demoGraph,
  demoPathTraceRows,
  demoVsphereTopology,
  prepareDemo,
} from "../data/demoClient";
import {
  fabricEvidenceRows,
  pathTraceDrops,
  pathTraceObservers,
  resolveTraceEndpoint,
  tracePath,
  type PathTrace,
} from "../data/pathTrace";
import { pathTraceSearch } from "../data/deviceFlows";
import { l3outRows } from "../data/l3outEgress";
import type { SearchClient } from "../data/searchClient";
import type { Graph } from "../graph";
import { indexTopology, type Topology, type TopologyIndex } from "../topology";
import { traceSummary, traceTopology, type TraceSummary } from "./traceModel";
import {
  isIpLiteral,
  loadStandaloneTrace,
  traceWindow,
} from "./standaloneTrace";
import { emptyTopology } from "../topology";
import { sourceLabel } from "../glossary";
import { singleScope, useRoutingScopes } from "../data/routingScopes";
import { resolveTime } from "../data/timeBounds";
import { assemblePathEvidence } from "./pathEvidence";
import { nativeObservationHops, nativeSourceHops } from "./nativeObservations";
import { attachGnmiContext } from "./gnmiContext";
import {
  attachIntersightFiHops,
  extractIntersightRedundancyFlags,
} from "./intersight";
import { auditAsymmetricRouting, auditPathMtu } from "./pathDiagnostics";
import type { TraceHop } from "../data/pathTrace";

export const MAX_PATH_TRACE_ROWS = 2000;

function attachPathDiagnostics(
  hops: readonly TraceHop[],
  rows: readonly unknown[],
  request: TraceRequest,
  window?: { start: number; end: number },
): { hops: TraceHop[]; notes: string[] } {
  const intersightHops = attachIntersightFiHops(hops, rows, {
    scope: request.scope ?? "",
    earliest: window?.start ?? 0,
    latest: window?.end ?? 0,
  });
  const mtu = auditPathMtu(intersightHops, rows, {
    scope: request.scope,
    earliest: window?.start,
    latest: window?.end,
    src: request.src,
    dst: request.dst,
  });
  const routing = auditAsymmetricRouting(mtu.hops, rows, {
    scope: request.scope,
    earliest: window?.start,
    latest: window?.end,
    src: request.src,
    dst: request.dst,
  });
  const notes: string[] = [];
  if (mtu.status !== "not_covered" && mtu.summary) notes.push(mtu.summary);
  if (routing.status !== "not_covered" && routing.summary)
    notes.push(routing.summary);
  for (const flag of extractIntersightRedundancyFlags(intersightHops)) {
    notes.push(flag.reason);
  }
  return { hops: routing.hops, notes };
}

export interface TraceRequest {
  src: string;
  dst: string;
  scope?: string;
}
export type TraceResult =
  | { status: "idle" }
  | { status: "waiting" }
  | { status: "loading" }
  | { status: "error"; error: string }
  | {
      status: "done";
      trace: PathTrace;
      summary: TraceSummary;
      topo: TopologyIndex;
    };

/** Pure assembly once rows are known; exported for tests. */
export function assembleTrace(
  request: TraceRequest,
  graph: Graph,
  topology: Topology,
  rows: readonly unknown[],
) {
  const topo = indexTopology(traceTopology(topology, rows));
  const trace = tracePath({
    ...request,
    graph,
    topology: topo,
    observers: pathTraceObservers(rows),
    fabricEvidence: fabricEvidenceRows(rows),
    l3out: l3outRows(rows),
    drops: pathTraceDrops(rows),
  });
  const sourceScope = trace.src.node?.attributes?.scope;
  const targetScope = trace.dst.node?.attributes?.scope;
  const resolvedScope =
    request.scope ??
    (sourceScope && sourceScope === targetScope ? sourceScope : undefined) ??
    graph.boundary.vmScope;
  const graphStart = Date.parse(graph.window.start) / 1000;
  const graphEnd = Date.parse(graph.window.end) / 1000;
  const resolvedWindow =
    Number.isFinite(graphStart) &&
    Number.isFinite(graphEnd) &&
    graphEnd > graphStart
      ? { start: graphStart, end: graphEnd }
      : undefined;
  const diagnosed = attachPathDiagnostics(
    trace.hops,
    rows,
    { ...request, scope: resolvedScope },
    resolvedWindow,
  );
  return {
    trace: {
      ...trace,
      hops: diagnosed.hops,
      notes: [...trace.notes, ...diagnosed.notes],
    },
    summary: traceSummary(rows),
    topo,
  };
}

/** Scoped observations are not a reconstructed route. */
export function assembleScopedTrace(
  request: TraceRequest,
  graph: Graph,
  rows: readonly unknown[],
  window?: { start: number; end: number },
) {
  const topo = indexTopology(emptyTopology());
  const sources = new Map<string, { records: number; drops: number }>();
  let capped = false;
  for (const value of rows) {
    if (!value || typeof value !== "object") continue;
    const row = value as Record<string, unknown>;
    if (row.row_type !== "observation" || typeof row.flow_source !== "string")
      continue;
    if (row.observers_capped === "1" || row.observers_capped === 1)
      capped = true;
    const count = Number(row.records);
    if (Number.isFinite(count) && count >= 0) {
      const previous = sources.get(row.flow_source) ?? { records: 0, drops: 0 };
      const drops = Number(row.drops);
      sources.set(row.flow_source, {
        records: previous.records + count,
        drops:
          previous.drops + (Number.isFinite(drops) && drops > 0 ? drops : 0),
      });
    }
  }
  const nativeHops = attachPathDiagnostics(
    attachGnmiContext(
      [
        ...nativeSourceHops(rows, request),
        ...nativeObservationHops(rows, request),
      ],
      rows,
      { scope: request.scope, earliest: window?.start, latest: window?.end },
    ),
    rows,
    request,
    window,
  );
  const gap = "A complete scoped packet route is unavailable for this window.";
  const hops = nativeHops.hops;
  const trace: PathTrace = {
    status: "partial",
    src: resolveTraceEndpoint(request.src, graph, topo),
    dst: resolveTraceEndpoint(request.dst, graph, topo),
    hops: hops.length
      ? hops
      : [{ kind: "gap", label: gap, evidence: "gap", sources: [], seen: [] }],
    gaps: hops.length
      ? hops.filter((hop) => hop.evidence === "gap").map((hop) => hop.label)
      : [gap],
    conversations: [],
    drops: [],
    notes: [
      "Observations from different sources may describe the same traffic; counts are not combined.",
      ...[...sources].map(
        ([source, count]) =>
          `${sourceLabel(source)}: ${count.records} observed records${count.drops ? `, including ${count.drops} ${count.drops === 1 ? "drop" : "drops"}` : ""}.`,
      ),
      ...(capped
        ? [
            "The observation limit was reached; displayed source counts are incomplete.",
          ]
        : []),
      "Source coverage and identity may be incomplete; missing observations do not prove absence.",
      ...nativeHops.notes,
    ],
  };
  return { trace, summary: traceSummary([]), topo };
}

/** Combine bounded captures with independently reported source observations. */
export function assembleStandaloneResult(
  request: TraceRequest,
  result: {
    addresses: TraceRequest;
    window?: { start: number; end: number };
    graph: Graph;
    rows: readonly unknown[];
    evidence: Parameters<typeof assemblePathEvidence>[2];
    warnings?: readonly string[];
  },
) {
  const addresses = { ...result.addresses, scope: request.scope };
  const scoped = assembleScopedTrace(
    addresses,
    result.graph,
    result.rows,
    result.window,
  );
  if (result.warnings?.length) {
    scoped.trace.notes = [
      ...scoped.trace.notes,
      ...result.warnings.map((warning) => `Trace data quality: ${warning}`),
    ];
  }
  if (!result.evidence.length) return scoped;
  const trace = assemblePathEvidence(request, result.graph, result.evidence);
  const nativeHops = scoped.trace.hops.filter(
    (hop) =>
      hop.kind !== "gap" || hop.sources.length || scoped.trace.hops.length > 1,
  );
  return {
    trace: {
      ...trace,
      hops: [...trace.hops, ...nativeHops],
      gaps: [
        ...trace.gaps,
        ...nativeHops
          .filter((hop) => hop.evidence === "gap")
          .map((hop) => hop.label),
      ],
      notes: [...trace.notes, ...scoped.trace.notes],
    },
    summary: traceSummary([]),
    topo: scoped.topo,
  };
}

/** Resolves a name or IP to the IP adm_path_trace needs. */
export function traceAddress(
  query: string,
  graph: Graph,
  topo: TopologyIndex,
): string | undefined {
  const q = query.trim();
  if (isIpLiteral(q)) return q;
  const node = resolveTraceEndpoint(q, graph, topo).node;
  const addresses = [...new Set(node?.addresses?.filter(isIpLiteral))];
  return addresses.length === 1 ? addresses[0] : undefined;
}

// External IPs may be absent from an application graph. The scoped server
// search qualifies their observations independently of application membership.
export function mapTraceScope(
  pair: TraceRequest,
  source: ReturnType<typeof resolveTraceEndpoint>,
  target: ReturnType<typeof resolveTraceEndpoint>,
): string {
  const scope =
    pair.scope ||
    source.node?.attributes?.scope ||
    target.node?.attributes?.scope;
  if (!scope)
    throw new Error("Choose a mapped routing scope for these endpoints.");
  for (const endpoint of [source, target]) {
    const mapped = endpoint.node?.attributes?.scope;
    if (endpoint.candidates > 1)
      throw new Error(
        "Multiple identities match " +
          endpoint.query +
          ". Narrow the selection.",
      );
    if (mapped && mapped !== scope)
      throw new Error(
        endpoint.query + " is outside the selected routing scope.",
      );
    if (!mapped && !isIpLiteral(endpoint.query.trim()))
      throw new Error(
        "No verified routing scope for " +
          endpoint.query +
          ". Enter its IP address.",
      );
  }
  return scope;
}

/**
 * Runs one source → destination trace. Demo uses the captured ACI pair; live
 * issues adm_path_trace for the resolved addresses within the time range and
 * assembles hops against the loaded map graph and inventory.
 */
export function usePathTrace({
  request,
  demo,
  client,
  graph,
  topology,
  earliest,
  latest,
  timezone,
}: {
  request?: TraceRequest;
  demo: boolean;
  client?: SearchClient;
  /** Loaded live map graph; undefined until the map is built. */
  graph?: Graph;
  topology?: Topology;
  earliest: string;
  latest?: string;
  timezone?: string;
}): TraceResult & { cancel: () => void; retry: () => void } {
  const [result, setResult] = useState<TraceResult>({ status: "idle" });
  const [nonce, setNonce] = useState(0);
  const controller = useRef<AbortController | undefined>(undefined);
  const cancel = useCallback(() => {
    controller.current?.abort();
    setResult((r) =>
      r.status === "loading" ? { status: "error", error: "Cancelled" } : r,
    );
  }, []);
  const needsScope = !!request && !request.scope && !demo && !!client;
  const scopes = useRoutingScopes(needsScope, "mapped", undefined, client);
  const retry = useCallback(() => {
    if (needsScope && scopes.status === "error") scopes.retry();
    else setNonce((n) => n + 1);
  }, [needsScope, scopes]);
  const requestedScope =
    request?.scope ?? (needsScope ? singleScope(scopes, "") : undefined);
  const loadingScope =
    needsScope && (scopes.status === "idle" || scopes.status === "loading");
  const src = request?.src,
    dst = request?.dst;
  useEffect(() => {
    controller.current?.abort();
    if (!src || !dst) {
      setResult({ status: "idle" });
      return;
    }
    const next = new AbortController();
    controller.current = next;
    const done = (r: TraceResult) => {
      if (!next.signal.aborted) setResult(r);
    };
    const pair = { src, dst, scope: requestedScope };
    if (!__ADM_SPLUNK_BUILD__ && demo) {
      setResult({ status: "loading" });
      void prepareDemo()
        .then(() => {
          const rows =
            src === DEMO_PATH_TRACE_PAIR.src && dst === DEMO_PATH_TRACE_PAIR.dst
              ? demoPathTraceRows()
              : [];
          done({
            status: "done",
            ...assembleTrace(
              pair,
              demoGraph("aci"),
              demoVsphereTopology(),
              rows,
            ),
          });
        })
        .catch((e: unknown) =>
          done({
            status: "error",
            error: e instanceof Error ? e.message : "Demo data unavailable",
          }),
        );
      return () => next.abort();
    }
    if (!client || loadingScope) {
      setResult({ status: "waiting" });
      return () => next.abort();
    }
    const fail = (e: unknown) =>
      done({
        status: "error",
        error: e instanceof Error ? e.message : "Path trace failed",
      });
    if (!graph || !topology) {
      // No map: resolve names and assemble the path from server-side rows.
      const now = Date.now() / 1000;
      const start = resolveTime(earliest, timezone, now);
      const end = resolveTime(latest ?? "now", timezone, now);
      if (start === undefined || end === undefined || end <= start) {
        fail(new Error("Select a valid time window before tracing."));
        return () => next.abort();
      }
      const windowStart = String(Math.floor(start));
      const windowEnd = String(Math.floor(end));
      setResult({ status: "loading" });
      void loadStandaloneTrace(client, pair, {
        earliest: windowStart,
        latest: windowEnd,
        timezone,
        signal: next.signal,
        scope: pair.scope,
      })
        .then((r) =>
          done({
            status: "done",
            ...assembleStandaloneResult(pair, r),
          }),
        )
        .catch(fail);
      return () => next.abort();
    }
    const topo = indexTopology(topology);
    const a = traceAddress(src, graph, topo),
      b = traceAddress(dst, graph, topo);
    if (!a || !b || a === b) {
      fail(
        new Error(
          a && b
            ? "Source and destination are the same address."
            : "Choose two unambiguous endpoint addresses.",
        ),
      );
      return () => next.abort();
    }
    // Picker edits may describe a different window than the graph and
    // topology already displayed. Always use the loaded graph's bounds.
    const start = Date.parse(graph.window.start) / 1000;
    const end = Date.parse(graph.window.end) / 1000;
    let scope: string;
    try {
      traceWindow(String(start), String(end));
      const selectedScope = mapTraceScope(
        pair,
        resolveTraceEndpoint(src, graph, topo),
        resolveTraceEndpoint(dst, graph, topo),
      );
      pathTraceSearch(a, b, selectedScope);
      scope = selectedScope;
    } catch (e) {
      fail(e);
      return () => next.abort();
    }
    setResult({ status: "loading" });
    void loadStandaloneTrace(
      client,
      { src: a, dst: b },
      {
        earliest: String(start),
        latest: String(end),
        scope,
        timezone,
        signal: next.signal,
      },
    )
      .then((r) =>
        done({
          status: "done",
          ...assembleStandaloneResult({ ...pair, scope }, r),
        }),
      )
      .catch(fail);
    return () => next.abort();
  }, [
    src,
    dst,
    requestedScope,
    loadingScope,
    demo,
    client,
    graph,
    topology,
    earliest,
    latest,
    timezone,
    nonce,
  ]);
  return useMemo(() => ({ ...result, cancel, retry }), [result, cancel, retry]);
}
