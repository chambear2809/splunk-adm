import { literal, normalizeIp } from "../evidence";
import {
  assertSafeOtelSpl,
  ensureObjectRow,
  finiteNumber,
  nonNegativeNumber,
  OTEL_NETWORK_DEFAULT_MAX_ROWS,
  OTEL_NETWORK_MAX_EVENTS_WINDOW_SECONDS,
  OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS,
  parseEpochSeconds,
  pickFirst,
  quoteDimensionName,
  quoteMetricName,
  scalarString,
  stripSensitiveKeys,
  validateOtelIndex,
  validatePositiveMaxRows,
  validateTimeBounds,
  type OtelCoverageMetadata,
} from "./shared";

export const OBI_ADAPTER_ID = "otel_obi_ebpf" as const;
export const OBI_MATURITY = "alpha_unqualified" as const;
export const OBI_SCHEMA_QUALIFIED = false as const;
/**
 * Explicit opt-in flag: OBI stays disabled by default until an administrator
 * verifies kernel eligibility (Linux >= 5.8 / RHEL >= 4.18) and confirms
 * Cilium Hubble is NOT active on the target cluster.
 */
export const OBI_EXPERIMENTAL_OPT_IN_DEFAULT = false as const;

export const OBI_SPAN_SOURCETYPES = ["otel:traces", "otel:obi:spans"] as const;

export const OBI_METRIC_NAMES = [
  "http.server.request.duration",
  "http.client.request.duration",
  "rpc.server.duration",
  "db.client.operation.duration",
] as const;

/**
 * Strictly allowlisted OBI span fields. Never includes `_raw`, `http_url`,
 * `url.full`, `url.query`, `db.statement`, `src_user`, `dest_user`,
 * `enduser.id`, `cookie`, `authorization`, or credentials.
 */
export const OBI_SPAN_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "trace_id",
  "span_id",
  "parent_span_id",
  "span.kind",
  "service.name",
  "k8s.cluster.name",
  "k8s.namespace.name",
  "k8s.pod.name",
  "k8s.node.name",
  "server.address",
  "server.port",
  "network.peer.address",
  "network.peer.port",
  "network.transport",
  "network.protocol.name",
  "http.request.method",
  "http.response.status_code",
  "rpc.system",
  "db.system",
  "duration_ms",
  "status.code",
] as const;

const FOREIGN_FLOW_SOURCETYPES = new Set([
  "cilium:hubble:flow",
  "stream:netflow",
  "stream:sflow",
  "stream:tcp",
  "cisco:dc:nd:flows",
]);

const UNSUPPORTED_OBI_DISTRIBUTIONS = new Set([
  "eks/fargate",
  "gke/autopilot",
  "windows",
  "fips",
]);

export type FlowObservationPlane =
  "otel_obi_ebpf" | "cilium_hubble" | "stream_netflow" | "stream_sflow";

export interface ObiOptInContext {
  cluster: string;
  optIn?: boolean;
  cni?: string;
  hubbleActive?: boolean;
  activeSources?: readonly string[];
  distribution?: string;
}

export type ObiOptInBlockCode =
  | "opt_in_required"
  | "hubble_active_double_count_guard"
  | "cilium_cni_use_hubble"
  | "unsupported_runtime";

export type ObiOptInDecision =
  | {
      enabled: true;
      cluster: string;
      optInDefault: typeof OBI_EXPERIMENTAL_OPT_IN_DEFAULT;
      mergeableWithHubbleOrNetflow: false;
      reason: string;
      warnings: string[];
    }
  | {
      enabled: false;
      cluster: string;
      optInDefault: typeof OBI_EXPERIMENTAL_OPT_IN_DEFAULT;
      blockCode: ObiOptInBlockCode;
      mergeableWithHubbleOrNetflow: false;
      reason: string;
      warnings: string[];
    };

/**
 * Evaluates whether OBI eBPF correlation/ingestion may be enabled for a cluster.
 * Fail-closed: requires explicit `optIn === true`, refuses whenever Hubble or
 * Cilium CNI is active (to prevent flow/service-call double-counting), and
 * refuses unsupported runtimes (Fargate, GKE Autopilot, Windows, FIPS).
 */
export function evaluateObiClusterOptIn(
  ctx: ObiOptInContext,
): ObiOptInDecision {
  const cluster = literal(ctx.cluster, 128);
  const warnings = [
    "OBI (opentelemetry-ebpf-instrumentation) is alpha/experimental and UNQUALIFIED against live Splunk telemetry.",
    "Never sum OBI eBPF counts or latency totals with Cilium Hubble, NetFlow, or sFlow.",
  ];

  if (ctx.optIn !== true) {
    return {
      enabled: false,
      cluster,
      optInDefault: OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
      blockCode: "opt_in_required",
      mergeableWithHubbleOrNetflow: false,
      reason:
        "OBI is disabled by default (opt-in required). Enable only on verified non-Cilium Linux clusters.",
      warnings,
    };
  }

  const normalizedSources = (ctx.activeSources ?? []).map((s) =>
    s.trim().toLowerCase(),
  );
  const hubbleSourcePresent = normalizedSources.some(
    (s) =>
      s.includes("hubble") || s === "cilium:hubble:flow" || s === "dns_hubble",
  );
  if (ctx.hubbleActive === true || hubbleSourcePresent) {
    return {
      enabled: false,
      cluster,
      optInDefault: OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
      blockCode: "hubble_active_double_count_guard",
      mergeableWithHubbleOrNetflow: false,
      reason: `Refusing to enable OBI on cluster "${cluster}" while Cilium Hubble is active; running both creates double-counted service calls and socket flows.`,
      warnings,
    };
  }

  const cniLower = ctx.cni?.trim().toLowerCase();
  if (cniLower === "cilium") {
    return {
      enabled: false,
      cluster,
      optInDefault: OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
      blockCode: "cilium_cni_use_hubble",
      mergeableWithHubbleOrNetflow: false,
      reason: `Cluster "${cluster}" uses Cilium CNI; use Hubble directly instead of OBI to prevent double-counting.`,
      warnings,
    };
  }

  const distLower = ctx.distribution?.trim().toLowerCase();
  if (distLower && UNSUPPORTED_OBI_DISTRIBUTIONS.has(distLower)) {
    return {
      enabled: false,
      cluster,
      optInDefault: OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
      blockCode: "unsupported_runtime",
      mergeableWithHubbleOrNetflow: false,
      reason: `OBI is not supported on "${distLower}" (requires privileged eBPF on Linux amd64/arm64 kernel >= 5.8).`,
      warnings,
    };
  }

  return {
    enabled: true,
    cluster,
    optInDefault: OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
    mergeableWithHubbleOrNetflow: false,
    reason: `OBI opt-in verified for non-Cilium cluster "${cluster}".`,
    warnings,
  };
}

/**
 * Throws if OBI cannot be safely enabled without risking double-counting or
 * violating opt-in/runtime boundaries.
 */
export function assertObiNoDoubleCount(ctx: ObiOptInContext): void {
  const decision = evaluateObiClusterOptIn(ctx);
  if (!decision.enabled) {
    throw new Error(decision.reason);
  }
}

/**
 * Cross-plane summing guard: OBI eBPF observations are never mergeable with
 * Hubble, NetFlow, or sFlow totals.
 */
export function areFlowPlanesMergeable(
  planeA: FlowObservationPlane,
  planeB: FlowObservationPlane,
): boolean {
  return planeA === "otel_obi_ebpf" && planeB === "otel_obi_ebpf";
}

/**
 * Rejects any record set that mixes OBI records with foreign flow planes
 * (`cilium:hubble:flow`, `stream:netflow`, `stream:sflow`).
 */
export function assertNoCrossPlaneFlowMix(rows: readonly unknown[]): void {
  for (const row of rows) {
    const obj = ensureObjectRow(row);
    if (!obj) continue;
    const sourcetype = scalarString(obj.sourcetype, 128)?.toLowerCase();
    if (sourcetype && FOREIGN_FLOW_SOURCETYPES.has(sourcetype)) {
      throw new Error(
        `Cross-plane double-counting guard: cannot mix "${sourcetype}" with OBI eBPF observations.`,
      );
    }
    const plane = scalarString(obj.observationPlane ?? obj.sourcePlane, 64);
    if (plane && plane !== OBI_ADAPTER_ID) {
      throw new Error(
        `Cross-plane double-counting guard: cannot sum "${plane}" with ${OBI_ADAPTER_ID}.`,
      );
    }
  }
}

export interface BuildObiSearchOptions extends ObiOptInContext {
  index: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
  namespace?: string;
  serviceName?: string;
  sourcetype?: (typeof OBI_SPAN_SOURCETYPES)[number];
}

export type ObiSearchPlan =
  | {
      status: "ok";
      adapter: typeof OBI_ADAPTER_ID;
      spl: string;
      projectedFields: readonly string[];
      mergeableWithHubbleOrNetflow: false;
      limitations: string[];
    }
  | {
      status: "not_covered";
      adapter: typeof OBI_ADAPTER_ID;
      blockCode: ObiOptInBlockCode;
      reason: string;
      mergeableWithHubbleOrNetflow: false;
      limitations: string[];
    };

export function planObiSpanSearch(
  options: BuildObiSearchOptions,
): ObiSearchPlan {
  const decision = evaluateObiClusterOptIn(options);
  if (!decision.enabled) {
    return {
      status: "not_covered",
      adapter: OBI_ADAPTER_ID,
      blockCode: decision.blockCode,
      reason: decision.reason,
      mergeableWithHubbleOrNetflow: false,
      limitations: decision.warnings,
    };
  }

  const index = validateOtelIndex(options.index);
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  if (options.earliest !== undefined || options.latest !== undefined) {
    if (options.earliest === undefined || options.latest === undefined) {
      throw new Error("Both earliest and latest must be provided together.");
    }
    validateTimeBounds(
      options.earliest,
      options.latest,
      OTEL_NETWORK_MAX_EVENTS_WINDOW_SECONDS,
    );
  }

  const st = options.sourcetype ?? "otel:traces";
  if (!OBI_SPAN_SOURCETYPES.includes(st)) {
    throw new Error(`Unsupported OBI span sourcetype "${String(st)}".`);
  }

  const predicates = [
    `index="${index}"`,
    `sourcetype="${st}"`,
    `"k8s.cluster.name"="${decision.cluster}"`,
  ];
  if (options.namespace) {
    predicates.push(
      `"k8s.namespace.name"="${literal(options.namespace, 128)}"`,
    );
  }
  if (options.serviceName) {
    predicates.push(`"service.name"="${literal(options.serviceName, 128)}"`);
  }

  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${maxRows + 1} ` +
    `| table ${OBI_SPAN_PROJECTED_FIELDS.join(" ")}`;
  assertSafeOtelSpl(spl, "events");

  return {
    status: "ok",
    adapter: OBI_ADAPTER_ID,
    spl,
    projectedFields: [...OBI_SPAN_PROJECTED_FIELDS],
    mergeableWithHubbleOrNetflow: false,
    limitations: [
      ...decision.warnings,
      "OBI kernel-socket eBPF spans reflect local syscall observations, not physical wire delivery or policy enforcement.",
      `Search capped at ${maxRows} rows (fetches ${maxRows + 1} to detect truncation).`,
    ],
  };
}

export function buildObiSpanSearch(options: BuildObiSearchOptions): string {
  const plan = planObiSpanSearch(options);
  if (plan.status === "not_covered") {
    throw new Error(plan.reason);
  }
  return plan.spl;
}

export function planObiMetricsMstats(
  options: Omit<BuildObiSearchOptions, "sourcetype">,
): ObiSearchPlan {
  const decision = evaluateObiClusterOptIn(options);
  if (!decision.enabled) {
    return {
      status: "not_covered",
      adapter: OBI_ADAPTER_ID,
      blockCode: decision.blockCode,
      reason: decision.reason,
      mergeableWithHubbleOrNetflow: false,
      limitations: decision.warnings,
    };
  }

  const index = validateOtelIndex(options.index);
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  if (options.earliest !== undefined || options.latest !== undefined) {
    if (options.earliest === undefined || options.latest === undefined) {
      throw new Error("Both earliest and latest must be provided together.");
    }
    validateTimeBounds(
      options.earliest,
      options.latest,
      OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS,
    );
  }

  const clusterDim = quoteDimensionName("k8s.cluster.name");
  const nsDim = quoteDimensionName("k8s.namespace.name");
  const svcDim = quoteDimensionName("service.name");
  const nodeDim = quoteDimensionName("k8s.node.name");
  const filters = [`${clusterDim}="${decision.cluster}"`];
  if (options.namespace) {
    filters.push(`${nsDim}="${literal(options.namespace, 128)}"`);
  }
  if (options.serviceName) {
    filters.push(`${svcDim}="${literal(options.serviceName, 128)}"`);
  }

  const aggs = [
    `avg(${quoteMetricName("http.server.request.duration")}) AS http_server_latency`,
    `avg(${quoteMetricName("http.client.request.duration")}) AS http_client_latency`,
    `count(${quoteMetricName("http.server.request.duration")}) AS http_server_count`,
    `avg(${quoteMetricName("rpc.server.duration")}) AS rpc_server_latency`,
    `avg(${quoteMetricName("db.client.operation.duration")}) AS db_client_latency`,
  ];

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index} AND ${filters.join(" AND ")} ` +
    `BY ${clusterDim} ${nsDim} ${svcDim} ${nodeDim} ` +
    `| sort 0 - http_server_count | head ${maxRows + 1}`;
  assertSafeOtelSpl(spl, "mstats");

  return {
    status: "ok",
    adapter: OBI_ADAPTER_ID,
    spl,
    projectedFields: [
      "k8s.cluster.name",
      "k8s.namespace.name",
      "service.name",
      "k8s.node.name",
      "http_server_latency",
      "http_client_latency",
      "http_server_count",
      "rpc_server_latency",
      "db_client_latency",
    ],
    mergeableWithHubbleOrNetflow: false,
    limitations: [
      ...decision.warnings,
      "OTel SemConv *.duration metrics are emitted in seconds (s) and converted x1000 to latencyMs during normalization.",
      `Metrics summary capped at ${maxRows} service-node tuples.`,
    ],
  };
}

export function buildObiMetricsMstatsSpl(
  options: Omit<BuildObiSearchOptions, "sourcetype">,
): string {
  const plan = planObiMetricsMstats(options);
  if (plan.status === "not_covered") {
    throw new Error(plan.reason);
  }
  return plan.spl;
}

export interface ObiFlowObservation {
  schemaVersion: 1;
  status: "ok";
  adapter: typeof OBI_ADAPTER_ID;
  observationPlane: typeof OBI_ADAPTER_ID;
  maturity: typeof OBI_MATURITY;
  schemaQualified: false;
  optInRequired: true;
  mergeableWithHubbleOrNetflow: false;
  crossSensorSummed: false;
  observationBasis: "kernel_socket_ebpf";
  deliveryGuaranteed: false;
  policyEnforcementClaimed: false;
  cluster: string;
  namespace?: string;
  serviceName: string;
  podName?: string;
  nodeName?: string;
  destAddress?: string;
  destPort?: number;
  transport?: string;
  protocol?: string;
  httpMethod?: string;
  httpStatusCode?: number;
  rpcSystem?: string;
  dbSystem?: string;
  latencyMs?: number;
  observedSamples: number;
  eventTime?: number;
  limitations: string[];
}

export type ObiSingleResult =
  | ObiFlowObservation
  | {
      schemaVersion: 1;
      status: "not_covered" | "rejected";
      adapter: typeof OBI_ADAPTER_ID;
      observationPlane: typeof OBI_ADAPTER_ID;
      mergeableWithHubbleOrNetflow: false;
      reason: string;
      limitations: string[];
    };

export interface ObiNormalizedBatch {
  adapter: typeof OBI_ADAPTER_ID;
  maturity: typeof OBI_MATURITY;
  schemaQualified: false;
  enabled: boolean;
  blockCode?: ObiOptInBlockCode;
  mergeableWithHubbleOrNetflow: false;
  rows: ObiFlowObservation[];
  rejectedCount: number;
  coverage: OtelCoverageMetadata;
  limitations: string[];
}

export function normalizeObiObservation(
  row: unknown,
  context: ObiOptInContext,
): ObiSingleResult {
  const decision = evaluateObiClusterOptIn(context);
  if (!decision.enabled) {
    return {
      schemaVersion: 1,
      status: "not_covered",
      adapter: OBI_ADAPTER_ID,
      observationPlane: OBI_ADAPTER_ID,
      mergeableWithHubbleOrNetflow: false,
      reason: decision.reason,
      limitations: decision.warnings,
    };
  }

  const obj = ensureObjectRow(row);
  if (!obj) {
    return {
      schemaVersion: 1,
      status: "rejected",
      adapter: OBI_ADAPTER_ID,
      observationPlane: OBI_ADAPTER_ID,
      mergeableWithHubbleOrNetflow: false,
      reason: "OBI observation row must be a JSON object.",
      limitations: ["Invalid OBI row type."],
    };
  }

  const sourcetype = scalarString(obj.sourcetype, 128)?.toLowerCase();
  if (sourcetype && FOREIGN_FLOW_SOURCETYPES.has(sourcetype)) {
    return {
      schemaVersion: 1,
      status: "rejected",
      adapter: OBI_ADAPTER_ID,
      observationPlane: OBI_ADAPTER_ID,
      mergeableWithHubbleOrNetflow: false,
      reason: `Rejected foreign flow sourcetype "${sourcetype}": OBI never merges with Hubble, NetFlow, or sFlow.`,
      limitations: [
        "Foreign flow planes are strictly separated from OBI eBPF observations.",
      ],
    };
  }

  const clean = stripSensitiveKeys(obj);
  const rowCluster = scalarString(
    pickFirst(clean, "k8s.cluster.name", "cluster"),
    128,
  );
  if (rowCluster && rowCluster !== decision.cluster) {
    return {
      schemaVersion: 1,
      status: "rejected",
      adapter: OBI_ADAPTER_ID,
      observationPlane: OBI_ADAPTER_ID,
      mergeableWithHubbleOrNetflow: false,
      reason: `Cluster mismatch ("${rowCluster}" vs "${decision.cluster}"); cross-cluster OBI mixing is refused.`,
      limitations: ["Cluster isolation prevents cross-cluster span mixing."],
    };
  }

  const serviceName = scalarString(
    pickFirst(clean, "service.name", "serviceName", "k8s.pod.name"),
    128,
  );
  if (!serviceName) {
    return {
      schemaVersion: 1,
      status: "rejected",
      adapter: OBI_ADAPTER_ID,
      observationPlane: OBI_ADAPTER_ID,
      mergeableWithHubbleOrNetflow: false,
      reason: "OBI observation requires service.name or k8s.pod.name.",
      limitations: ["Missing service identity in OBI observation."],
    };
  }

  const rawDest = scalarString(
    pickFirst(clean, "network.peer.address", "server.address"),
    128,
  );
  let destAddress = rawDest;
  if (rawDest) {
    try {
      destAddress = normalizeIp(rawDest);
    } catch {
      // Allow DNS/service hostnames in server.address, sanitized to literal length.
      destAddress = rawDest;
    }
  }

  const portVal = finiteNumber(
    pickFirst(clean, "network.peer.port", "server.port"),
  );
  const destPort =
    portVal !== undefined &&
    Number.isInteger(portVal) &&
    portVal >= 1 &&
    portVal <= 65535
      ? portVal
      : undefined;

  const statusVal = finiteNumber(clean["http.response.status_code"]);
  const httpStatusCode =
    statusVal !== undefined &&
    Number.isInteger(statusVal) &&
    statusVal >= 100 &&
    statusVal <= 599
      ? statusVal
      : undefined;

  const extraLimitations: string[] = [];
  const latencyMs = (() => {
    const directMs = nonNegativeNumber(clean.duration_ms);
    if (directMs !== undefined) return directMs;

    const semconvDuration = nonNegativeNumber(
      pickFirst(
        clean,
        "http_server_latency",
        "http_client_latency",
        "rpc_server_latency",
        "db_client_latency",
        "http.server.request.duration",
        "http.client.request.duration",
        "rpc.server.duration",
        "db.client.operation.duration",
      ),
    );
    if (semconvDuration !== undefined) {
      const unit = scalarString(
        pickFirst(clean, "unit", "metric_unit"),
        16,
      )?.toLowerCase();
      if (
        !unit ||
        unit === "s" ||
        unit === "sec" ||
        unit === "second" ||
        unit === "seconds"
      ) {
        return Math.round(semconvDuration * 1000 * 1000) / 1000;
      }
      if (unit === "ms" || unit === "millisecond" || unit === "milliseconds") {
        return Math.round(semconvDuration * 1000) / 1000;
      }
      if (
        unit === "us" ||
        unit === "µs" ||
        unit === "μs" ||
        unit === "microsecond" ||
        unit === "microseconds"
      ) {
        return Math.round((semconvDuration / 1000) * 1000) / 1000;
      }
      if (unit === "ns" || unit === "nanosecond" || unit === "nanoseconds") {
        return Math.round((semconvDuration / 1e6) * 1000) / 1000;
      }
      extraLimitations.push(
        `Unsupported OBI duration unit "${unit}"; latencyMs withheld instead of assuming seconds.`,
      );
      return undefined;
    }

    const ns = nonNegativeNumber(clean.duration_ns);
    return ns !== undefined ? Math.round((ns / 1e6) * 1000) / 1000 : undefined;
  })();

  const observedSamples = nonNegativeNumber(clean.http_server_count) ?? 1;

  const eventTime = parseEpochSeconds(
    pickFirst(clean, "_time", "timestamp", "start_time"),
  );

  return {
    schemaVersion: 1,
    status: "ok",
    adapter: OBI_ADAPTER_ID,
    observationPlane: OBI_ADAPTER_ID,
    maturity: OBI_MATURITY,
    schemaQualified: OBI_SCHEMA_QUALIFIED,
    optInRequired: true,
    mergeableWithHubbleOrNetflow: false,
    crossSensorSummed: false,
    observationBasis: "kernel_socket_ebpf",
    deliveryGuaranteed: false,
    policyEnforcementClaimed: false,
    cluster: rowCluster ?? decision.cluster,
    ...(scalarString(clean["k8s.namespace.name"], 128)
      ? { namespace: scalarString(clean["k8s.namespace.name"], 128) }
      : {}),
    serviceName,
    ...(scalarString(clean["k8s.pod.name"], 128)
      ? { podName: scalarString(clean["k8s.pod.name"], 128) }
      : {}),
    ...(scalarString(clean["k8s.node.name"], 128)
      ? { nodeName: scalarString(clean["k8s.node.name"], 128) }
      : {}),
    ...(destAddress ? { destAddress } : {}),
    ...(destPort !== undefined ? { destPort } : {}),
    ...(scalarString(clean["network.transport"], 32)
      ? { transport: scalarString(clean["network.transport"], 32) }
      : {}),
    ...(scalarString(clean["network.protocol.name"], 32)
      ? { protocol: scalarString(clean["network.protocol.name"], 32) }
      : {}),
    ...(scalarString(clean["http.request.method"], 16)
      ? { httpMethod: scalarString(clean["http.request.method"], 16) }
      : {}),
    ...(httpStatusCode !== undefined ? { httpStatusCode } : {}),
    ...(scalarString(clean["rpc.system"], 32)
      ? { rpcSystem: scalarString(clean["rpc.system"], 32) }
      : {}),
    ...(scalarString(clean["db.system"], 32)
      ? { dbSystem: scalarString(clean["db.system"], 32) }
      : {}),
    ...(latencyMs !== undefined ? { latencyMs } : {}),
    observedSamples,
    ...(eventTime !== undefined ? { eventTime } : {}),
    limitations: [
      "OBI eBPF socket observations are unqualified alpha signals; never sum with Hubble, NetFlow, or sFlow.",
      "Socket-level eBPF probes cannot prove physical network delivery or L3/L4 policy enforcement.",
      ...extraLimitations,
    ],
  };
}

export function normalizeObiBatch(
  rows: readonly unknown[],
  context: ObiOptInContext & { inputCapped?: boolean; maxRows?: number },
): ObiNormalizedBatch {
  const decision = evaluateObiClusterOptIn(context);
  const maxRows = validatePositiveMaxRows(
    context.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  if (!decision.enabled) {
    return {
      adapter: OBI_ADAPTER_ID,
      maturity: OBI_MATURITY,
      schemaQualified: OBI_SCHEMA_QUALIFIED,
      enabled: false,
      blockCode: decision.blockCode,
      mergeableWithHubbleOrNetflow: false,
      rows: [],
      rejectedCount: 0,
      coverage: {
        capped: false,
        maxRows,
        inputCount: rows.length,
        outputCount: 0,
        crossSensorSummed: false,
        maturity: OBI_MATURITY,
        liveVerified: false,
        note: decision.reason,
      },
      limitations: [decision.reason, ...decision.warnings],
    };
  }

  assertNoCrossPlaneFlowMix(rows);

  const normalized: ObiFlowObservation[] = [];
  let rejectedCount = 0;
  for (const row of rows) {
    const res = normalizeObiObservation(row, context);
    if (res.status === "ok") {
      normalized.push(res);
    } else {
      rejectedCount += 1;
    }
  }

  const capped = Boolean(context.inputCapped) || normalized.length > maxRows;
  const outputRows = normalized.slice(0, maxRows);

  return {
    adapter: OBI_ADAPTER_ID,
    maturity: OBI_MATURITY,
    schemaQualified: OBI_SCHEMA_QUALIFIED,
    enabled: true,
    mergeableWithHubbleOrNetflow: false,
    rows: outputRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows,
      inputCount: rows.length,
      outputCount: outputRows.length,
      crossSensorSummed: false,
      maturity: OBI_MATURITY,
      liveVerified: false,
      note: `${outputRows.length} OBI eBPF observation(s) normalized for non-Cilium cluster "${decision.cluster}".`,
    },
    limitations: [
      ...decision.warnings,
      ...(capped
        ? [
            `OBI observations capped at ${maxRows} rows; additional records were truncated.`,
          ]
        : []),
    ],
  };
}
