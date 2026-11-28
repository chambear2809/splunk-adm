import { literal, normalizeIp } from "../evidence";
import {
  assertSafeOtelSpl,
  clampNonNegativeRate,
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
  type OtelNormalizedStatus,
} from "./shared";

export const K8S_NET_EVENTS_ADAPTER_ID = "otel_k8s_net_events" as const;
export const PROMETHEUS_NET_EXPORTERS_ADAPTER_ID =
  "otel_prometheus_net_exporters" as const;
export const K8S_NET_MATURITY = "alpha_unqualified" as const;
export const K8S_NET_SCHEMA_QUALIFIED = false as const;

export const K8S_EVENTS_SOURCETYPES = [
  "otel:k8s:events",
  "kube:object:events",
  "otel:events",
] as const;

export const K8S_EVENTS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "k8s.cluster.name",
  "k8s.namespace.name",
  "k8s.event.reason",
  "k8s.event.action",
  "k8s.event.name",
  "k8s.event.uid",
  "k8s.event.count",
  "k8s.event.start_time",
  "k8s.object.kind",
  "k8s.object.name",
  "k8s.object.uid",
  "k8s.node.name",
  "severity_text",
  "message",
] as const;

export type K8sNetworkEventCategory =
  "network_not_ready" | "cni_ipam" | "dns_warning" | "service_lb_ingress";

export const K8S_NETWORK_EVENT_REASONS = [
  "NetworkNotReady",
  "NetworkPluginNotReady",
  "NetworkUnavailable",
  "FailedCreatePodSandBox",
  "FailedKillPod",
  "CNIError",
  "FailedIPAllocation",
  "IPAMExhausted",
  "DNSConfigForming",
  "SyncLoadBalancerFailed",
  "FailedToUpdateEndpointSlices",
] as const;

/** Strict Prometheus cardinality bounds to prevent MTS explosion. */
export const PROMETHEUS_MAX_SERIES_PER_SCRAPE = 5000 as const;
export const PROMETHEUS_MAX_LABELS_PER_SERIES = 8 as const;
export const PROMETHEUS_MAX_QUERY_DIMENSIONS = 6 as const;
export const PROMETHEUS_MAX_ENTITY_CARDINALITY = 256 as const;

export const PROMETHEUS_FORBIDDEN_HIGH_CARDINALITY_LABELS: ReadonlySet<string> =
  new Set([
    "_raw",
    "http_url",
    "url",
    "url_full",
    "url.full",
    "uri_query",
    "url.query",
    "qname",
    "query",
    "query_name",
    "src_ip",
    "client_ip",
    "pod_ip",
    "request_id",
    "trace_id",
    "span_id",
    "src_user",
    "dest_user",
    "enduser.id",
    "cookie",
    "token",
    "password",
    "authorization",
  ]);

export const FRR_METALLB_BIRD_BGP_METRICS = [
  "frr_bgp_peer_state",
  "frr_bgp_peer_uptime_seconds",
  "frr_bgp_peer_prefixes_received_count",
  "frr_bgp_peer_prefixes_sent_count",
  "metallb_bgp_session_up",
  "metallb_bgp_announced_prefixes_total",
  "metallb_bgp_updates_total",
  "bird_protocol_up",
  "bird_protocol_prefix_import_count",
  "bird_protocol_prefix_export_count",
] as const;

export const COREDNS_METRICS = [
  "coredns_dns_requests_total",
  "coredns_dns_responses_total",
  "coredns_cache_hits_total",
  "coredns_cache_misses_total",
  "coredns_forward_requests_total",
] as const;

export const ENVOY_METRICS = [
  "envoy_cluster_upstream_cx_active",
  "envoy_cluster_upstream_cx_connect_fail",
  "envoy_cluster_upstream_rq_completed",
  "envoy_cluster_health_check_healthy",
  "envoy_server_live",
] as const;

export interface BuildK8sNetEventsSearchOptions {
  index: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
  cluster?: string;
  namespace?: string;
  sourcetype?: (typeof K8S_EVENTS_SOURCETYPES)[number];
}

export function buildK8sNetEventsSearch(
  options: BuildK8sNetEventsSearchOptions,
): string {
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

  const stClause = options.sourcetype
    ? (() => {
        if (!K8S_EVENTS_SOURCETYPES.includes(options.sourcetype)) {
          throw new Error(
            `Unsupported k8s_events sourcetype "${String(options.sourcetype)}".`,
          );
        }
        return `sourcetype="${options.sourcetype}"`;
      })()
    : `sourcetype IN (${K8S_EVENTS_SOURCETYPES.map((s) => `"${s}"`).join(", ")})`;

  const reasonsList = K8S_NETWORK_EVENT_REASONS.map((r) => `"${r}"`).join(", ");
  const predicates = [
    `index="${index}"`,
    stClause,
    `("k8s.event.reason" IN (${reasonsList}) OR reason IN (${reasonsList}))`,
  ];
  if (options.cluster) {
    predicates.push(`"k8s.cluster.name"="${literal(options.cluster, 128)}"`);
  }
  if (options.namespace) {
    predicates.push(
      `"k8s.namespace.name"="${literal(options.namespace, 128)}"`,
    );
  }

  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${maxRows + 1} ` +
    `| table ${K8S_EVENTS_PROJECTED_FIELDS.join(" ")}`;
  assertSafeOtelSpl(spl, "events");
  return spl;
}

function sanitizeEventMessage(raw: unknown): string | undefined {
  const s = scalarString(raw, 512);
  if (!s) return undefined;
  return s
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(
      /\b(password|passwd|token|secret|authorization|cookie)\s*[:=]\s*\S+/gi,
      "$1=[redacted]",
    )
    .replace(/https?:\/\/[^/\s:@]+:[^/\s@]+@/gi, "https://[redacted]@")
    .replace(/(\?[^\s#]*)/g, "?[redacted]");
}

function classifyK8sNetEvent(
  reason: string,
  objectName: string | undefined,
  message: string | undefined,
): K8sNetworkEventCategory | null {
  const r = reason.trim();
  const msg = (message ?? "").toLowerCase();
  const obj = (objectName ?? "").toLowerCase();

  if (
    r === "NetworkNotReady" ||
    r === "NetworkPluginNotReady" ||
    r === "NetworkUnavailable" ||
    (r === "NodeNotReady" && (msg.includes("network") || msg.includes("cni")))
  ) {
    return "network_not_ready";
  }

  if (
    r === "CNIError" ||
    r === "FailedIPAllocation" ||
    r === "IPAMExhausted" ||
    (r === "FailedCreatePodSandBox" &&
      (msg.includes("cni") ||
        msg.includes("ipam") ||
        msg.includes("network") ||
        msg.includes("calico") ||
        msg.includes("flannel") ||
        msg.includes("multus") ||
        msg.includes("vpc") ||
        !msg)) ||
    (r === "FailedKillPod" && (msg.includes("cni") || msg.includes("network")))
  ) {
    return "cni_ipam";
  }

  if (
    r === "DNSConfigForming" ||
    ((r === "Unhealthy" || r === "BackOff" || r === "Failed") &&
      (obj.includes("coredns") ||
        obj.includes("kube-dns") ||
        obj.includes("node-local-dns") ||
        msg.includes("coredns") ||
        msg.includes("dns")))
  ) {
    return "dns_warning";
  }

  if (r === "SyncLoadBalancerFailed" || r === "FailedToUpdateEndpointSlices") {
    return "service_lb_ingress";
  }

  return null;
}

export interface K8sNetEventRow {
  schemaVersion: 1;
  adapter: typeof K8S_NET_EVENTS_ADAPTER_ID;
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  category: K8sNetworkEventCategory;
  reason: string;
  cluster?: string;
  namespace?: string;
  nodeName?: string;
  objectKind?: string;
  objectName?: string;
  eventCount: number;
  severity: "warning" | "normal";
  status: OtelNormalizedStatus;
  eventTime?: number;
  message?: string;
  limitations: string[];
}

export interface K8sNetEventsNormalizedResult {
  adapter: typeof K8S_NET_EVENTS_ADAPTER_ID;
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  rows: K8sNetEventRow[];
  ignoredNonNetworkCount: number;
  rejectedCount: number;
  coverage: OtelCoverageMetadata;
  limitations: string[];
}

export function normalizeK8sNetEvents(
  rows: readonly unknown[],
  options: { inputCapped?: boolean; maxRows?: number } = {},
): K8sNetEventsNormalizedResult {
  const maxRows = validatePositiveMaxRows(
    options.maxRows,
    OTEL_NETWORK_DEFAULT_MAX_ROWS,
  );
  const normalized: K8sNetEventRow[] = [];
  let ignoredNonNetworkCount = 0;
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const reason = scalarString(
      pickFirst(clean, "k8s.event.reason", "reason"),
      128,
    );
    if (!reason) {
      rejectedCount += 1;
      continue;
    }

    const objectName = scalarString(
      pickFirst(clean, "k8s.object.name", "involved_object", "object_name"),
      128,
    );
    const message = sanitizeEventMessage(
      pickFirst(clean, "message", "body", "note"),
    );
    const category = classifyK8sNetEvent(reason, objectName, message);
    if (!category) {
      ignoredNonNetworkCount += 1;
      continue;
    }

    const sevText = scalarString(
      pickFirst(clean, "severity_text", "type"),
      32,
    )?.toLowerCase();
    const severity: "warning" | "normal" =
      sevText === "normal" || sevText === "info" ? "normal" : "warning";
    const status: OtelNormalizedStatus =
      severity === "warning" ? "attention" : "ok";

    const countVal = nonNegativeNumber(
      pickFirst(clean, "k8s.event.count", "event_count", "count"),
    );
    const eventTime = parseEpochSeconds(
      pickFirst(clean, "_time", "k8s.event.start_time", "timestamp"),
    );

    normalized.push({
      schemaVersion: 1,
      adapter: K8S_NET_EVENTS_ADAPTER_ID,
      maturity: K8S_NET_MATURITY,
      schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
      category,
      reason,
      ...(scalarString(clean["k8s.cluster.name"], 128)
        ? { cluster: scalarString(clean["k8s.cluster.name"], 128) }
        : {}),
      ...(scalarString(clean["k8s.namespace.name"], 128)
        ? { namespace: scalarString(clean["k8s.namespace.name"], 128) }
        : {}),
      ...(scalarString(pickFirst(clean, "k8s.node.name", "host"), 128)
        ? {
            nodeName: scalarString(
              pickFirst(clean, "k8s.node.name", "host"),
              128,
            ),
          }
        : {}),
      ...(scalarString(clean["k8s.object.kind"], 64)
        ? { objectKind: scalarString(clean["k8s.object.kind"], 64) }
        : {}),
      ...(objectName ? { objectName } : {}),
      eventCount:
        countVal !== undefined ? Math.max(1, Math.trunc(countVal)) : 1,
      severity,
      status,
      ...(eventTime !== undefined ? { eventTime } : {}),
      ...(message ? { message } : {}),
      limitations: [
        "k8s_events is UNQUALIFIED (not live-verified) and carries ephemeral Kubernetes control-plane events; absence does not prove CNI or DNS health.",
      ],
    });
  }

  const capped = Boolean(options.inputCapped) || normalized.length > maxRows;
  const outputRows = normalized.slice(0, maxRows);

  return {
    adapter: K8S_NET_EVENTS_ADAPTER_ID,
    maturity: K8S_NET_MATURITY,
    schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
    rows: outputRows,
    ignoredNonNetworkCount,
    rejectedCount,
    coverage: {
      capped,
      maxRows,
      inputCount: rows.length,
      outputCount: outputRows.length,
      crossSensorSummed: false,
      maturity: K8S_NET_MATURITY,
      liveVerified: false,
      note: `${outputRows.length} Kubernetes network/CNI/DNS event(s) normalized.`,
    },
    limitations: [
      "Kubernetes Events have short cluster retention and do not prove packet-plane delivery.",
      ...(capped
        ? [
            `k8s_events output capped at ${maxRows} rows; additional events were truncated.`,
          ]
        : []),
    ],
  };
}

export interface PrometheusCardinalityGuardSpec {
  dimensions: readonly string[];
  maxEntities?: number;
  seriesLabels?: readonly string[];
}

export function validatePrometheusCardinalityGuard(
  spec: PrometheusCardinalityGuardSpec,
): { maxEntities: number } {
  if (!spec.dimensions.length) {
    throw new Error(
      "Prometheus network exporter query requires at least one BY dimension.",
    );
  }
  if (spec.dimensions.length > PROMETHEUS_MAX_QUERY_DIMENSIONS) {
    throw new Error(
      `Prometheus query exceeds cardinality limit of ${PROMETHEUS_MAX_QUERY_DIMENSIONS} BY dimensions (got ${spec.dimensions.length}).`,
    );
  }
  for (const dim of spec.dimensions) {
    if (PROMETHEUS_FORBIDDEN_HIGH_CARDINALITY_LABELS.has(dim.toLowerCase())) {
      throw new Error(
        `High-cardinality or sensitive Prometheus label "${dim}" is forbidden in queries.`,
      );
    }
  }
  if (spec.seriesLabels) {
    if (spec.seriesLabels.length > PROMETHEUS_MAX_LABELS_PER_SERIES) {
      throw new Error(
        `Prometheus scrape series exceeds ${PROMETHEUS_MAX_LABELS_PER_SERIES} label limit (got ${spec.seriesLabels.length}).`,
      );
    }
    for (const label of spec.seriesLabels) {
      if (
        PROMETHEUS_FORBIDDEN_HIGH_CARDINALITY_LABELS.has(label.toLowerCase())
      ) {
        throw new Error(
          `High-cardinality or sensitive Prometheus label "${label}" must be dropped via metric_relabel_configs.`,
        );
      }
    }
  }

  const maxEntities =
    spec.maxEntities === undefined
      ? PROMETHEUS_MAX_ENTITY_CARDINALITY
      : Math.trunc(spec.maxEntities);
  if (
    !Number.isInteger(maxEntities) ||
    maxEntities < 1 ||
    maxEntities > PROMETHEUS_MAX_ENTITY_CARDINALITY
  ) {
    throw new Error(
      `Prometheus maxEntities cardinality limit must be between 1 and ${PROMETHEUS_MAX_ENTITY_CARDINALITY}.`,
    );
  }
  return { maxEntities };
}

export interface BuildPrometheusNetSearchOptions {
  index: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
  cluster?: string;
  host?: string;
}

export function buildFrrMetallbBgpMstatsSpl(
  options: BuildPrometheusNetSearchOptions & {
    exporterKind?: "frr" | "metallb" | "bird";
  },
): string {
  const index = validateOtelIndex(options.index);
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "vrf", "peer", "peer_as"],
    maxEntities: options.maxRows,
  });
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

  const kind = options.exporterKind ?? "frr";
  const hostDim = quoteDimensionName("host");
  const filterClauses: string[] = [];
  if (options.cluster) {
    filterClauses.push(
      `${quoteDimensionName("k8s.cluster.name")}="${literal(options.cluster, 128)}"`,
    );
  }
  if (options.host) {
    filterClauses.push(`${hostDim}="${literal(options.host, 128)}"`);
  }
  const filterSql = filterClauses.length
    ? ` AND ${filterClauses.join(" AND ")}`
    : "";

  let aggs: string[];
  let dims: string[];
  let rankAlias: string;

  if (kind === "metallb") {
    aggs = [
      `latest(${quoteMetricName("metallb_bgp_session_up")}) AS session_up`,
      `latest(${quoteMetricName("metallb_bgp_announced_prefixes_total")}) AS prefixes_sent`,
      `rate(${quoteMetricName("metallb_bgp_updates_total")}) AS bgp_updates_rate`,
    ];
    dims = [hostDim, quoteDimensionName("peer")];
    rankAlias = "session_up";
  } else if (kind === "bird") {
    aggs = [
      `latest(${quoteMetricName("bird_protocol_up")}) AS session_up`,
      `latest(${quoteMetricName("bird_protocol_prefix_import_count")}) AS prefixes_received`,
      `latest(${quoteMetricName("bird_protocol_prefix_export_count")}) AS prefixes_sent`,
    ];
    dims = [hostDim, quoteDimensionName("name")];
    rankAlias = "session_up";
  } else {
    aggs = [
      `latest(${quoteMetricName("frr_bgp_peer_state")}) AS bgp_peer_state`,
      `latest(${quoteMetricName("frr_bgp_peer_uptime_seconds")}) AS uptime`,
      `latest(${quoteMetricName("frr_bgp_peer_prefixes_received_count")}) AS prefixes_received`,
      `latest(${quoteMetricName("frr_bgp_peer_prefixes_sent_count")}) AS prefixes_sent`,
    ];
    dims = [
      hostDim,
      quoteDimensionName("vrf"),
      quoteDimensionName("peer"),
      quoteDimensionName("peer_as"),
    ];
    rankAlias = "bgp_peer_state";
  }

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index}${filterSql} BY ${dims.join(" ")} ` +
    `| sort 0 - ${rankAlias} | head ${maxEntities + 1}`;
  assertSafeOtelSpl(spl, "mstats");
  return spl;
}

export function buildCoreDnsMstatsSpl(
  options: BuildPrometheusNetSearchOptions,
): string {
  const index = validateOtelIndex(options.index);
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "zone", "rcode", "type"],
    maxEntities: options.maxRows,
  });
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

  const hostDim = quoteDimensionName("host");
  const filterClauses: string[] = [];
  if (options.cluster) {
    filterClauses.push(
      `${quoteDimensionName("k8s.cluster.name")}="${literal(options.cluster, 128)}"`,
    );
  }
  if (options.host) {
    filterClauses.push(`${hostDim}="${literal(options.host, 128)}"`);
  }
  const filterSql = filterClauses.length
    ? ` AND ${filterClauses.join(" AND ")}`
    : "";

  const aggs = [
    `rate(${quoteMetricName("coredns_dns_requests_total")}) AS requests_rate`,
    `rate(${quoteMetricName("coredns_dns_responses_total")}) AS responses_rate`,
    `rate(${quoteMetricName("coredns_cache_hits_total")}) AS cache_hits_rate`,
    `rate(${quoteMetricName("coredns_cache_misses_total")}) AS cache_misses_rate`,
  ];
  const dims = [
    hostDim,
    quoteDimensionName("zone"),
    quoteDimensionName("rcode"),
    quoteDimensionName("type"),
  ];

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index}${filterSql} BY ${dims.join(" ")} ` +
    `| sort 0 - responses_rate | head ${maxEntities + 1}`;
  assertSafeOtelSpl(spl, "mstats");
  return spl;
}

export function buildEnvoyMstatsSpl(
  options: BuildPrometheusNetSearchOptions,
): string {
  const index = validateOtelIndex(options.index);
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "envoy_cluster_name"],
    maxEntities: options.maxRows,
  });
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

  const hostDim = quoteDimensionName("host");
  const filterClauses: string[] = [];
  if (options.cluster) {
    filterClauses.push(
      `${quoteDimensionName("k8s.cluster.name")}="${literal(options.cluster, 128)}"`,
    );
  }
  if (options.host) {
    filterClauses.push(`${hostDim}="${literal(options.host, 128)}"`);
  }
  const filterSql = filterClauses.length
    ? ` AND ${filterClauses.join(" AND ")}`
    : "";

  const aggs = [
    `latest(${quoteMetricName("envoy_cluster_upstream_cx_active")}) AS upstream_cx_active`,
    `rate(${quoteMetricName("envoy_cluster_upstream_cx_connect_fail")}) AS upstream_cx_fail_rate`,
    `rate(${quoteMetricName("envoy_cluster_upstream_rq_completed")}) AS upstream_rq_rate`,
    `latest(${quoteMetricName("envoy_cluster_health_check_healthy")}) AS healthy_endpoints`,
  ];
  const dims = [hostDim, quoteDimensionName("envoy_cluster_name")];

  const spl =
    `| mstats ${aggs.join(" ")} WHERE index=${index}${filterSql} BY ${dims.join(" ")} ` +
    `| sort 0 - upstream_cx_fail_rate | head ${maxEntities + 1}`;
  assertSafeOtelSpl(spl, "mstats");
  return spl;
}

export interface PrometheusCardinalityCoverage extends OtelCoverageMetadata {
  cardinalityLimit: number;
  droppedForCardinality: number;
  cardinalityCapped: boolean;
}

export interface PrometheusBgpPeerRow {
  schemaVersion: 1;
  adapter: typeof PROMETHEUS_NET_EXPORTERS_ADAPTER_ID;
  exporter: "frr" | "metallb" | "bird";
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  host: string;
  vrf: string;
  peer: string;
  peerAsn?: number;
  sessionUp: boolean | null;
  prefixesReceived?: number;
  prefixesSent?: number;
  uptimeSeconds?: number;
  updatesRate?: number;
  status: OtelNormalizedStatus;
  limitations: string[];
}

export interface PrometheusCoreDnsRow {
  schemaVersion: 1;
  adapter: typeof PROMETHEUS_NET_EXPORTERS_ADAPTER_ID;
  exporter: "coredns";
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  host: string;
  zone: string;
  rcode: string;
  qtype?: string;
  requestsRate?: number;
  responsesRate?: number;
  cacheHitsRate?: number;
  cacheMissesRate?: number;
  counterResetDetected: boolean;
  status: OtelNormalizedStatus;
  limitations: string[];
}

export interface PrometheusEnvoyRow {
  schemaVersion: 1;
  adapter: typeof PROMETHEUS_NET_EXPORTERS_ADAPTER_ID;
  exporter: "envoy";
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  host: string;
  clusterName: string;
  upstreamCxActive?: number;
  upstreamCxFailRate?: number;
  upstreamRqRate?: number;
  healthyEndpoints?: number;
  counterResetDetected: boolean;
  status: OtelNormalizedStatus;
  limitations: string[];
}

export interface PrometheusNormalizedBatch<T> {
  adapter: typeof PROMETHEUS_NET_EXPORTERS_ADAPTER_ID;
  maturity: typeof K8S_NET_MATURITY;
  schemaQualified: false;
  rows: T[];
  rejectedCount: number;
  coverage: PrometheusCardinalityCoverage;
  limitations: string[];
}

export function normalizePrometheusBgpRows(
  rows: readonly unknown[],
  options: { maxEntities?: number; inputCapped?: boolean } = {},
): PrometheusNormalizedBatch<PrometheusBgpPeerRow> {
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "vrf", "peer", "peer_as"],
    maxEntities: options.maxEntities,
  });

  type BgpAcc = {
    exporter: "frr" | "metallb" | "bird";
    host: string;
    vrf: string;
    peer: string;
    peerAsn?: number;
    sessionUp?: boolean;
    prefixesReceived?: number;
    prefixesSent?: number;
    uptimeSeconds?: number;
    updatesRate?: number;
  };

  const grouped = new Map<string, BgpAcc>();
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const host = scalarString(pickFirst(clean, "host", "k8s.node.name"), 128);
    const rawPeer = scalarString(
      pickFirst(clean, "peer", "peer_ip", "bgp_peer", "name"),
      128,
    );
    if (!host || !rawPeer) {
      rejectedCount += 1;
      continue;
    }
    let peer = rawPeer;
    try {
      peer = normalizeIp(rawPeer);
    } catch {
      // BIRD protocol name or named peer is kept as literal string.
    }
    const vrf = scalarString(clean.vrf, 64) ?? "default";
    const metricName = scalarString(clean.metric_name, 128) ?? "";
    const exporter: "frr" | "metallb" | "bird" =
      metricName.startsWith("metallb_") ||
      (clean.session_up !== undefined && clean.bgp_updates_rate !== undefined)
        ? "metallb"
        : metricName.startsWith("bird_") ||
            (clean.name !== undefined && clean.peer === undefined)
          ? "bird"
          : "frr";

    const key = `${exporter}|${host}|${vrf}|${peer}`;
    const acc: BgpAcc = grouped.get(key) ?? {
      exporter,
      host,
      vrf,
      peer,
    };

    const asn = nonNegativeNumber(pickFirst(clean, "peer_as", "peer_asn"));
    if (asn !== undefined && Number.isInteger(asn) && asn > 0) {
      acc.peerAsn = asn;
    }

    const val = finiteNumber(clean.value);
    if (metricName && val !== undefined) {
      if (
        metricName === "frr_bgp_peer_state" ||
        metricName === "metallb_bgp_session_up" ||
        metricName === "bird_protocol_up"
      ) {
        acc.sessionUp = val >= 1;
      } else if (
        metricName === "frr_bgp_peer_prefixes_received_count" ||
        metricName === "bird_protocol_prefix_import_count"
      ) {
        acc.prefixesReceived = nonNegativeNumber(val);
      } else if (
        metricName === "frr_bgp_peer_prefixes_sent_count" ||
        metricName === "metallb_bgp_announced_prefixes_total" ||
        metricName === "bird_protocol_prefix_export_count"
      ) {
        acc.prefixesSent = nonNegativeNumber(val);
      } else if (metricName === "frr_bgp_peer_uptime_seconds") {
        acc.uptimeSeconds = nonNegativeNumber(val);
      } else if (metricName === "metallb_bgp_updates_total") {
        acc.updatesRate = clampNonNegativeRate(val);
      }
    } else {
      const upRaw = pickFirst(clean, "bgp_peer_state", "session_up");
      const upNum = finiteNumber(upRaw);
      if (upNum !== undefined) acc.sessionUp = upNum >= 1;
      const rx = nonNegativeNumber(clean.prefixes_received);
      if (rx !== undefined) acc.prefixesReceived = rx;
      const tx = nonNegativeNumber(clean.prefixes_sent);
      if (tx !== undefined) acc.prefixesSent = tx;
      const uptime = nonNegativeNumber(clean.uptime);
      if (uptime !== undefined) acc.uptimeSeconds = uptime;
      const upd = clampNonNegativeRate(clean.bgp_updates_rate);
      if (upd !== undefined) acc.updatesRate = upd;
    }

    grouped.set(key, acc);
  }

  const allRows: PrometheusBgpPeerRow[] = Array.from(grouped.values()).map(
    (acc) => {
      const sessionUp = acc.sessionUp ?? null;
      const status: OtelNormalizedStatus =
        sessionUp === false
          ? "attention"
          : sessionUp === true
            ? "ok"
            : "not_covered";
      return {
        schemaVersion: 1,
        adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
        exporter: acc.exporter,
        maturity: K8S_NET_MATURITY,
        schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
        host: acc.host,
        vrf: acc.vrf,
        peer: acc.peer,
        ...(acc.peerAsn !== undefined ? { peerAsn: acc.peerAsn } : {}),
        sessionUp,
        ...(acc.prefixesReceived !== undefined
          ? { prefixesReceived: acc.prefixesReceived }
          : {}),
        ...(acc.prefixesSent !== undefined
          ? { prefixesSent: acc.prefixesSent }
          : {}),
        ...(acc.uptimeSeconds !== undefined
          ? { uptimeSeconds: acc.uptimeSeconds }
          : {}),
        ...(acc.updatesRate !== undefined
          ? { updatesRate: acc.updatesRate }
          : {}),
        status,
        limitations: [
          "Prometheus FRR/MetalLB/BIRD BGP metrics are UNQUALIFIED (not live-verified) and bounded by cardinality limits.",
        ],
      };
    },
  );

  const droppedForCardinality = Math.max(0, allRows.length - maxEntities);
  const cardinalityCapped = droppedForCardinality > 0;
  const outputRows = allRows.slice(0, maxEntities);
  const capped = Boolean(options.inputCapped) || cardinalityCapped;

  return {
    adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
    maturity: K8S_NET_MATURITY,
    schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
    rows: outputRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows: maxEntities,
      inputCount: rows.length,
      outputCount: outputRows.length,
      crossSensorSummed: false,
      maturity: K8S_NET_MATURITY,
      liveVerified: false,
      cardinalityLimit: maxEntities,
      droppedForCardinality,
      cardinalityCapped,
      note: cardinalityCapped
        ? `Cardinality cap enforced: kept ${outputRows.length} BGP peer series, dropped ${droppedForCardinality}.`
        : `${outputRows.length} BGP peer series normalized.`,
    },
    limitations: [
      `Prometheus entity cardinality capped at ${maxEntities} series.`,
      ...(cardinalityCapped
        ? [
            `${droppedForCardinality} BGP peer series exceeded cardinality cap and were dropped.`,
          ]
        : []),
    ],
  };
}

export function normalizeCoreDnsMetricsRows(
  rows: readonly unknown[],
  options: { maxEntities?: number; inputCapped?: boolean } = {},
): PrometheusNormalizedBatch<PrometheusCoreDnsRow> {
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "zone", "rcode", "type"],
    maxEntities: options.maxEntities,
  });

  type DnsAcc = {
    host: string;
    zone: string;
    rcode: string;
    qtype?: string;
    requestsRate?: number;
    responsesRate?: number;
    cacheHitsRate?: number;
    cacheMissesRate?: number;
    counterResetDetected: boolean;
  };

  const grouped = new Map<string, DnsAcc>();
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const host = scalarString(pickFirst(clean, "host", "k8s.node.name"), 128);
    if (!host) {
      rejectedCount += 1;
      continue;
    }
    const zone = scalarString(clean.zone, 128) ?? ".";
    const rcode = (scalarString(clean.rcode, 32) ?? "NOERROR").toUpperCase();
    const qtype = scalarString(pickFirst(clean, "type", "qtype"), 16);

    const key = `${host}|${zone}|${rcode}|${qtype ?? ""}`;
    const acc: DnsAcc = grouped.get(key) ?? {
      host,
      zone,
      rcode,
      ...(qtype ? { qtype } : {}),
      counterResetDetected: false,
    };

    const recordRate = (raw: unknown, assign: (v: number) => void): void => {
      if (raw === undefined || raw === null || raw === "") return;
      const n = finiteNumber(raw);
      if (n === undefined) return;
      const clamped = clampNonNegativeRate(n);
      if (clamped === undefined) {
        acc.counterResetDetected = true;
        return;
      }
      assign(clamped);
    };

    const metricName = scalarString(clean.metric_name, 128);
    if (metricName && clean.value !== undefined) {
      if (metricName === "coredns_dns_requests_total") {
        recordRate(clean.value, (v) => (acc.requestsRate = v));
      } else if (metricName === "coredns_dns_responses_total") {
        recordRate(clean.value, (v) => (acc.responsesRate = v));
      } else if (metricName === "coredns_cache_hits_total") {
        recordRate(clean.value, (v) => (acc.cacheHitsRate = v));
      } else if (metricName === "coredns_cache_misses_total") {
        recordRate(clean.value, (v) => (acc.cacheMissesRate = v));
      }
    } else {
      recordRate(clean.requests_rate, (v) => (acc.requestsRate = v));
      recordRate(clean.responses_rate, (v) => (acc.responsesRate = v));
      recordRate(clean.cache_hits_rate, (v) => (acc.cacheHitsRate = v));
      recordRate(clean.cache_misses_rate, (v) => (acc.cacheMissesRate = v));
    }

    grouped.set(key, acc);
  }

  const allRows: PrometheusCoreDnsRow[] = Array.from(grouped.values()).map(
    (acc) => {
      const isFailureRcode =
        acc.rcode === "SERVFAIL" || acc.rcode === "REFUSED";
      const hasTraffic =
        (acc.responsesRate ?? 0) > 0 || (acc.requestsRate ?? 0) > 0;
      let status: OtelNormalizedStatus = "ok";
      if (isFailureRcode && hasTraffic) {
        status = "attention";
      } else if (
        acc.counterResetDetected ||
        (acc.responsesRate === undefined &&
          acc.requestsRate === undefined &&
          acc.cacheHitsRate === undefined)
      ) {
        status = "not_covered";
      }

      return {
        schemaVersion: 1,
        adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
        exporter: "coredns",
        maturity: K8S_NET_MATURITY,
        schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
        host: acc.host,
        zone: acc.zone,
        rcode: acc.rcode,
        ...(acc.qtype ? { qtype: acc.qtype } : {}),
        ...(acc.requestsRate !== undefined
          ? { requestsRate: acc.requestsRate }
          : {}),
        ...(acc.responsesRate !== undefined
          ? { responsesRate: acc.responsesRate }
          : {}),
        ...(acc.cacheHitsRate !== undefined
          ? { cacheHitsRate: acc.cacheHitsRate }
          : {}),
        ...(acc.cacheMissesRate !== undefined
          ? { cacheMissesRate: acc.cacheMissesRate }
          : {}),
        counterResetDetected: acc.counterResetDetected,
        status,
        limitations: [
          "CoreDNS Prometheus metrics are UNQUALIFIED (not live-verified) and omit qname/client_ip for cardinality safety.",
          ...(acc.counterResetDetected
            ? [
                "Negative rate() from pod restart withheld instead of emitting 0.",
              ]
            : []),
        ],
      };
    },
  );

  const droppedForCardinality = Math.max(0, allRows.length - maxEntities);
  const cardinalityCapped = droppedForCardinality > 0;
  const outputRows = allRows.slice(0, maxEntities);
  const capped = Boolean(options.inputCapped) || cardinalityCapped;

  return {
    adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
    maturity: K8S_NET_MATURITY,
    schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
    rows: outputRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows: maxEntities,
      inputCount: rows.length,
      outputCount: outputRows.length,
      crossSensorSummed: false,
      maturity: K8S_NET_MATURITY,
      liveVerified: false,
      cardinalityLimit: maxEntities,
      droppedForCardinality,
      cardinalityCapped,
      note: cardinalityCapped
        ? `Cardinality cap enforced: kept ${outputRows.length} CoreDNS series, dropped ${droppedForCardinality}.`
        : `${outputRows.length} CoreDNS series normalized.`,
    },
    limitations: [
      `CoreDNS entity cardinality capped at ${maxEntities} series.`,
      ...(cardinalityCapped
        ? [
            `${droppedForCardinality} CoreDNS series exceeded cardinality cap and were dropped.`,
          ]
        : []),
    ],
  };
}

export function normalizeEnvoyMetricsRows(
  rows: readonly unknown[],
  options: { maxEntities?: number; inputCapped?: boolean } = {},
): PrometheusNormalizedBatch<PrometheusEnvoyRow> {
  const { maxEntities } = validatePrometheusCardinalityGuard({
    dimensions: ["host", "envoy_cluster_name"],
    maxEntities: options.maxEntities,
  });

  type EnvoyAcc = {
    host: string;
    clusterName: string;
    upstreamCxActive?: number;
    upstreamCxFailRate?: number;
    upstreamRqRate?: number;
    healthyEndpoints?: number;
    counterResetDetected: boolean;
  };

  const grouped = new Map<string, EnvoyAcc>();
  let rejectedCount = 0;

  for (const rawRow of rows) {
    const obj = ensureObjectRow(rawRow);
    if (!obj) {
      rejectedCount += 1;
      continue;
    }
    const clean = stripSensitiveKeys(obj);
    const host = scalarString(pickFirst(clean, "host", "k8s.node.name"), 128);
    const clusterName = scalarString(
      pickFirst(clean, "envoy_cluster_name", "cluster_name"),
      128,
    );
    if (!host || !clusterName) {
      rejectedCount += 1;
      continue;
    }

    const key = `${host}|${clusterName}`;
    const acc: EnvoyAcc = grouped.get(key) ?? {
      host,
      clusterName,
      counterResetDetected: false,
    };

    const recordRate = (raw: unknown, assign: (v: number) => void): void => {
      if (raw === undefined || raw === null || raw === "") return;
      const n = finiteNumber(raw);
      if (n === undefined) return;
      const clamped = clampNonNegativeRate(n);
      if (clamped === undefined) {
        acc.counterResetDetected = true;
        return;
      }
      assign(clamped);
    };

    const metricName = scalarString(clean.metric_name, 128);
    if (metricName && clean.value !== undefined) {
      if (metricName === "envoy_cluster_upstream_cx_active") {
        acc.upstreamCxActive = nonNegativeNumber(clean.value);
      } else if (metricName === "envoy_cluster_upstream_cx_connect_fail") {
        recordRate(clean.value, (v) => (acc.upstreamCxFailRate = v));
      } else if (metricName === "envoy_cluster_upstream_rq_completed") {
        recordRate(clean.value, (v) => (acc.upstreamRqRate = v));
      } else if (metricName === "envoy_cluster_health_check_healthy") {
        acc.healthyEndpoints = nonNegativeNumber(clean.value);
      }
    } else {
      const cxActive = nonNegativeNumber(clean.upstream_cx_active);
      if (cxActive !== undefined) acc.upstreamCxActive = cxActive;
      recordRate(
        clean.upstream_cx_fail_rate,
        (v) => (acc.upstreamCxFailRate = v),
      );
      recordRate(clean.upstream_rq_rate, (v) => (acc.upstreamRqRate = v));
      const healthy = nonNegativeNumber(clean.healthy_endpoints);
      if (healthy !== undefined) acc.healthyEndpoints = healthy;
    }

    grouped.set(key, acc);
  }

  const allRows: PrometheusEnvoyRow[] = Array.from(grouped.values()).map(
    (acc) => {
      let status: OtelNormalizedStatus = "ok";
      if ((acc.upstreamCxFailRate ?? 0) > 0 || acc.healthyEndpoints === 0) {
        status = "attention";
      } else if (
        acc.counterResetDetected ||
        (acc.upstreamCxActive === undefined &&
          acc.upstreamRqRate === undefined &&
          acc.healthyEndpoints === undefined)
      ) {
        status = "not_covered";
      }
      return {
        schemaVersion: 1,
        adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
        exporter: "envoy",
        maturity: K8S_NET_MATURITY,
        schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
        host: acc.host,
        clusterName: acc.clusterName,
        ...(acc.upstreamCxActive !== undefined
          ? { upstreamCxActive: acc.upstreamCxActive }
          : {}),
        ...(acc.upstreamCxFailRate !== undefined
          ? { upstreamCxFailRate: acc.upstreamCxFailRate }
          : {}),
        ...(acc.upstreamRqRate !== undefined
          ? { upstreamRqRate: acc.upstreamRqRate }
          : {}),
        ...(acc.healthyEndpoints !== undefined
          ? { healthyEndpoints: acc.healthyEndpoints }
          : {}),
        counterResetDetected: acc.counterResetDetected,
        status,
        limitations: [
          "Envoy Prometheus metrics are UNQUALIFIED (not live-verified) and omit HTTP URL/query labels for privacy and cardinality safety.",
        ],
      };
    },
  );

  const droppedForCardinality = Math.max(0, allRows.length - maxEntities);
  const cardinalityCapped = droppedForCardinality > 0;
  const outputRows = allRows.slice(0, maxEntities);
  const capped = Boolean(options.inputCapped) || cardinalityCapped;

  return {
    adapter: PROMETHEUS_NET_EXPORTERS_ADAPTER_ID,
    maturity: K8S_NET_MATURITY,
    schemaQualified: K8S_NET_SCHEMA_QUALIFIED,
    rows: outputRows,
    rejectedCount,
    coverage: {
      capped,
      maxRows: maxEntities,
      inputCount: rows.length,
      outputCount: outputRows.length,
      crossSensorSummed: false,
      maturity: K8S_NET_MATURITY,
      liveVerified: false,
      cardinalityLimit: maxEntities,
      droppedForCardinality,
      cardinalityCapped,
      note: cardinalityCapped
        ? `Cardinality cap enforced: kept ${outputRows.length} Envoy cluster series, dropped ${droppedForCardinality}.`
        : `${outputRows.length} Envoy cluster series normalized.`,
    },
    limitations: [
      `Envoy entity cardinality capped at ${maxEntities} series.`,
      ...(cardinalityCapped
        ? [
            `${droppedForCardinality} Envoy series exceeded cardinality cap and were dropped.`,
          ]
        : []),
    ],
  };
}
