import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
  ProtocolAdjacencyEdge,
  ProtocolAdjacencyNode,
  ProtocolConfiguration,
  ProtocolFilter,
  ProtocolKpi,
  ProtocolLensId,
  ProtocolLensSummary,
  ProtocolMatrixCell,
  ProtocolRequest,
  ProtocolSourceOutcome,
  ProtocolStatus,
  ProtocolTimelineEvent,
} from "../../shared/contract";
import {
  assertNoForbiddenFieldsInSpl,
  isFieldAllowedForLens,
} from "../../shared/fields";
import { formatCount } from "../../shared/format";
import {
  MAX_TREND_ENTITIES,
  METRIC_NAME_RE,
  buildBoundedMstatsSummarySpl,
  buildBoundedMstatsTrendSpl,
  runBoundedMetricsSummary,
  runBoundedMetricsTrend,
  type BoundedMetricsSummaryOptions,
  type BoundedMetricsTrendOptions,
  type MetricFilterClause,
  type MetricSeriesSpec,
} from "../../shared/metricsRunner";
import {
  ProtocolConfigurationChangedError,
  qualifyVerdictForDegradedSources,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
} from "../../shared/runner";
import {
  DEFAULT_EVPN_OVERLAY_THRESHOLDS,
  validateEvpnOverlayExtra,
  type EvpnOverlayExtraConfig,
  type EvpnOverlaySourceKind,
  type ResolvedEvpnOverlayThresholds,
} from "./validate";

export {
  DEFAULT_EVPN_OVERLAY_THRESHOLDS,
  validateEvpnOverlayExtra,
  type EvpnOverlayExtraConfig,
  type EvpnOverlaySourceKind,
  type ResolvedEvpnOverlayThresholds,
};

export type EvpnOverlayConcreteKind = Exclude<EvpnOverlaySourceKind, "auto">;

export const SOURCE_KIND_LABELS: Record<EvpnOverlayConcreteKind, string> = {
  yang_grpc: "OTel yang_grpc (Alpha)",
  openconfig_evpn: "OpenConfig EVPN (Alpha)",
};

/**
 * Unverified YANG-derived metric paths for Cisco IOS-XE Streaming MDT
 * (`Cisco-IOS-XE-nve-oper`, `Cisco-IOS-XE-evpn-oper`) via `yang_grpc`.
 * Documented in `fixtures/protocols/evpn_overlay/FIELDS.md`.
 */
export const YANG_GRPC_IOSXE_NVE_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "Cisco-IOS-XE-nve-oper.nve-oper-data.nve-peer.peer-state",
    agg: "latest",
    alias: "status",
  },
  {
    metric: "Cisco-IOS-XE-evpn-oper.evpn-oper-data.evpn-instance.vni-state",
    agg: "latest",
    alias: "metric_value",
  },
];

/**
 * Unverified YANG-derived metric paths for Cisco IOS-XE BGP EVPN (`bgp-oper`)
 * via `yang_grpc`.
 */
export const YANG_GRPC_IOSXE_BGP_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.prefix-received",
    agg: "max",
    alias: "route_count",
  },
  {
    metric: "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.hold-time",
    agg: "min",
    alias: "hold_time",
  },
  {
    metric: "Cisco-IOS-XE-bgp-oper.bgp-state-data.neighbor.session-state",
    agg: "latest",
    alias: "status",
  },
];

/**
 * Unverified YANG-derived metric paths for Cisco NX-OS (`Cisco-NX-OS-device`)
 * NVE/VNI state via `yang_grpc`.
 */
export const YANG_GRPC_NXOS_NVE_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric:
      "Cisco-NX-OS-device.System.eps-items.nve-items.peer-items.peerState",
    agg: "latest",
    alias: "status",
  },
  {
    metric: "Cisco-NX-OS-device.System.eps-items.nve-items.vni-items.operState",
    agg: "latest",
    alias: "metric_value",
  },
];

/**
 * Unverified YANG-derived metric paths for Cisco NX-OS (`Cisco-NX-OS-device`)
 * BGP EVPN route scale and hold-time via `yang_grpc`.
 */
export const YANG_GRPC_NXOS_BGP_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.pfxRcvd",
    agg: "max",
    alias: "route_count",
  },
  {
    metric: "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.holdTime",
    agg: "min",
    alias: "hold_time",
  },
  {
    metric: "Cisco-NX-OS-device.System.bgp-items.dom-items.peer-items.operSt",
    agg: "latest",
    alias: "status",
  },
];

/**
 * Unverified OpenConfig EVPN NVE/VNI metrics.
 */
export const OPENCONFIG_EVPN_NVE_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "openconfig.network-instance.evpn.nve-peer.peer-state",
    agg: "latest",
    alias: "status",
  },
  {
    metric: "openconfig.network-instance.evpn.vni.oper-state",
    agg: "latest",
    alias: "metric_value",
  },
];

/**
 * Unverified OpenConfig EVPN BGP neighbor route scale & hold-time metrics.
 */
export const OPENCONFIG_EVPN_BGP_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "openconfig.network-instance.bgp.neighbor.evpn-prefixes-received",
    agg: "max",
    alias: "route_count",
  },
  {
    metric: "openconfig.network-instance.bgp.neighbor.negotiated-hold-time",
    agg: "min",
    alias: "hold_time",
  },
  {
    metric: "openconfig.network-instance.bgp.neighbor.session-state",
    agg: "latest",
    alias: "status",
  },
];

export const EVPN_NVE_DIMENSIONS = [
  "host",
  "nve",
  "nve_peer",
  "vni",
  "vrf",
] as const;

export const EVPN_BGP_DIMENSIONS = ["host", "bgp_peer", "vrf"] as const;

export function isMstatsOnlyEvpnSourceKind(
  sourceKind: unknown,
): sourceKind is EvpnOverlaySourceKind {
  return (
    sourceKind === undefined ||
    sourceKind === "auto" ||
    sourceKind === "yang_grpc" ||
    sourceKind === "openconfig_evpn"
  );
}

/**
 * Pre-dispatch fail-closed guard verifying every metric name matches
 * `METRIC_NAME_RE` (hyphens allowed, no wildcards) and every AS alias, BY
 * dimension, and filter field passes `isFieldAllowedForLens("evpn_overlay", ...)`.
 */
export function assertEvpnMetricsPreDispatch(
  metrics: readonly MetricSeriesSpec[],
  dimensions: readonly string[],
  filters?: readonly MetricFilterClause[],
): void {
  for (const spec of metrics) {
    if (!METRIC_NAME_RE.test(spec.metric)) {
      throw new Error(
        `Invalid evpn_overlay metric name "${spec.metric}"; must match METRIC_NAME_RE without wildcards.`,
      );
    }
    if (!isFieldAllowedForLens("evpn_overlay", spec.alias)) {
      throw new Error(
        `Metric alias "${spec.alias}" is not allowlisted for protocol lens "evpn_overlay".`,
      );
    }
  }
  for (const dim of dimensions) {
    if (!isFieldAllowedForLens("evpn_overlay", dim)) {
      throw new Error(
        `Metrics dimension "${dim}" is not allowlisted for protocol lens "evpn_overlay".`,
      );
    }
  }
  for (const clause of filters ?? []) {
    if (!isFieldAllowedForLens("evpn_overlay", clause.field)) {
      throw new Error(
        `Metrics filter field "${clause.field}" is not allowlisted for protocol lens "evpn_overlay".`,
      );
    }
  }
}

export function resolveEvpnOverlayThresholds(
  profile?: BaseProtocolProfile,
): ResolvedEvpnOverlayThresholds {
  const extra = profile?.extra as EvpnOverlayExtraConfig | undefined;
  const sourceKind: EvpnOverlaySourceKind =
    extra?.sourceKind === "yang_grpc" ||
    extra?.sourceKind === "openconfig_evpn" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_EVPN_OVERLAY_THRESHOLDS.sourceKind;

  const parseIntOrDefault = (
    val: unknown,
    min: number,
    max: number,
    fallback: number,
  ): number =>
    typeof val === "number" && Number.isInteger(val) && val >= min && val <= max
      ? val
      : fallback;

  const holdTimeMinSec = parseIntOrDefault(
    extra?.holdTimeMinSec,
    1,
    3600,
    DEFAULT_EVPN_OVERLAY_THRESHOLDS.holdTimeMinSec,
  );
  const rawMax = parseIntOrDefault(
    extra?.holdTimeMaxSec,
    1,
    3600,
    DEFAULT_EVPN_OVERLAY_THRESHOLDS.holdTimeMaxSec,
  );
  const holdTimeMaxSec =
    rawMax > holdTimeMinSec
      ? rawMax
      : DEFAULT_EVPN_OVERLAY_THRESHOLDS.holdTimeMaxSec;

  return {
    sourceKind,
    routeScaleWarnCount: parseIntOrDefault(
      extra?.routeScaleWarnCount,
      1,
      10_000_000,
      DEFAULT_EVPN_OVERLAY_THRESHOLDS.routeScaleWarnCount,
    ),
    holdTimeMinSec,
    holdTimeMaxSec,
  };
}

export function resolveEvpnSourcesForProfile(
  thresholds: ResolvedEvpnOverlayThresholds,
): EvpnOverlayConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  return ["yang_grpc", "openconfig_evpn"];
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeEvpnOverlayRowId(
  sourceKind: EvpnOverlayConcreteKind,
  device: string,
  entityKey: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const sanitized = `${sourceKind}__${cleanPart(device)}__${cleanPart(entityKey)}`;
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `evpn_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

function asString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) {
    return num > 1e12 ? Math.floor(num / 1000) : Math.floor(num);
  }
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed / 1000);
    }
  }
  return undefined;
}

function buildEvpnMetricsFilters(
  filter: ProtocolFilter | undefined,
  mode: "nve" | "bgp",
): MetricFilterClause[] {
  const clauses: MetricFilterClause[] = [];
  if (filter?.device) {
    clauses.push({
      field: "host",
      op: "=",
      values: [filter.device],
    });
  }
  if (mode === "nve") {
    if (filter?.vni) {
      clauses.push({
        field: "vni",
        op: "=",
        values: [filter.vni],
      });
    }
    if (filter?.dst) {
      clauses.push({
        field: "nve_peer",
        op: "=",
        values: [filter.dst],
      });
    }
    if (filter?.iface) {
      clauses.push({
        field: "nve",
        op: "=",
        values: [filter.iface],
      });
    }
  } else {
    if (filter?.dst) {
      clauses.push({
        field: "bgp_peer",
        op: "=",
        values: [filter.dst],
      });
    }
  }
  return clauses;
}

export function buildEvpnNveSummaryOptions(options: {
  profile: BaseProtocolProfile;
  sourceKind: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const metrics =
    options.sourceKind === "openconfig_evpn"
      ? OPENCONFIG_EVPN_NVE_METRICS
      : options.vendor === "nxos"
        ? YANG_GRPC_NXOS_NVE_METRICS
        : YANG_GRPC_IOSXE_NVE_METRICS;
  const dimensions = [...EVPN_NVE_DIMENSIONS];
  const filters = buildEvpnMetricsFilters(options.filter, "nve");
  assertEvpnMetricsPreDispatch(metrics, dimensions, filters);
  return {
    lens: "evpn_overlay",
    profile: options.profile,
    metrics,
    dimensions,
    ...(filters.length ? { filters } : {}),
    rankBy: "status",
    rankOrder: "asc",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildEvpnBgpSummaryOptions(options: {
  profile: BaseProtocolProfile;
  sourceKind: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const metrics =
    options.sourceKind === "openconfig_evpn"
      ? OPENCONFIG_EVPN_BGP_METRICS
      : options.vendor === "nxos"
        ? YANG_GRPC_NXOS_BGP_METRICS
        : YANG_GRPC_IOSXE_BGP_METRICS;
  const dimensions = [...EVPN_BGP_DIMENSIONS];
  const filters = buildEvpnMetricsFilters(options.filter, "bgp");
  assertEvpnMetricsPreDispatch(metrics, dimensions, filters);
  return {
    lens: "evpn_overlay",
    profile: options.profile,
    metrics,
    dimensions,
    ...(filters.length ? { filters } : {}),
    rankBy: "route_count",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildEvpnNveSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  sourceKind?: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "evpn-nve",
    source: "protocol_evpn_overlay",
    lens: "evpn_overlay",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "otel-yang-grpc",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildEvpnNveSummaryOptions({
      profile,
      sourceKind: options.sourceKind ?? "yang_grpc",
      vendor: options.vendor,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
    }),
  );
}

export function buildEvpnBgpSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  sourceKind?: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "evpn-bgp",
    source: "protocol_evpn_overlay",
    lens: "evpn_overlay",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "otel-yang-grpc",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildEvpnBgpSummaryOptions({
      profile,
      sourceKind: options.sourceKind ?? "yang_grpc",
      vendor: options.vendor,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
    }),
  );
}

export function buildEvpnTrendOptions(options: {
  profile: BaseProtocolProfile;
  sourceKind: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  entityValues: readonly string[];
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
  maxRows?: number;
}): Omit<BoundedMetricsTrendOptions, "signal" | "keySuffix"> {
  const metrics =
    options.sourceKind === "openconfig_evpn"
      ? [OPENCONFIG_EVPN_BGP_METRICS[0], OPENCONFIG_EVPN_BGP_METRICS[1]]
      : options.vendor === "nxos"
        ? [YANG_GRPC_NXOS_BGP_METRICS[0], YANG_GRPC_NXOS_BGP_METRICS[1]]
        : [YANG_GRPC_IOSXE_BGP_METRICS[0], YANG_GRPC_IOSXE_BGP_METRICS[1]];
  const dimensions = ["host", "bgp_peer"];
  const filters = buildEvpnMetricsFilters(options.filter, "bgp");
  assertEvpnMetricsPreDispatch(metrics, dimensions);
  return {
    lens: "evpn_overlay",
    profile: options.profile,
    metrics,
    dimensions,
    ...(filters.length ? { filters } : {}),
    entityField: "host",
    entityValues: options.entityValues.slice(0, MAX_TREND_ENTITIES),
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildEvpnTrendSpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  sourceKind?: EvpnOverlayConcreteKind;
  vendor?: "iosxe" | "nxos";
  entityValues: readonly string[];
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "evpn-trend",
    source: "protocol_evpn_overlay",
    lens: "evpn_overlay",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "otel-yang-grpc",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsTrendSpl(
    buildEvpnTrendOptions({
      profile,
      sourceKind: options.sourceKind ?? "yang_grpc",
      vendor: options.vendor,
      entityValues: options.entityValues,
      filter: options.filter,
      earliest: options.earliest,
      latest: options.latest,
      maxRows: options.maxRows,
    }),
  );
}

function quoteMetricForUrl(name: string): string {
  if (!METRIC_NAME_RE.test(name)) {
    throw new Error(`Invalid metric name "${name}" for drilldown URL.`);
  }
  return /[:-]/.test(name) ? `"${name}"` : name;
}

function inferEvpnVendorFromMetric(
  metricName?: string,
): "iosxe" | "nxos" | undefined {
  if (!metricName) return undefined;
  const lower = metricName.toLowerCase();
  if (lower.startsWith("cisco-nx-os-")) return "nxos";
  if (lower.startsWith("cisco-ios-xe-")) return "iosxe";
  return undefined;
}

/**
 * Builds a literal Splunk `| mstats` drilldown URL (`/app/splunk_adm/search?...`)
 * for inspecting the selected VTEP and overlay peer/VNI without secrets or wildcards.
 */
function tryLiteral(
  value: string | undefined,
  max: number,
): string | undefined {
  if (!value || value === "-") return undefined;
  try {
    return literal(value, max);
  } catch {
    return undefined;
  }
}

export function buildEvpnOverlayRawEventsUrl(options: {
  index: string;
  sourceKind: EvpnOverlayConcreteKind;
  recordKind: "nve_peer" | "bgp_evpn";
  vendor?: "iosxe" | "nxos";
  metricName?: string;
  device: string;
  nve?: string;
  nvePeer?: string;
  vni?: string;
  vrf?: string;
  bgpPeer?: string;
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
}): string {
  const idx = literal(options.index, 80);
  const dev = literal(options.device, 128);
  const vendor =
    options.vendor ?? inferEvpnVendorFromMetric(options.metricName);
  const specs =
    options.recordKind === "nve_peer"
      ? options.sourceKind === "openconfig_evpn"
        ? OPENCONFIG_EVPN_NVE_METRICS
        : vendor === "nxos"
          ? YANG_GRPC_NXOS_NVE_METRICS
          : YANG_GRPC_IOSXE_NVE_METRICS
      : options.sourceKind === "openconfig_evpn"
        ? OPENCONFIG_EVPN_BGP_METRICS
        : vendor === "nxos"
          ? YANG_GRPC_NXOS_BGP_METRICS
          : YANG_GRPC_IOSXE_BGP_METRICS;
  const dims =
    options.recordKind === "nve_peer"
      ? EVPN_NVE_DIMENSIONS
      : EVPN_BGP_DIMENSIONS;
  assertEvpnMetricsPreDispatch(specs, dims);
  const aggParts = specs.map(
    (s) => `${s.agg}(${quoteMetricForUrl(s.metric)}) AS ${s.alias}`,
  );
  const whereClauses: string[] = [`index=${idx}`, `host="${dev}"`];
  if (options.recordKind === "nve_peer") {
    const nveVal = tryLiteral(options.nve ?? options.filter?.iface, 128);
    if (nveVal) {
      whereClauses.push(`nve="${nveVal}"`);
    }
    const nvePeerVal = tryLiteral(options.nvePeer, 128);
    if (nvePeerVal) {
      whereClauses.push(`nve_peer="${nvePeerVal}"`);
    }
    const vniVal = tryLiteral(options.vni ?? options.filter?.vni, 64);
    if (vniVal) {
      whereClauses.push(`vni="${vniVal}"`);
    }
    const vrfVal = tryLiteral(options.vrf, 128);
    if (vrfVal) {
      whereClauses.push(`vrf="${vrfVal}"`);
    }
  } else {
    const bgpVal = tryLiteral(options.bgpPeer ?? options.filter?.dst, 128);
    if (bgpVal) {
      whereClauses.push(`bgp_peer="${bgpVal}"`);
    }
    const vrfVal = tryLiteral(options.vrf, 128);
    if (vrfVal) {
      whereClauses.push(`vrf="${vrfVal}"`);
    }
  }
  const q = `| mstats ${aggParts.join(" ")} WHERE ${whereClauses.join(" AND ")} BY ${dims.join(" ")} | head 256`;
  assertNoForbiddenFieldsInSpl("evpn_overlay", q);
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedEvpnOverlayEvent {
  sourceKind: EvpnOverlayConcreteKind;
  sourceLabel: string;
  recordKind: "nve_peer" | "bgp_evpn";
  vendor?: "iosxe" | "nxos";
  timestamp: number;
  device: string;
  nve?: string;
  nvePeer?: string;
  bgpPeer?: string;
  vni?: string;
  vrf?: string;
  nveState?: "up" | "down" | "unknown";
  bgpState?: "established" | "down" | "unknown";
  routeCount?: number;
  holdTimeSec?: number;
  metricName?: string;
  flagged: boolean;
  reasons: string[];
  nativeDetails: string[];
}

export interface EvpnOverlayRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: EvpnOverlayConcreteKind;
  sourceLabel: string;
  recordKind: "nve_peer" | "bgp_evpn";
  vendor?: "iosxe" | "nxos";
  device: string;
  nve?: string;
  nvePeer?: string;
  bgpPeer?: string;
  peerLabel: string;
  vni?: string;
  vrf?: string;
  vniVrfMismatch: boolean;
  nveState?: "up" | "down" | "unknown";
  bgpState?: "established" | "down" | "unknown";
  routeCount?: number;
  routeScaleSurge: boolean;
  holdTimeSec?: number;
  holdTimeAnomaly: boolean;
  eventCount: number;
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
  /** Priority tier: 0=NVE peer down, 1=VNI-VRF mismatch, 2=BGP down / surge / hold-time, 3=healthy/other. */
  severityTier: number;
}

export interface EvpnOverlayInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: EvpnOverlayRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  adjacencyNodes: ProtocolAdjacencyNode[];
  adjacencyEdges: ProtocolAdjacencyEdge[];
  timelineEvents: ProtocolTimelineEvent[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  trendCapped?: boolean;
  bannerState?:
    "empty" | "partial" | "blocked" | "unavailable" | "stale_config";
  bannerReason?: string;
  checkedAt: number;
}

function interpretNveState(
  raw: unknown,
): "up" | "down" | "unknown" | undefined {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const num = asFiniteNumber(raw);
  if (num !== undefined) {
    if (num === 1) return "up";
    if (num === 0 || num === 2 || num === 3) return "down";
    return "unknown";
  }
  const text = asString(raw).toLowerCase();
  if (!text) return undefined;
  if (text === "up" || text === "active" || text === "established") return "up";
  if (
    text === "down" ||
    text === "admin-down" ||
    text === "inactive" ||
    text === "disabled" ||
    text === "deleted"
  ) {
    return "down";
  }
  return "unknown";
}

export type BgpStateModel = "iosxe" | "nxos" | "bgp4_mib" | "openconfig";

export function resolveBgpStateModel(
  metricName?: string,
  vendorHint?: "iosxe" | "nxos",
  sourceKind?: EvpnOverlayConcreteKind,
): BgpStateModel | undefined {
  const lower = (metricName ?? "").toLowerCase();
  if (lower.includes("bgp4-mib") || lower.includes("bgppeerstate")) {
    return "bgp4_mib";
  }
  if (lower.startsWith("cisco-ios-xe-")) return "iosxe";
  if (lower.startsWith("cisco-nx-os-")) return "nxos";
  if (lower.startsWith("openconfig.")) return "openconfig";
  if (vendorHint === "iosxe" || vendorHint === "nxos") return vendorHint;
  if (sourceKind === "openconfig_evpn") return "openconfig";
  return undefined;
}

/**
 * Maps BGP neighbor operational state using the vendor/MIB-specific enum:
 * - `bgp4_mib` (RFC 4273 `bgpPeerState`): 1=idle..5=openconfirm (down), 6=established
 * - `iosxe` (`Cisco-IOS-XE-bgp-oper` `bgp-fsm-state`, 0-based): 0=non-existent..5=openconfirm (down), 6=fsm-established
 * - `nxos` (`Cisco-NX-OS-device` `operSt`, 0-based): 0=idle..4=openconfirm, 6=closing (down), 5=established
 * - `openconfig` (`openconfig-bgp` `session-state`): 0=IDLE..4=OPENCONFIRM (down), 5=ESTABLISHED (or string enum)
 * Unrecognized numeric codes or unknown models fail closed to `"unknown"`.
 */
export function interpretBgpState(
  raw: unknown,
  model?: BgpStateModel,
): "established" | "down" | "unknown" | undefined {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const num = asFiniteNumber(raw);
  if (num !== undefined) {
    if (!Number.isInteger(num) || !model) return "unknown";
    if (model === "bgp4_mib") {
      if (num === 6) return "established";
      if (num >= 1 && num <= 5) return "down";
      return "unknown";
    }
    if (model === "iosxe") {
      if (num === 6) return "established";
      if (num >= 0 && num <= 5) return "down";
      return "unknown";
    }
    if (model === "nxos") {
      if (num === 5) return "established";
      if ((num >= 0 && num <= 4) || num === 6) return "down";
      return "unknown";
    }
    // openconfig 0-based YANG enum: 0=IDLE..4=OPENCONFIRM, 5=ESTABLISHED
    if (num === 5) return "established";
    if (num >= 0 && num <= 4) return "down";
    return "unknown";
  }
  const text = asString(raw).toLowerCase();
  if (!text) return undefined;
  if (text === "established" || text === "fsm-established" || text === "up") {
    return "established";
  }
  if (
    text === "down" ||
    text === "idle" ||
    text === "connect" ||
    text === "active" ||
    text === "opensent" ||
    text === "openconfirm" ||
    text === "fsm-non-existent" ||
    text === "fsm-idle" ||
    text === "fsm-connect" ||
    text === "fsm-active" ||
    text === "fsm-opensent" ||
    text === "fsm-openconfirm" ||
    text === "closing" ||
    text === "shut"
  ) {
    return "down";
  }
  return "unknown";
}

/**
 * Normalizes one `| mstats` or fixture row for `evpn_overlay`.
 * Never fabricates `0` when `route_count` or `hold_time` is absent.
 */
export function normalizeEvpnOverlayRow(
  row: ProtocolRow,
  sourceKindHint?: EvpnOverlayConcreteKind,
  thresholds: ResolvedEvpnOverlayThresholds = DEFAULT_EVPN_OVERLAY_THRESHOLDS,
  vendorHint?: "iosxe" | "nxos",
): NormalizedEvpnOverlayEvent | undefined {
  const device = asString(row.host) || asString(row.device);
  if (!device) return undefined;

  const metricName = asString(row.metric_name);
  const inferredKind: EvpnOverlayConcreteKind =
    sourceKindHint ??
    (metricName.toLowerCase().startsWith("openconfig.")
      ? "openconfig_evpn"
      : "yang_grpc");
  const vendor =
    inferredKind === "yang_grpc"
      ? (vendorHint ?? inferEvpnVendorFromMetric(metricName))
      : undefined;

  const nve = asString(row.nve) || asString(row.interface) || undefined;
  const nvePeer = asString(row.nve_peer) || undefined;
  const bgpPeer = asString(row.bgp_peer) || undefined;
  const vni = asString(row.vni) || undefined;
  const vrf = asString(row.vrf) || undefined;

  const routeRaw = asFiniteNumber(row.route_count);
  const routeCount =
    routeRaw !== undefined && routeRaw >= 0 ? Math.trunc(routeRaw) : undefined;
  const holdRaw = asFiniteNumber(row.hold_time);
  const holdTimeSec =
    holdRaw !== undefined && holdRaw >= 0 ? Math.round(holdRaw) : undefined;

  const hasBgpSignal =
    Boolean(bgpPeer) || routeCount !== undefined || holdTimeSec !== undefined;
  const hasNveSignal = Boolean(nve || nvePeer || vni);

  if (!hasBgpSignal && !hasNveSignal) {
    return undefined;
  }

  const recordKind: "nve_peer" | "bgp_evpn" = hasBgpSignal
    ? "bgp_evpn"
    : "nve_peer";
  const ts = asEpochSeconds(row._time) ?? 0;

  const reasons: string[] = [];
  const nativeDetails: string[] = [];
  let flagged = false;

  let nveState: "up" | "down" | "unknown" | undefined;
  let bgpState: "established" | "down" | "unknown" | undefined;

  if (recordKind === "nve_peer") {
    const peerSt = interpretNveState(row.status);
    const vniSt = interpretNveState(row.metric_value);
    nveState =
      peerSt === "down" || vniSt === "down" ? "down" : (peerSt ?? vniSt);
    if (nveState === "down") {
      flagged = true;
      reasons.push(
        `NVE tunnel peer ${nvePeer ?? "unknown"} on ${nve ?? "nve"} is down${vni ? ` (VNI ${vni})` : ""}.`,
      );
    }
  } else {
    const bgpModel = resolveBgpStateModel(metricName, vendor, inferredKind);
    bgpState = interpretBgpState(row.status, bgpModel);
    if (bgpState === "down") {
      flagged = true;
      reasons.push(
        `BGP EVPN neighbor ${bgpPeer ?? "unknown"} session is down.`,
      );
    }
    if (
      routeCount !== undefined &&
      routeCount >= thresholds.routeScaleWarnCount
    ) {
      flagged = true;
      reasons.push(
        `BGP EVPN route scale ${formatCount(routeCount)} ≥ threshold (${formatCount(thresholds.routeScaleWarnCount)}).`,
      );
    }
    if (holdTimeSec !== undefined) {
      if (holdTimeSec === 0) {
        flagged = true;
        reasons.push("BGP EVPN hold time is 0s (hold timer disabled/expired).");
      } else if (holdTimeSec < thresholds.holdTimeMinSec) {
        flagged = true;
        reasons.push(
          `BGP EVPN hold time ${holdTimeSec}s < min threshold (${thresholds.holdTimeMinSec}s).`,
        );
      } else if (holdTimeSec > thresholds.holdTimeMaxSec) {
        flagged = true;
        reasons.push(
          `BGP EVPN hold time ${holdTimeSec}s > max threshold (${thresholds.holdTimeMaxSec}s).`,
        );
      }
    }
  }

  if (nve) nativeDetails.push(`nve: ${nve}`);
  if (vni) nativeDetails.push(`vni: ${vni}`);
  if (vrf) nativeDetails.push(`vrf: ${vrf}`);
  if (metricName) nativeDetails.push(`metric: ${metricName}`);

  return {
    sourceKind: inferredKind,
    sourceLabel: SOURCE_KIND_LABELS[inferredKind],
    recordKind,
    ...(vendor ? { vendor } : {}),
    timestamp: ts,
    device,
    ...(nve ? { nve } : {}),
    ...(nvePeer ? { nvePeer } : {}),
    ...(bgpPeer ? { bgpPeer } : {}),
    ...(vni ? { vni } : {}),
    ...(vrf ? { vrf } : {}),
    ...(nveState ? { nveState } : {}),
    ...(bgpState ? { bgpState } : {}),
    ...(routeCount !== undefined ? { routeCount } : {}),
    ...(holdTimeSec !== undefined ? { holdTimeSec } : {}),
    ...(metricName ? { metricName } : {}),
    flagged,
    reasons,
    nativeDetails,
  };
}

function buildSparklineBuckets<T>(
  items: readonly T[],
  earliest: number,
  latest: number,
  getTs: (item: T) => number,
  getVal: (item: T) => number | undefined,
  buckets = 12,
): number[] {
  const span = Math.max(1, latest - earliest);
  const sums = new Array<number>(buckets).fill(0);
  let hasAny = false;
  for (const item of items) {
    const val = getVal(item);
    const ts = getTs(item);
    if (val === undefined || ts <= 0) continue;
    const ratio = Math.min(0.9999, Math.max(0, (ts - earliest) / span));
    const idx = Math.floor(ratio * buckets);
    sums[idx] += val;
    hasAny = true;
  }
  return hasAny ? sums : [];
}

/**
 * Aggregates normalized EVPN overlay events into KPIs, Overview rows,
 * VTEP × VNI/Peer HeatMatrix, AdjacencyOverlay, and SwimlaneTimeline.
 *
 * Honest coverage rules:
 * - Absent `yang_grpc` / OpenConfig metrics -> `not_covered` (never `none_observed`).
 * - Blocked / unavailable / capped -> `unknown` (never `none_observed`).
 * - Missing `route_count` / `hold_time` -> `Not covered` (never `0`).
 */
export function buildEvpnOverlayAnalysis(options: {
  events: readonly {
    event: NormalizedEvpnOverlayEvent;
    indexName: string;
  }[];
  trendEvents?: readonly NormalizedEvpnOverlayEvent[];
  thresholds: ResolvedEvpnOverlayThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  trendCapped?: boolean;
  bgpFilteredOutByNveFilter?: boolean;
}): EvpnOverlayInvestigationResult {
  const {
    events,
    trendEvents = [],
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    trendCapped = false,
    bgpFilteredOutByNveFilter = false,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial = anyPartialOutcome || capped || anyDegraded;

  if (!events.length) {
    if (anyBlocked) {
      return {
        verdict: "Source evidence could not be read for this role.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Blocked",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        adjacencyNodes: [],
        adjacencyEdges: [],
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "blocked",
        bannerReason:
          outcomes.find((o) => o.state === "blocked")?.detail ??
          "Access denied for one or more metrics indexes.",
        checkedAt: nowSec,
      };
    }
    if (anyUnavailable) {
      return {
        verdict: "One or more configured sources failed in this UTC window.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unavailable",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        adjacencyNodes: [],
        adjacencyEdges: [],
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "unavailable",
        bannerReason:
          outcomes.find((o) => o.state === "unavailable")?.detail ??
          "Configured metrics source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before EVPN overlay telemetry could be confirmed.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Capped",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        adjacencyNodes: [],
        adjacencyEdges: [],
        timelineEvents: [],
        outcomes,
        capped: true,
        bannerState: "partial",
        bannerReason:
          "Search hit row cap with zero matching rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "EVPN overlay telemetry is not covered — no yang_grpc or OpenConfig EVPN metrics observed in this UTC window.",
      verdictStatus: "not_covered",
      coverageStatus: "not_covered",
      coverageLabel: "Not covered",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      adjacencyNodes: [],
      adjacencyEdges: [],
      timelineEvents: [],
      outcomes,
      capped: false,
      bannerState: "unavailable",
      bannerReason:
        "No yang_grpc (Cisco-IOS-XE-*-oper / Cisco-NX-OS-device) or OpenConfig EVPN metrics were found in this index and UTC window.",
      checkedAt: nowSec,
    };
  }

  // Detect VNI-to-VRF mismatches across all NVE/VNI events
  const vniToVrfs = new Map<string, Set<string>>();
  for (const { event } of events) {
    if (event.vni && event.vrf) {
      const set = vniToVrfs.get(event.vni) ?? new Set<string>();
      set.add(event.vrf);
      vniToVrfs.set(event.vni, set);
    }
  }
  const mismatchedVnis = new Map<string, string[]>();
  for (const [vni, vrfs] of vniToVrfs.entries()) {
    if (vrfs.size > 1) {
      mismatchedVnis.set(
        vni,
        [...vrfs].sort((a, b) => a.localeCompare(b)),
      );
    }
  }

  // Detect BGP EVPN route scale surges from trend series (if provided)
  const trendRouteSeries = new Map<string, number[]>();
  for (const ev of trendEvents) {
    if (ev.recordKind === "bgp_evpn" && ev.routeCount !== undefined) {
      const key = `${ev.device}\0${ev.bgpPeer ?? "all"}`;
      const list = trendRouteSeries.get(key) ?? [];
      list.push(ev.routeCount);
      trendRouteSeries.set(key, list);
    }
  }

  // Group events into rows by (sourceKind, device, recordKind, peer/vni)
  interface Bucket {
    id: string;
    sourceKind: EvpnOverlayConcreteKind;
    sourceLabel: string;
    recordKind: "nve_peer" | "bgp_evpn";
    device: string;
    indexName: string;
    events: NormalizedEvpnOverlayEvent[];
  }
  const buckets = new Map<string, Bucket>();
  for (const entry of events) {
    const ev = entry.event;
    const entityKey =
      ev.recordKind === "nve_peer"
        ? `nve__${ev.nve ?? "nve"}__${ev.nvePeer ?? "peer"}__${ev.vni ?? "all"}`
        : `bgp__${ev.bgpPeer ?? "peer"}__${ev.vrf ?? "default"}`;
    const id = makeEvpnOverlayRowId(ev.sourceKind, ev.device, entityKey);
    const existing = buckets.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      buckets.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        recordKind: ev.recordKind,
        device: ev.device,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: EvpnOverlayRow[] = [];
  for (const bucket of buckets.values()) {
    const latestEv = bucket.events[bucket.events.length - 1];
    const leadEv = bucket.events.find((e) => e.flagged) ?? latestEv;
    const reasonSet = new Set<string>(bucket.events.flatMap((e) => e.reasons));

    const vni = latestEv.vni ?? leadEv.vni;
    const vrf = latestEv.vrf ?? leadEv.vrf;
    const nve = latestEv.nve ?? leadEv.nve;
    const nvePeer = latestEv.nvePeer ?? leadEv.nvePeer;
    const bgpPeer = latestEv.bgpPeer ?? leadEv.bgpPeer;
    const peerLabel =
      bucket.recordKind === "nve_peer"
        ? (nvePeer ?? (vni ? `VNI ${vni}` : (nve ?? "NVE")))
        : (bgpPeer ?? "BGP Peer");

    const mismatchVrfs = vni ? mismatchedVnis.get(vni) : undefined;
    const vniVrfMismatch = Boolean(mismatchVrfs && mismatchVrfs.length > 1);
    if (vniVrfMismatch && vni && mismatchVrfs) {
      reasonSet.add(
        `VNI ${vni} mapped to conflicting VRFs across VTEPs (${mismatchVrfs.join(" vs ")}).`,
      );
    }

    const nveState =
      bucket.events.find((e) => e.nveState === "down")?.nveState ??
      latestEv.nveState;
    const bgpState =
      bucket.events.find((e) => e.bgpState === "down")?.bgpState ??
      latestEv.bgpState;

    const routeValues = bucket.events
      .map((e) => e.routeCount)
      .filter((v): v is number => v !== undefined);
    const routeCount = routeValues.length
      ? Math.max(...routeValues)
      : undefined;

    const holdValues = bucket.events
      .map((e) => e.holdTimeSec)
      .filter((v): v is number => v !== undefined);
    const holdTimeSec = holdValues.length ? Math.min(...holdValues) : undefined;

    let routeScaleSurge =
      routeCount !== undefined && routeCount >= thresholds.routeScaleWarnCount;
    const trendCounts =
      bucket.recordKind === "bgp_evpn"
        ? trendRouteSeries.get(`${bucket.device}\0${bgpPeer ?? "all"}`)
        : undefined;
    if (trendCounts && trendCounts.length >= 2) {
      const minC = Math.min(...trendCounts);
      const maxC = Math.max(...trendCounts);
      if (minC >= 100 && maxC - minC >= Math.max(500, Math.round(minC * 0.5))) {
        routeScaleSurge = true;
        const pct = Math.round(((maxC - minC) / minC) * 100);
        reasonSet.add(
          `BGP EVPN route scale surged from ${formatCount(minC)} to ${formatCount(maxC)} (+${pct}%).`,
        );
      }
    }

    const holdTimeAnomaly =
      holdTimeSec !== undefined &&
      (holdTimeSec === 0 ||
        holdTimeSec < thresholds.holdTimeMinSec ||
        holdTimeSec > thresholds.holdTimeMaxSec);

    const anyAnomaly =
      bucket.events.some((e) => e.flagged) ||
      vniVrfMismatch ||
      routeScaleSurge ||
      holdTimeAnomaly;

    let status: ProtocolStatus;
    if (anyAnomaly) {
      status = "attention";
    } else if (bucket.recordKind === "nve_peer") {
      if (nveState === "up") {
        status = "ok";
      } else if (nveState === "unknown") {
        status = "unknown";
        reasonSet.add("NVE peer state code is unrecognized.");
      } else {
        status = "not_covered";
        reasonSet.add("NVE peer state metric was not collected on this row.");
      }
    } else {
      const hasAnyBgpCoverage =
        bgpState !== undefined ||
        routeCount !== undefined ||
        holdTimeSec !== undefined;
      if (bgpState === "established") {
        status = "ok";
      } else if (bgpState === "unknown") {
        status = "unknown";
        reasonSet.add(
          "BGP EVPN session state code is unrecognized or unmapped.",
        );
      } else if (hasAnyBgpCoverage) {
        status = "not_covered";
        reasonSet.add("BGP EVPN session state metric was not collected.");
      } else {
        status = "not_covered";
      }
    }

    const severityTier =
      nveState === "down"
        ? 0
        : vniVrfMismatch
          ? 1
          : bgpState === "down" || routeScaleSurge || holdTimeAnomaly
            ? 2
            : 3;

    const timestamps = bucket.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const nativeDetails = [
      ...new Set(bucket.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);

    const vendor = bucket.events.find((e) => e.vendor)?.vendor;

    rows.push({
      id: bucket.id,
      attention: status === "attention",
      sourceKind: bucket.sourceKind,
      sourceLabel: bucket.sourceLabel,
      recordKind: bucket.recordKind,
      ...(vendor ? { vendor } : {}),
      device: bucket.device,
      ...(nve ? { nve } : {}),
      ...(nvePeer ? { nvePeer } : {}),
      ...(bgpPeer ? { bgpPeer } : {}),
      peerLabel,
      ...(vni ? { vni } : {}),
      ...(vrf ? { vrf } : {}),
      vniVrfMismatch,
      ...(nveState ? { nveState } : {}),
      ...(bgpState ? { bgpState } : {}),
      ...(routeCount !== undefined ? { routeCount } : {}),
      routeScaleSurge,
      ...(holdTimeSec !== undefined ? { holdTimeSec } : {}),
      holdTimeAnomaly,
      eventCount: bucket.events.length,
      nativeDetails,
      status,
      reasons: [...reasonSet],
      indexName: bucket.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
      severityTier,
    });
  }

  const statusRank: Record<ProtocolStatus, number> = {
    attention: 0,
    unknown: 1,
    not_covered: 2,
    ok: 3,
    none_observed: 4,
  };
  rows.sort(
    (a, b) =>
      statusRank[a.status] - statusRank[b.status] ||
      a.severityTier - b.severityTier ||
      a.device.localeCompare(b.device) ||
      a.peerLabel.localeCompare(b.peerLabel),
  );

  // 4 single-metric KPIs with units & sparklines (missing scale never 0)
  const nveRows = rows.filter((r) => r.recordKind === "nve_peer");
  const nveDownCount = nveRows.filter((r) => r.nveState === "down").length;
  const vniRows = rows.filter((r) => Boolean(r.vni && r.vrf));
  const mismatchCount = mismatchedVnis.size;

  const routeRows = rows.filter((r) => r.routeCount !== undefined);
  const peakRoutes = routeRows.length
    ? Math.max(...routeRows.map((r) => r.routeCount!))
    : undefined;
  const surgeRowsCount = rows.filter((r) => r.routeScaleSurge).length;

  const holdRows = rows.filter((r) => r.holdTimeSec !== undefined);
  const holdAnomalyCount = holdRows.filter((r) => r.holdTimeAnomaly).length;

  const sparkSource = trendEvents.length
    ? trendEvents
    : events.map((e) => e.event);
  const nveSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) =>
      e.nveState !== undefined ? (e.nveState === "down" ? 1 : 0) : undefined,
  );
  const routeSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) => e.routeCount,
  );
  const holdSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) => e.holdTimeSec,
  );

  const capPrefix = capped ? "≥ " : "";
  const capHintSuffix = capped ? " (lower bound; sample capped)" : "";
  const trendHintSuffix = trendCapped
    ? " (sparkline trend truncated at 256 rows)"
    : "";

  const kpis: ProtocolKpi[] = [
    {
      id: "nve-peers-down",
      label: "NVE peers down",
      value: nveRows.length
        ? `${capPrefix}${formatCount(nveDownCount)}`
        : "Not covered",
      ...(nveRows.length
        ? { unit: nveDownCount === 1 ? "peer" : "peers" }
        : {}),
      status: !nveRows.length
        ? "not_covered"
        : nveDownCount > 0
          ? "attention"
          : "ok",
      hint: `VXLAN NVE tunnel peers reporting down or inactive state${capHintSuffix}${nveSpark.length ? trendHintSuffix : ""}`,
      ...(nveSpark.length ? { sparkline: nveSpark } : {}),
    },
    {
      id: "vni-vrf-mismatches",
      label: "VNI-VRF mismatches",
      value: vniRows.length
        ? `${capPrefix}${formatCount(mismatchCount)}`
        : "Not covered",
      ...(vniRows.length ? { unit: mismatchCount === 1 ? "VNI" : "VNIs" } : {}),
      status: !vniRows.length
        ? "not_covered"
        : mismatchCount > 0
          ? "attention"
          : "ok",
      hint: `VNIs mapped to conflicting VRFs across fabric VTEPs${capHintSuffix}`,
    },
    {
      id: "evpn-route-scale",
      label: "Peak EVPN routes",
      value:
        peakRoutes !== undefined
          ? `${capPrefix}${formatCount(peakRoutes)}`
          : "Not covered",
      ...(peakRoutes !== undefined ? { unit: "routes" } : {}),
      status:
        peakRoutes === undefined
          ? "not_covered"
          : surgeRowsCount > 0
            ? "attention"
            : "ok",
      hint: `Peak BGP EVPN prefix count (warn at ${formatCount(thresholds.routeScaleWarnCount)} routes)${capHintSuffix}${routeSpark.length ? trendHintSuffix : ""}`,
      ...(routeSpark.length ? { sparkline: routeSpark } : {}),
    },
    {
      id: "hold-time-anomalies",
      label: "Hold-time anomalies",
      value: holdRows.length
        ? `${capPrefix}${formatCount(holdAnomalyCount)}`
        : "Not covered",
      ...(holdRows.length
        ? { unit: holdAnomalyCount === 1 ? "peer" : "peers" }
        : {}),
      status: !holdRows.length
        ? "not_covered"
        : holdAnomalyCount > 0
          ? "attention"
          : "ok",
      hint: `BGP EVPN peers with hold time 0s, < ${thresholds.holdTimeMinSec}s, or > ${thresholds.holdTimeMaxSec}s${capHintSuffix}${holdSpark.length ? trendHintSuffix : ""}`,
      ...(holdSpark.length ? { sparkline: holdSpark } : {}),
    },
  ];

  // Matrix: VTEP × VNI/Peer
  const rowOrder = new Map<string, { attention: boolean; rank: number }>();
  const colSet = new Set<string>();
  const colForRow = (r: EvpnOverlayRow): string =>
    r.recordKind === "nve_peer"
      ? r.vni
        ? `VNI ${r.vni}`
        : (r.nvePeer ?? r.peerLabel)
      : `BGP ${r.bgpPeer ?? r.peerLabel}`;

  for (const r of rows) {
    const prev = rowOrder.get(r.device) ?? { attention: false, rank: 4 };
    prev.attention = prev.attention || r.attention;
    prev.rank = Math.min(prev.rank, statusRank[r.status]);
    rowOrder.set(r.device, prev);
    colSet.add(colForRow(r));
  }
  const matrixRows = [...rowOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        a[1].rank - b[1].rank ||
        a[0].localeCompare(b[0]),
    )
    .map(([device]) => device);
  const matrixCols = [...colSet].sort((a, b) => a.localeCompare(b));

  const cellBuckets = new Map<string, EvpnOverlayRow[]>();
  for (const r of rows) {
    const col = colForRow(r);
    const key = `${r.device}\0${col}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }
  const matrixCells: ProtocolMatrixCell[] = [];
  for (const [key, groupRows] of cellBuckets.entries()) {
    const [, col] = key.split("\0");
    const lead = groupRows[0];
    const cellStatus: ProtocolStatus = groupRows.some(
      (r) => r.status === "attention",
    )
      ? "attention"
      : groupRows.some((r) => r.status === "unknown")
        ? "unknown"
        : groupRows.some((r) => r.status === "ok")
          ? "ok"
          : "not_covered";
    const cellValue =
      lead.nveState === "down"
        ? "NVE down"
        : lead.vniVrfMismatch
          ? `${lead.vrf ?? "VRF"} mismatch`
          : lead.bgpState === "down"
            ? "BGP down"
            : lead.routeScaleSurge && lead.routeCount !== undefined
              ? `${formatCount(lead.routeCount)} rts`
              : lead.holdTimeAnomaly && lead.holdTimeSec !== undefined
                ? `Hold ${lead.holdTimeSec}s`
                : cellStatus === "unknown"
                  ? "Unknown"
                  : lead.vrf
                    ? lead.vrf
                    : lead.routeCount !== undefined
                      ? `${formatCount(lead.routeCount)} rts`
                      : cellStatus === "not_covered"
                        ? "Not covered"
                        : "OK";
    matrixCells.push({
      row: lead.device,
      col,
      status: cellStatus,
      value: cellValue,
      detail: lead.reasons[0] ?? `${lead.sourceLabel}: ${col}`,
      itemId: lead.id,
    });
  }

  // AdjacencyOverlay graph (VTEPs <-> NVE / BGP EVPN peers)
  const devStatus = new Map<string, ProtocolStatus>();
  const peerStatus = new Map<string, ProtocolStatus>();
  for (const row of rows) {
    const curDev = devStatus.get(row.device);
    if (!curDev || statusRank[row.status] < statusRank[curDev]) {
      devStatus.set(row.device, row.status);
    }
    const curPeer = peerStatus.get(row.peerLabel);
    if (!curPeer || statusRank[row.status] < statusRank[curPeer]) {
      peerStatus.set(row.peerLabel, row.status);
    }
  }
  const adjacencyNodes: ProtocolAdjacencyNode[] = [
    ...[...devStatus.entries()].map(([dev, status]) => ({
      id: `dev:${dev}`,
      label: dev,
      role: "device",
      status,
    })),
    ...[...peerStatus.entries()].map(([peer, status]) => ({
      id: `peer:${peer}`,
      label: peer,
      role: "peer",
      status,
    })),
  ];
  const adjacencyEdges: ProtocolAdjacencyEdge[] = rows.map((row) => ({
    id: row.id,
    from: `dev:${row.device}`,
    to: `peer:${row.peerLabel}`,
    label:
      row.recordKind === "nve_peer"
        ? `NVE${row.vni ? ` VNI ${row.vni}` : ""}${row.vrf ? ` (${row.vrf})` : ""}`
        : `BGP EVPN${row.routeCount !== undefined ? ` · ${formatCount(row.routeCount)} rts` : ""}`,
    status: row.status,
    detail: row.reasons[0] ?? row.peerLabel,
  }));

  // SwimlaneTimeline
  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event }, idx) => {
      let kind: ProtocolTimelineEvent["kind"];
      let label: string;
      let fallbackDetail: string | undefined;

      if (event.flagged) {
        kind = "attention";
        label = event.reasons[0] ?? `${event.sourceLabel} alert`;
      } else if (event.recordKind === "nve_peer") {
        if (event.nveState === "up") {
          kind = "ok";
          label = `NVE up${event.vni ? ` · VNI ${event.vni}` : ""}`;
        } else if (event.nveState === "unknown") {
          kind = "neutral";
          label = `NVE state unknown${event.vni ? ` · VNI ${event.vni}` : ""}`;
          fallbackDetail = "NVE peer state code is unrecognized.";
        } else {
          kind = "neutral";
          label = `NVE state not covered${event.vni ? ` · VNI ${event.vni}` : ""}`;
          fallbackDetail = "NVE peer state metric was not collected.";
        }
      } else if (event.bgpState === "established") {
        kind = "ok";
        label =
          event.routeCount !== undefined
            ? `${formatCount(event.routeCount)} EVPN routes`
            : "BGP EVPN established";
      } else if (event.bgpState === "unknown") {
        kind = "neutral";
        label =
          event.routeCount !== undefined
            ? `BGP EVPN state unknown · ${formatCount(event.routeCount)} routes`
            : "BGP EVPN state unknown";
        fallbackDetail =
          "BGP EVPN session state code is unrecognized or unmapped.";
      } else {
        kind = "neutral";
        label =
          event.routeCount !== undefined
            ? `${formatCount(event.routeCount)} EVPN routes (state not covered)`
            : "BGP EVPN state not covered";
        fallbackDetail = "BGP EVPN session state metric was not collected.";
      }

      return {
        id: `${makeEvpnOverlayRowId(
          event.sourceKind,
          event.device,
          event.recordKind === "nve_peer"
            ? `nve__${event.nve ?? "nve"}__${event.nvePeer ?? "peer"}__${event.vni ?? "all"}`
            : `bgp__${event.bgpPeer ?? "peer"}__${event.vrf ?? "default"}`,
        )}\u001f${idx}`,
        lane: `${event.device} · ${event.nvePeer ?? event.bgpPeer ?? event.vni ?? "EVPN"}`,
        timestamp: event.timestamp,
        kind,
        label,
        detail: event.reasons.join("; ") || fallbackDetail,
      };
    });

  // Single-sentence plain-language verdict
  const flaggedRows = rows.filter((r) => r.status === "attention");
  const unknownRows = rows.filter((r) => r.status === "unknown");
  const okRows = rows.filter((r) => r.status === "ok");
  const notCoveredRows = rows.filter((r) => r.status === "not_covered");

  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (flaggedRows.length > 0) {
    const lead = flaggedRows[0];
    verdict = `${flaggedRows.length} of ${rows.length} EVPN overlay ${rows.length === 1 ? "entity needs" : "entities need"} attention: ${lead.reasons[0] ?? `${lead.device} ${lead.peerLabel}`}`;
    if (!verdict.endsWith(".")) verdict += ".";
    verdictStatus = "attention";
  } else if (unknownRows.length > 0) {
    verdict = `${unknownRows.length} of ${rows.length} EVPN overlay ${rows.length === 1 ? "entity has" : "entities have"} unrecognized state codes.`;
    verdictStatus = "unknown";
  } else if (
    bgpFilteredOutByNveFilter &&
    okRows.length > 0 &&
    notCoveredRows.length === 0
  ) {
    verdict = `Filtered NVE peers are healthy (${okRows.length}), but BGP EVPN neighbor metrics do not carry VNI/NVE dimensions and are not covered.`;
    verdictStatus = "not_covered";
  } else if (okRows.length > 0 && notCoveredRows.length === 0) {
    verdict = `All ${okRows.length} EVPN overlay peers and VNI bindings are healthy.`;
    verdictStatus = "ok";
  } else if (okRows.length > 0) {
    verdict = `${okRows.length} EVPN overlay ${okRows.length === 1 ? "entity is" : "entities are"} healthy; ${notCoveredRows.length} lack full metric coverage.`;
    verdictStatus = "attention";
  } else {
    verdict = `${rows.length} EVPN overlay ${rows.length === 1 ? "entry" : "entries"} observed without state or scale coverage.`;
    verdictStatus = "not_covered";
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : bgpFilteredOutByNveFilter && flaggedRows.length === 0
      ? "not_covered"
      : unknownRows.length > 0 &&
          flaggedRows.length === 0 &&
          okRows.length === 0
        ? "unknown"
        : okRows.length === 0 && flaggedRows.length === 0
          ? "not_covered"
          : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    okRows.length === 0 && flaggedRows.length === 0 && !anyPartial
      ? "Not covered"
      : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more metrics indexes denied access (${blockedDetail ?? "access denied"}); EVPN overlay visibility is incomplete.`
    : anyUnavailable
      ? `One or more metrics queries failed (${unavailableDetail ?? "search unavailable"}); EVPN overlay visibility is incomplete.`
      : "Sample capped at 256 rows — narrow the UTC window or filter.";

  return {
    verdict,
    verdictStatus,
    coverageStatus,
    coverageLabel,
    kpis,
    rows,
    matrixRows,
    matrixCols,
    matrixCells,
    adjacencyNodes,
    adjacencyEdges,
    timelineEvents,
    outcomes,
    capped,
    ...(trendCapped ? { trendCapped: true } : {}),
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateEvpnOverlayOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

/**
 * Executes the bounded dual-shape `| mstats` investigation for `evpn_overlay`.
 * Supports `yang_grpc`, `openconfig_evpn`, or `auto` (both isolated).
 */
export async function investigateEvpnOverlay(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateEvpnOverlayOptions = {},
): Promise<EvpnOverlayInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "evpn_overlay",
    request.scope,
    request.earliest,
    request.latest,
    request.windowMode,
  );
  if (!scoped.length) {
    return {
      verdict: "No active source profile covers this scope.",
      verdictStatus: "not_covered",
      coverageStatus: "not_covered",
      coverageLabel: "Not covered",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      adjacencyNodes: [],
      adjacencyEdges: [],
      timelineEvents: [],
      outcomes: [],
      capped: false,
      bannerState: "unavailable",
      bannerReason: `No evpn_overlay profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedEvpnOverlayEvent;
      indexName: string;
    }[] = [];
    const trendCollected: NormalizedEvpnOverlayEvent[] = [];
    let capped = false;
    let trendCapped = false;
    const primaryThresholds = resolveEvpnOverlayThresholds(scoped[0]);

    const hasNveOnlyFilter = Boolean(
      request.filter?.vni?.trim() || request.filter?.iface?.trim(),
    );

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveEvpnOverlayThresholds(profile);
      const kinds = resolveEvpnSourcesForProfile(thresholds);

      const tasks: Promise<void>[] = [];

      for (const kind of kinds) {
        tasks.push(
          (async () => {
            signal.throwIfAborted();
            interface SummaryCallItem {
              vendor?: "iosxe" | "nxos";
              promise: ReturnType<typeof runBoundedMetricsSummary>;
            }
            const summaryItems: SummaryCallItem[] = [];
            if (kind === "yang_grpc") {
              summaryItems.push({
                vendor: "iosxe",
                promise: runBoundedMetricsSummary(client, {
                  ...buildEvpnNveSummaryOptions({
                    profile,
                    sourceKind: "yang_grpc",
                    vendor: "iosxe",
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    filter: request.filter,
                    maxRows: 256,
                  }),
                  signal,
                  keySuffix: "yang_iosxe_nve",
                }),
              });
              if (!hasNveOnlyFilter) {
                summaryItems.push({
                  vendor: "iosxe",
                  promise: runBoundedMetricsSummary(client, {
                    ...buildEvpnBgpSummaryOptions({
                      profile,
                      sourceKind: "yang_grpc",
                      vendor: "iosxe",
                      earliest: profileRequest.earliest,
                      latest: profileRequest.latest,
                      filter: request.filter,
                      maxRows: 256,
                    }),
                    signal,
                    keySuffix: "yang_iosxe_bgp",
                  }),
                });
              }
              summaryItems.push({
                vendor: "nxos",
                promise: runBoundedMetricsSummary(client, {
                  ...buildEvpnNveSummaryOptions({
                    profile,
                    sourceKind: "yang_grpc",
                    vendor: "nxos",
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    filter: request.filter,
                    maxRows: 256,
                  }),
                  signal,
                  keySuffix: "yang_nxos_nve",
                }),
              });
              if (!hasNveOnlyFilter) {
                summaryItems.push({
                  vendor: "nxos",
                  promise: runBoundedMetricsSummary(client, {
                    ...buildEvpnBgpSummaryOptions({
                      profile,
                      sourceKind: "yang_grpc",
                      vendor: "nxos",
                      earliest: profileRequest.earliest,
                      latest: profileRequest.latest,
                      filter: request.filter,
                      maxRows: 256,
                    }),
                    signal,
                    keySuffix: "yang_nxos_bgp",
                  }),
                });
              }
            } else {
              summaryItems.push({
                promise: runBoundedMetricsSummary(client, {
                  ...buildEvpnNveSummaryOptions({
                    profile,
                    sourceKind: "openconfig_evpn",
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    filter: request.filter,
                    maxRows: 256,
                  }),
                  signal,
                  keySuffix: "oc_evpn_nve",
                }),
              });
              if (!hasNveOnlyFilter) {
                summaryItems.push({
                  promise: runBoundedMetricsSummary(client, {
                    ...buildEvpnBgpSummaryOptions({
                      profile,
                      sourceKind: "openconfig_evpn",
                      earliest: profileRequest.earliest,
                      latest: profileRequest.latest,
                      filter: request.filter,
                      maxRows: 256,
                    }),
                    signal,
                    keySuffix: "oc_evpn_bgp",
                  }),
                });
              }
            }

            const results = await Promise.all(
              summaryItems.map((item) => item.promise),
            );
            outcomes.push(results[0].outcome);
            for (let i = 1; i < results.length; i += 1) {
              const r = results[i];
              if (
                r.outcome.state === "blocked" ||
                r.outcome.state === "unavailable" ||
                r.rows.length > 0
              ) {
                outcomes.push(r.outcome);
              }
            }
            if (results.some((r) => r.capped)) capped = true;

            const kindEvents: NormalizedEvpnOverlayEvent[] = [];
            for (let i = 0; i < results.length; i += 1) {
              const res = results[i];
              const vendorHint = summaryItems[i].vendor;
              for (const row of res.rows) {
                const norm = normalizeEvpnOverlayRow(
                  row,
                  kind,
                  thresholds,
                  vendorHint,
                );
                if (norm) {
                  kindEvents.push(norm);
                  collected.push({ event: norm, indexName: profile.index });
                }
              }
            }

            if (!hasNveOnlyFilter && kindEvents.length > 0) {
              signal.throwIfAborted();
              if (kind === "yang_grpc") {
                const iosxeHosts = Array.from(
                  new Set(
                    kindEvents
                      .filter((e) => e.vendor !== "nxos")
                      .map((e) => e.device)
                      .filter(Boolean),
                  ),
                ).slice(0, MAX_TREND_ENTITIES);
                const nxosHosts = Array.from(
                  new Set(
                    kindEvents
                      .filter((e) => e.vendor === "nxos")
                      .map((e) => e.device)
                      .filter(Boolean),
                  ),
                ).slice(0, MAX_TREND_ENTITIES);
                const trendCalls: {
                  vendor: "iosxe" | "nxos";
                  promise: ReturnType<typeof runBoundedMetricsTrend>;
                }[] = [];
                if (iosxeHosts.length > 0) {
                  trendCalls.push({
                    vendor: "iosxe",
                    promise: runBoundedMetricsTrend(client, {
                      ...buildEvpnTrendOptions({
                        profile,
                        sourceKind: kind,
                        vendor: "iosxe",
                        entityValues: iosxeHosts,
                        filter: request.filter,
                        earliest: profileRequest.earliest,
                        latest: profileRequest.latest,
                        maxRows: 256,
                      }),
                      signal,
                      keySuffix: `${kind}_iosxe_trend`,
                    }),
                  });
                }
                if (nxosHosts.length > 0) {
                  trendCalls.push({
                    vendor: "nxos",
                    promise: runBoundedMetricsTrend(client, {
                      ...buildEvpnTrendOptions({
                        profile,
                        sourceKind: kind,
                        vendor: "nxos",
                        entityValues: nxosHosts,
                        filter: request.filter,
                        earliest: profileRequest.earliest,
                        latest: profileRequest.latest,
                        maxRows: 256,
                      }),
                      signal,
                      keySuffix: `${kind}_nxos_trend`,
                    }),
                  });
                }
                const trendResults = await Promise.all(
                  trendCalls.map((t) => t.promise),
                );
                for (let i = 0; i < trendResults.length; i += 1) {
                  const trendRes = trendResults[i];
                  const tVendor = trendCalls[i].vendor;
                  if (
                    trendRes.outcome.state === "blocked" ||
                    trendRes.outcome.state === "unavailable"
                  ) {
                    outcomes.push(trendRes.outcome);
                  }
                  if (trendRes.capped) trendCapped = true;
                  for (const row of trendRes.rows) {
                    const norm = normalizeEvpnOverlayRow(
                      row,
                      kind,
                      thresholds,
                      tVendor,
                    );
                    if (norm) trendCollected.push(norm);
                  }
                }
              } else {
                const topHosts = Array.from(
                  new Set(kindEvents.map((e) => e.device).filter(Boolean)),
                ).slice(0, MAX_TREND_ENTITIES);
                if (topHosts.length > 0) {
                  const trendRes = await runBoundedMetricsTrend(client, {
                    ...buildEvpnTrendOptions({
                      profile,
                      sourceKind: kind,
                      entityValues: topHosts,
                      filter: request.filter,
                      earliest: profileRequest.earliest,
                      latest: profileRequest.latest,
                      maxRows: 256,
                    }),
                    signal,
                    keySuffix: `${kind}_trend`,
                  });
                  if (
                    trendRes.outcome.state === "blocked" ||
                    trendRes.outcome.state === "unavailable"
                  ) {
                    outcomes.push(trendRes.outcome);
                  }
                  if (trendRes.capped) trendCapped = true;
                  for (const row of trendRes.rows) {
                    const norm = normalizeEvpnOverlayRow(row, kind, thresholds);
                    if (norm) trendCollected.push(norm);
                  }
                }
              }
            }
          })(),
        );
      }

      await Promise.all(tasks);
    }

    return buildEvpnOverlayAnalysis({
      events: collected,
      ...(trendCollected.length ? { trendEvents: trendCollected } : {}),
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      trendCapped,
      ...(hasNveOnlyFilter ? { bgpFilteredOutByNveFilter: true } : {}),
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    evpn_overlay: validateEvpnOverlayExtra,
  };

  try {
    return await withProtocolConfigRecheck(
      configuration.fingerprint,
      validators,
      runProfiles,
      signal,
    );
  } catch (error) {
    if (error instanceof ProtocolConfigurationChangedError) {
      return {
        verdict: error.message,
        verdictStatus: "attention",
        coverageStatus: "unknown",
        coverageLabel: "Stale config",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        adjacencyNodes: [],
        adjacencyEdges: [],
        timelineEvents: [],
        outcomes: [],
        capped: false,
        bannerState: "stale_config",
        bannerReason: error.message,
        checkedAt: Math.floor(Date.now() / 1000),
      };
    }
    throw error;
  }
}

/**
 * Hub "Check all" summary runner for `evpn_overlay`.
 */
export async function summarizeEvpnOverlay(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateEvpnOverlayOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateEvpnOverlay(
    client,
    request,
    configuration,
    signal,
    options,
  );
  const degraded =
    result.capped ||
    result.outcomes.some(
      (o) =>
        o.state === "blocked" ||
        o.state === "unavailable" ||
        o.state === "partial",
    );
  const status: ProtocolStatus =
    degraded && result.verdictStatus === "ok"
      ? "attention"
      : degraded && result.verdictStatus === "none_observed"
        ? "unknown"
        : result.verdictStatus;
  return {
    lens: "evpn_overlay",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
