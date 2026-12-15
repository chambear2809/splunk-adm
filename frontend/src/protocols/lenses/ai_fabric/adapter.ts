import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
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
  buildAllowedFieldsClause,
  isFieldAllowedForLens,
} from "../../shared/fields";
import { formatCount } from "../../shared/format";
import {
  catalogEntryById,
  collectExtraMetricValues,
  extraMetricCatalogForLens,
  type ProtocolExtraMetricValue,
} from "../../shared/metricCatalog";
import {
  METRIC_NAME_RE,
  buildBoundedMstatsSummarySpl,
  runBoundedMetricsSummary,
  type BoundedMetricsSummaryOptions,
  type MetricFilterCondition,
  type MetricSeriesSpec,
} from "../../shared/metricsRunner";
import {
  ProtocolConfigurationChangedError,
  qualifyVerdictForDegradedSources,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
} from "../../shared/runner";
import {
  AI_FABRIC_GNMI_SCHEMA_QUALIFIED,
  AI_FABRIC_RDMA_SCHEMA_QUALIFIED,
  AI_FABRIC_UFM_SCHEMA_QUALIFIED,
  AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED,
  DEFAULT_AI_FABRIC_THRESHOLDS,
  validateAiFabricExtra,
  type AiFabricExtraConfig,
  type AiFabricSourceKind,
  type ResolvedAiFabricThresholds,
} from "./validate";

export {
  AI_FABRIC_GNMI_SCHEMA_QUALIFIED,
  AI_FABRIC_RDMA_SCHEMA_QUALIFIED,
  AI_FABRIC_UFM_SCHEMA_QUALIFIED,
  AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED,
  DEFAULT_AI_FABRIC_THRESHOLDS,
  validateAiFabricExtra,
  type AiFabricExtraConfig,
  type AiFabricSourceKind,
  type ResolvedAiFabricThresholds,
};

export type AiFabricConcreteKind = Exclude<AiFabricSourceKind, "auto">;

export const SOURCE_KIND_LABELS: Record<AiFabricConcreteKind, string> = {
  cisco_ai_fabric: "Cisco AI POD / Hyperfabric",
  gpu_nic_rdma: "GPU NIC RDMA (Unqualified)",
  nvidia_ufm: "NVIDIA UFM / InfiniBand (Unqualified)",
  sonic_gnmi: "SONiC OpenConfig gNMI (Unqualified)",
  third_party_ai: "3rd-party AI fabric (Unqualified)",
};

export const AI_FABRIC_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "sourceKind",
  "device",
  "switch",
  "node",
  "fabric",
  "fabricName",
  "cluster",
  "rail",
  "plane",
  "port",
  "interface",
  "queue",
  "subsystem",
  "rdma_retransmits",
  "out_of_sequence",
  "packet_seq_err",
  "local_ack_timeout_err",
  "rnr_nak_retry_err",
  "np_cnp_sent",
  "np_ecn_marked",
  "rp_cnp_handled",
  "pfc_watchdog",
  "pfc_count",
  "ecn_count",
  "fec_uncorrected",
  "fec_corrected",
  "pre_fec_ber",
  "link_speed",
  "link_downshifts",
  "rail_skew_pct",
  "xmit_wait",
  "symbol_errors",
  "vl15_dropped",
  "link_downed",
  "rcv_errors",
  "queue_drops",
  "transmit_pkts",
  "metric_name",
  "metric_value",
  "status",
  "severity",
  "signature",
  "mnemonic",
  "category",
  "descr",
  "syslog_msg",
] as const;

export const GPU_NIC_RDMA_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "rdma_out_of_sequence_total",
    agg: "max",
    alias: "out_of_sequence",
  },
  { metric: "rdma_packet_seq_err_total", agg: "max", alias: "packet_seq_err" },
  {
    metric: "rdma_local_ack_timeout_err_total",
    agg: "max",
    alias: "local_ack_timeout_err",
  },
  {
    metric: "rdma_rnr_nak_retry_err_total",
    agg: "max",
    alias: "rnr_nak_retry_err",
  },
  { metric: "rdma_np_cnp_sent_total", agg: "max", alias: "np_cnp_sent" },
  {
    metric: "rdma_np_ecn_marked_roce_packets_total",
    agg: "max",
    alias: "np_ecn_marked",
  },
  {
    metric: "rdma_rp_cnp_handled_total",
    agg: "max",
    alias: "rp_cnp_handled",
  },
];

export const NVIDIA_UFM_METRICS: readonly MetricSeriesSpec[] = [
  { metric: "PortXmitWaitExtended", agg: "max", alias: "xmit_wait" },
  {
    metric: "SymbolErrorCounterExtended",
    agg: "max",
    alias: "symbol_errors",
  },
  { metric: "VL15DroppedExtended", agg: "max", alias: "vl15_dropped" },
  { metric: "LinkDownedCounterExtended", agg: "max", alias: "link_downed" },
  { metric: "PortRcvErrorsExtended", agg: "max", alias: "rcv_errors" },
];

export const OPENCONFIG_AI_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "openconfig.qos.interfaces.queue.dropped-pkts",
    agg: "max",
    alias: "queue_drops",
  },
  {
    metric: "openconfig.qos.interfaces.queue.transmit-pkts",
    agg: "max",
    alias: "transmit_pkts",
  },
  {
    metric: "openconfig.qos.interfaces.queue.ecn-marked-pkts",
    agg: "max",
    alias: "ecn_count",
  },
  {
    metric: "openconfig.interfaces.ethernet.fec.uncorrected-words",
    agg: "max",
    alias: "fec_uncorrected",
  },
  {
    metric: "openconfig.interfaces.ethernet.fec.corrected-words",
    agg: "max",
    alias: "fec_corrected",
  },
  {
    metric: "openconfig.interfaces.interface.speed",
    agg: "latest",
    alias: "link_speed",
  },
];

export const YANG_GRPC_AI_METRICS: readonly MetricSeriesSpec[] = [
  {
    metric: "Cisco-NX-OS-device.System.qos-items.pfcwd-items.watchdogCount",
    agg: "max",
    alias: "pfc_watchdog",
  },
  {
    metric: "Cisco-NX-OS-device.System.intf-items.phys-items.fecUncorrected",
    agg: "max",
    alias: "fec_uncorrected",
  },
  {
    metric: "Cisco-NX-OS-device.System.qos-items.queuing-items.ecnMarked",
    agg: "max",
    alias: "ecn_count",
  },
];

export const AI_FABRIC_RDMA_DIMENSIONS = ["host", "device", "port"] as const;
export const AI_FABRIC_UFM_DIMENSIONS = ["host", "device", "port"] as const;
export const AI_FABRIC_GNMI_DIMENSIONS = [
  "host",
  "device",
  "interface",
  "queue",
] as const;

const UNQUALIFIED_DETAIL: Record<
  Exclude<AiFabricConcreteKind, "cisco_ai_fabric">,
  string
> = {
  gpu_nic_rdma:
    "GPU NIC RDMA Prometheus metrics are unqualified until live readback — RDMA telemetry is not covered.",
  nvidia_ufm:
    "NVIDIA UFM / InfiniBand Prometheus metrics are unqualified until live readback — InfiniBand telemetry is not covered.",
  sonic_gnmi:
    "SONiC OpenConfig gNMI QoS/FEC metrics are unqualified until live readback — SONiC telemetry is not covered.",
  third_party_ai:
    "Third-party OpenConfig gNMI AI-fabric metrics are unqualified until live readback — vendor telemetry is not covered.",
};

function isUnqualifiedKind(kind: AiFabricConcreteKind): boolean {
  if (kind === "gpu_nic_rdma") return !AI_FABRIC_RDMA_SCHEMA_QUALIFIED;
  if (kind === "nvidia_ufm") return !AI_FABRIC_UFM_SCHEMA_QUALIFIED;
  if (kind === "sonic_gnmi" || kind === "third_party_ai")
    return !AI_FABRIC_GNMI_SCHEMA_QUALIFIED;
  return false;
}

export function isMstatsOnlyAiFabricSourceKind(sourceKind: unknown): boolean {
  return (
    sourceKind === "gpu_nic_rdma" ||
    sourceKind === "nvidia_ufm" ||
    sourceKind === "sonic_gnmi" ||
    sourceKind === "third_party_ai"
  );
}

function collectMetricFilterFields(condition: MetricFilterCondition): string[] {
  if ("any" in condition) {
    return condition.any.flatMap(collectMetricFilterFields);
  }
  if ("all" in condition) {
    return condition.all.flatMap(collectMetricFilterFields);
  }
  return [condition.field];
}

export function assertAiFabricMetricsPreDispatch(
  metrics: readonly MetricSeriesSpec[],
  dimensions: readonly string[],
  filters?: readonly MetricFilterCondition[],
): void {
  for (const spec of metrics) {
    if (!METRIC_NAME_RE.test(spec.metric)) {
      throw new Error(
        `Invalid ai_fabric metric name "${spec.metric}"; must match METRIC_NAME_RE without wildcards.`,
      );
    }
    if (!isFieldAllowedForLens("ai_fabric", spec.alias)) {
      throw new Error(
        `Metric alias "${spec.alias}" is not allowlisted for protocol lens "ai_fabric".`,
      );
    }
  }
  for (const dim of dimensions) {
    if (!isFieldAllowedForLens("ai_fabric", dim)) {
      throw new Error(
        `Metrics dimension "${dim}" is not allowlisted for protocol lens "ai_fabric".`,
      );
    }
  }
  for (const field of (filters ?? []).flatMap(collectMetricFilterFields)) {
    if (!isFieldAllowedForLens("ai_fabric", field)) {
      throw new Error(
        `Metrics filter field "${field}" is not allowlisted for protocol lens "ai_fabric".`,
      );
    }
  }
}

function parseIntOrDefault(
  val: unknown,
  min: number,
  max: number,
  fallback: number,
): number {
  return typeof val === "number" &&
    Number.isInteger(val) &&
    val >= min &&
    val <= max
    ? val
    : fallback;
}

export function resolveAiFabricThresholds(
  profile?: BaseProtocolProfile,
): ResolvedAiFabricThresholds {
  const extra = profile?.extra as AiFabricExtraConfig | undefined;
  const sourceKind: AiFabricSourceKind =
    extra?.sourceKind === "cisco_ai_fabric" ||
    extra?.sourceKind === "gpu_nic_rdma" ||
    extra?.sourceKind === "nvidia_ufm" ||
    extra?.sourceKind === "sonic_gnmi" ||
    extra?.sourceKind === "third_party_ai" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_AI_FABRIC_THRESHOLDS.sourceKind;
  return {
    sourceKind,
    ...(typeof extra?.sourcetype === "string" && extra.sourcetype.trim()
      ? { sourcetype: extra.sourcetype.trim() }
      : {}),
    rdmaRetransmitWarnCount: parseIntOrDefault(
      extra?.rdmaRetransmitWarnCount,
      1,
      1_000_000,
      DEFAULT_AI_FABRIC_THRESHOLDS.rdmaRetransmitWarnCount,
    ),
    pfcWatchdogWarnCount: parseIntOrDefault(
      extra?.pfcWatchdogWarnCount,
      1,
      1_000_000,
      DEFAULT_AI_FABRIC_THRESHOLDS.pfcWatchdogWarnCount,
    ),
    fecUncorrectedWarnCount: parseIntOrDefault(
      extra?.fecUncorrectedWarnCount,
      1,
      1_000_000,
      DEFAULT_AI_FABRIC_THRESHOLDS.fecUncorrectedWarnCount,
    ),
    railSkewWarnPct: parseIntOrDefault(
      extra?.railSkewWarnPct,
      1,
      100,
      DEFAULT_AI_FABRIC_THRESHOLDS.railSkewWarnPct,
    ),
  };
}

export function resolveAiFabricSourcesForProfile(
  thresholds: ResolvedAiFabricThresholds,
): AiFabricConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  return ["cisco_ai_fabric"];
}

function buildDeviceAndIfacePredicates(
  filter: ProtocolFilter | undefined,
  deviceFields: readonly string[],
  ifaceFields: readonly string[],
): string[] {
  const out: string[] = [];
  if (filter?.device) {
    const dev = literal(filter.device, 128);
    if (deviceFields.length) {
      out.push(`(${deviceFields.map((f) => `${f}="${dev}"`).join(" OR ")})`);
    }
  }
  if (filter?.iface) {
    const iface = literal(filter.iface, 128);
    if (ifaceFields.length) {
      out.push(`(${ifaceFields.map((f) => `${f}="${iface}"`).join(" OR ")})`);
    }
  }
  return out;
}

export function buildAiFabricHyperfabricSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:dc:hyperfabric:performance" OR sourcetype="cisco:dc:hyperfabric:notification")`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      [
        "node_name",
        "nodeName",
        "fabric_name",
        "fabricName",
        "device_id",
        "vendor.hostname",
        "host",
      ],
      ["interface", "port", "vendor.interfaceName", "vendor.portId"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "ai_fabric",
    AI_FABRIC_PROJECTED_FIELDS,
  );
  const q =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="cisco_ai_fabric", ` +
    `fabric=coalesce(fabricName, fabric_name, fabric_id, fabric, "unknown"), ` +
    `device=coalesce(switch, node_name, nodeName, 'vendor.hostname', device_id, host), ` +
    `interface=coalesce(interface, 'vendor.interfaceName', 'vendor.portName', 'vendor.portId'), ` +
    `port=coalesce(port, 'vendor.portId', rail), ` +
    `rail=coalesce(rail, plane, 'vendor.rail'), ` +
    `subsystem=coalesce(subsystem, signature, type, "hyperfabric"), ` +
    `pfc_watchdog=coalesce(pfc_watchdog, 'vendor.pfcWatchdog', 'vendor.pfc_watchdog'), ` +
    `fec_uncorrected=coalesce(fec_uncorrected, 'vendor.fecUncorrected', 'vendor.uncorrectedFec'), ` +
    `link_speed=coalesce(link_speed, 'vendor.speed', 'vendor.linkSpeed'), ` +
    `descr=coalesce(descr, description, signature) ` +
    tableClause;
  assertNoForbiddenFieldsInSpl("ai_fabric", q);
  return q;
}

export function buildAiFabricSyslogSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog")`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(QOS OR PFCWD OR PFC_WATCHDOG OR "pfc watchdog" OR "uncorrected FEC" OR "FEC uncorrected")`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["host", "device", "switch", "node"],
      ["interface", "port"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "ai_fabric",
    AI_FABRIC_PROJECTED_FIELDS,
  );
  const q =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="cisco_ai_fabric", ` +
    `device=coalesce(device, switch, node, host), ` +
    `fabric=coalesce(fabric, fabricName, "syslog"), ` +
    `subsystem=coalesce(subsystem, mnemonics, mnemonic, category, "qos_syslog"), ` +
    `mnemonic=coalesce(mnemonic, mnemonics), ` +
    `pfc_watchdog=if(match(coalesce(mnemonics, mnemonic, syslog_msg, descr, ""), "(?i)PFC.?WATCHDOG|PFCWD"), 1, pfc_watchdog), ` +
    `fec_uncorrected=if(match(coalesce(syslog_msg, descr, ""), "(?i)uncorrected.?FEC|FEC.?uncorrect"), coalesce(fec_uncorrected, 1), fec_uncorrected), ` +
    `descr=coalesce(descr, syslog_msg) ` +
    tableClause;
  assertNoForbiddenFieldsInSpl("ai_fabric", q);
  return q;
}

function buildAiFabricMetricsFilters(
  filter: ProtocolFilter | undefined,
  sourceKind: AiFabricConcreteKind,
): MetricFilterCondition[] {
  const clauses: MetricFilterCondition[] = [];
  if (filter?.device) {
    clauses.push({
      any: [
        { field: "host", op: "=", values: [filter.device] },
        { field: "device", op: "=", values: [filter.device] },
      ],
    });
  }
  if (filter?.iface) {
    if (sourceKind === "gpu_nic_rdma" || sourceKind === "nvidia_ufm") {
      clauses.push({ field: "port", op: "=", values: [filter.iface] });
    } else {
      clauses.push({
        any: [
          { field: "interface", op: "=", values: [filter.iface] },
          { field: "port", op: "=", values: [filter.iface] },
        ],
      });
    }
  }
  return clauses;
}

export function buildAiFabricMetricsSummaryOptions(options: {
  profile: BaseProtocolProfile;
  sourceKind: AiFabricConcreteKind;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const metrics =
    options.sourceKind === "gpu_nic_rdma"
      ? GPU_NIC_RDMA_METRICS
      : options.sourceKind === "nvidia_ufm"
        ? NVIDIA_UFM_METRICS
        : options.sourceKind === "cisco_ai_fabric"
          ? YANG_GRPC_AI_METRICS
          : OPENCONFIG_AI_METRICS;
  const dimensions =
    options.sourceKind === "gpu_nic_rdma"
      ? [...AI_FABRIC_RDMA_DIMENSIONS]
      : options.sourceKind === "nvidia_ufm"
        ? [...AI_FABRIC_UFM_DIMENSIONS]
        : [...AI_FABRIC_GNMI_DIMENSIONS];
  const filters = buildAiFabricMetricsFilters(
    options.filter,
    options.sourceKind,
  );
  assertAiFabricMetricsPreDispatch(metrics, dimensions, filters);
  return {
    lens: "ai_fabric",
    profile: options.profile,
    metrics,
    dimensions,
    ...(filters.length ? { filters } : {}),
    rankBy:
      options.sourceKind === "gpu_nic_rdma"
        ? "out_of_sequence"
        : options.sourceKind === "nvidia_ufm"
          ? "xmit_wait"
          : "fec_uncorrected",
    rankOrder: "desc",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildAiFabricMetricsSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  sourceKind?: AiFabricConcreteKind;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "ai-fabric-metrics",
    source: "protocol_ai_fabric",
    lens: "ai_fabric",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "otel-ai-fabric",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildAiFabricMetricsSummaryOptions({
      profile,
      sourceKind: options.sourceKind ?? "gpu_nic_rdma",
      earliest: options.earliest,
      latest: options.latest,
      ...(options.filter ? { filter: options.filter } : {}),
      ...(options.maxRows !== undefined ? { maxRows: options.maxRows } : {}),
    }),
  );
}

export function makeAiFabricRowId(
  sourceKind: AiFabricConcreteKind,
  device: string,
  railOrPort: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const sanitized = `${sourceKind}__${cleanPart(device)}__${cleanPart(railOrPort)}`;
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `ai_${sanitized}`;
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

export interface NormalizedAiFabricEvent {
  sourceKind: AiFabricConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  timestamp: number;
  device: string;
  fabric: string;
  rail: string;
  interfaceOrPort?: string;
  subsystem: string;
  rdmaRetransmits?: number;
  outOfSequence?: number;
  packetSeqErr?: number;
  localAckTimeout?: number;
  rnrNak?: number;
  npCnpSent?: number;
  npEcnMarked?: number;
  pfcWatchdog?: number;
  fecUncorrected?: number;
  xmitWait?: number;
  vl15Dropped?: number;
  symbolErrors?: number;
  linkDowned?: number;
  queueDrops?: number;
  transmitPkts?: number;
  linkSpeed?: number;
  signalLabel: string;
  flagged: boolean;
  reasons: string[];
  nativeDetails: string[];
  extraMetrics?: ProtocolExtraMetricValue[];
}

function mergeExtraMetricValues(
  events: readonly {
    timestamp?: number;
    extraMetrics?: readonly ProtocolExtraMetricValue[];
  }[],
): ProtocolExtraMetricValue[] | undefined {
  const byId = new Map<
    string,
    { metric: ProtocolExtraMetricValue; latestTs: number }
  >();
  for (const event of events) {
    const ts = event.timestamp ?? 0;
    for (const extra of event.extraMetrics ?? []) {
      const prev = byId.get(extra.id);
      if (!prev) {
        byId.set(extra.id, { metric: { ...extra }, latestTs: ts });
        continue;
      }
      if (extra.value === undefined) continue;
      if (prev.metric.value === undefined) {
        byId.set(extra.id, {
          metric: { ...prev.metric, value: extra.value },
          latestTs: ts,
        });
        continue;
      }
      const entry = catalogEntryById("ai_fabric", extra.id);
      if (entry?.agg === "latest") {
        if (ts >= prev.latestTs) {
          byId.set(extra.id, {
            metric: { ...prev.metric, value: extra.value },
            latestTs: ts,
          });
        }
        continue;
      }
      const nextVal =
        entry?.agg === "max"
          ? Math.max(prev.metric.value, extra.value)
          : entry?.agg === "min"
            ? Math.min(prev.metric.value, extra.value)
            : prev.metric.value + extra.value;
      byId.set(extra.id, {
        metric: { ...prev.metric, value: nextVal },
        latestTs: Math.max(prev.latestTs, ts),
      });
    }
  }
  return byId.size
    ? [...byId.values()].map((entry) => entry.metric)
    : undefined;
}

function sumDefined(
  values: readonly (number | undefined)[],
): number | undefined {
  const present = values.filter((v): v is number => v !== undefined);
  if (!present.length) return undefined;
  return present.reduce((a, b) => a + b, 0);
}

export function normalizeAiFabricRow(
  row: ProtocolRow,
  sourceKind: AiFabricConcreteKind,
  thresholds: ResolvedAiFabricThresholds,
): NormalizedAiFabricEvent | undefined {
  const device =
    asString(row.device) ||
    asString(row.switch) ||
    asString(row.node) ||
    asString(row.host);
  if (!device) return undefined;
  const sourcetype = asString(row.sourcetype);
  const syslogFabric =
    sourceKind === "cisco_ai_fabric" &&
    (sourcetype === "cisco:ios" ||
      sourcetype.includes("syslog") ||
      sourcetype.includes("nexus9k"));
  const fabric =
    asString(row.fabric) ||
    asString(row.fabricName) ||
    asString(row.cluster) ||
    (syslogFabric ? "syslog" : SOURCE_KIND_LABELS[sourceKind]);
  const rail =
    asString(row.rail) ||
    asString(row.plane) ||
    asString(row.port) ||
    asString(row.interface) ||
    "default";
  const interfaceOrPort =
    asString(row.interface) || asString(row.port) || undefined;
  const subsystem =
    asString(row.subsystem) ||
    asString(row.queue) ||
    asString(row.mnemonic) ||
    sourceKind;
  const outOfSequence = asFiniteNumber(row.out_of_sequence);
  const packetSeqErr = asFiniteNumber(row.packet_seq_err);
  const localAckTimeout = asFiniteNumber(row.local_ack_timeout_err);
  const rnrNak = asFiniteNumber(row.rnr_nak_retry_err);
  const rdmaRetransmits =
    asFiniteNumber(row.rdma_retransmits) ??
    sumDefined([outOfSequence, packetSeqErr, localAckTimeout]);
  const npCnpSent = asFiniteNumber(row.np_cnp_sent);
  const npEcnMarked = asFiniteNumber(row.np_ecn_marked);
  const pfcWatchdog = asFiniteNumber(row.pfc_watchdog);
  const fecUncorrected = asFiniteNumber(row.fec_uncorrected);
  const xmitWait = asFiniteNumber(row.xmit_wait);
  const vl15Dropped = asFiniteNumber(row.vl15_dropped);
  const symbolErrors = asFiniteNumber(row.symbol_errors);
  const linkDowned = asFiniteNumber(row.link_downed);
  const queueDrops = asFiniteNumber(row.queue_drops);
  const transmitPkts = asFiniteNumber(row.transmit_pkts);
  const linkSpeed = asFiniteNumber(row.link_speed);
  const reasons: string[] = [];
  if (
    rdmaRetransmits !== undefined &&
    rdmaRetransmits >= thresholds.rdmaRetransmitWarnCount
  ) {
    reasons.push(
      `RDMA retransmits ${formatCount(rdmaRetransmits)} pkts (threshold ${thresholds.rdmaRetransmitWarnCount})`,
    );
  }
  if (
    pfcWatchdog !== undefined &&
    pfcWatchdog >= thresholds.pfcWatchdogWarnCount
  ) {
    reasons.push(
      `PFC watchdog ${formatCount(pfcWatchdog)} events (threshold ${thresholds.pfcWatchdogWarnCount})`,
    );
  }
  if (
    fecUncorrected !== undefined &&
    fecUncorrected >= thresholds.fecUncorrectedWarnCount
  ) {
    reasons.push(
      `Uncorrected FEC ${formatCount(fecUncorrected)} codewords (threshold ${thresholds.fecUncorrectedWarnCount})`,
    );
  }
  if (xmitWait !== undefined && xmitWait > 0) {
    reasons.push(`IB XmitWait ${formatCount(xmitWait)} ticks`);
  }
  if (vl15Dropped !== undefined && vl15Dropped > 0) {
    reasons.push(`IB VL15 drops ${formatCount(vl15Dropped)} pkts`);
  }
  if (linkDowned !== undefined && linkDowned > 0) {
    reasons.push(`IB link downed ${formatCount(linkDowned)}`);
  }
  const signalLabel =
    pfcWatchdog !== undefined && pfcWatchdog > 0
      ? "PFC watchdog"
      : rdmaRetransmits !== undefined && rdmaRetransmits > 0
        ? "RDMA retransmit"
        : fecUncorrected !== undefined && fecUncorrected > 0
          ? "Uncorrected FEC"
          : xmitWait !== undefined && xmitWait > 0
            ? "IB XmitWait"
            : rdmaRetransmits !== undefined
              ? "RDMA"
              : pfcWatchdog !== undefined
                ? "PFC watchdog"
                : fecUncorrected !== undefined
                  ? "FEC"
                  : xmitWait !== undefined
                    ? "InfiniBand"
                    : "Observed";
  const nativeDetails = [
    asString(row.mnemonic),
    asString(row.signature),
    asString(row.descr),
    asString(row.syslog_msg),
  ].filter(Boolean);
  return {
    sourceKind,
    sourceLabel: SOURCE_KIND_LABELS[sourceKind],
    unqualified: isUnqualifiedKind(sourceKind),
    timestamp: asEpochSeconds(row._time) ?? 0,
    device,
    fabric,
    rail,
    interfaceOrPort,
    subsystem,
    rdmaRetransmits,
    outOfSequence,
    packetSeqErr,
    localAckTimeout,
    rnrNak,
    npCnpSent,
    npEcnMarked,
    pfcWatchdog,
    fecUncorrected,
    xmitWait,
    vl15Dropped,
    symbolErrors,
    linkDowned,
    queueDrops,
    transmitPkts,
    linkSpeed,
    signalLabel,
    flagged: reasons.length > 0,
    reasons,
    nativeDetails,
  };
}

export interface AiFabricRow {
  id: string;
  attention: boolean;
  status: ProtocolStatus;
  sourceKind: AiFabricConcreteKind;
  sourceLabel: string;
  fabric: string;
  device: string;
  rail: string;
  interfaceOrPort?: string;
  subsystem: string;
  signalLabel: string;
  signalCount?: number;
  signalUnit?: string;
  rdmaRetransmits?: number;
  pfcWatchdog?: number;
  fecUncorrected?: number;
  xmitWait?: number;
  railSkewPct?: number;
  indexName: string;
  sourcetypes: readonly string[];
  firstSeen?: number;
  lastSeen?: number;
  reasons: string[];
  nativeDetails: string[];
  extraMetrics?: ProtocolExtraMetricValue[];
}

export interface AiFabricInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: AiFabricRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  timelineEvents: ProtocolTimelineEvent[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  bannerState?:
    "empty" | "partial" | "blocked" | "unavailable" | "stale_config";
  bannerReason?: string;
  checkedAt: number;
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

function composeAiFabricSignal(row: {
  rdmaRetransmits?: number;
  pfcWatchdog?: number;
  fecUncorrected?: number;
  xmitWait?: number;
  railSkewPct?: number;
}): { label: string; count?: number; unit?: string } {
  const parts: { label: string; count: number; unit: string }[] = [];
  if (row.pfcWatchdog !== undefined && row.pfcWatchdog > 0) {
    parts.push({
      label: "PFC watchdog",
      count: row.pfcWatchdog,
      unit: "events",
    });
  }
  if (row.rdmaRetransmits !== undefined && row.rdmaRetransmits > 0) {
    parts.push({
      label: "RDMA retransmit",
      count: row.rdmaRetransmits,
      unit: "pkts",
    });
  }
  if (row.fecUncorrected !== undefined && row.fecUncorrected > 0) {
    parts.push({
      label: "Uncorrected FEC",
      count: row.fecUncorrected,
      unit: "codewords",
    });
  }
  if (row.xmitWait !== undefined && row.xmitWait > 0) {
    parts.push({
      label: "IB XmitWait",
      count: row.xmitWait,
      unit: "ticks",
    });
  }
  if (row.railSkewPct !== undefined) {
    parts.push({
      label: "Rail skew",
      count: Math.round(row.railSkewPct),
      unit: "%",
    });
  }
  if (parts.length) {
    return {
      label: parts.map((p) => p.label).join(" + "),
      count: parts[0]?.count,
      unit: parts[0]?.unit,
    };
  }
  return {
    label:
      row.rdmaRetransmits !== undefined
        ? "RDMA"
        : row.pfcWatchdog !== undefined
          ? "PFC watchdog"
          : row.fecUncorrected !== undefined
            ? "FEC"
            : row.xmitWait !== undefined
              ? "InfiniBand"
              : "Observed",
    count:
      row.pfcWatchdog ??
      row.rdmaRetransmits ??
      row.fecUncorrected ??
      row.xmitWait,
    unit:
      row.pfcWatchdog !== undefined
        ? "events"
        : row.rdmaRetransmits !== undefined
          ? "pkts"
          : row.fecUncorrected !== undefined
            ? "codewords"
            : row.xmitWait !== undefined
              ? "ticks"
              : undefined,
  };
}

function kpiTile(
  id: string,
  label: string,
  value: number | undefined,
  unit: string,
  covered: boolean,
  attention: boolean,
  sparkline?: number[],
): ProtocolKpi {
  if (!covered) {
    return {
      id,
      label,
      value: "—",
      unit,
      status: "not_covered",
      hint: `${label} is not collected for the active source kinds.`,
    };
  }
  if (value === undefined) {
    return {
      id,
      label,
      value: "—",
      unit,
      status: "none_observed",
    };
  }
  return {
    id,
    label,
    value: formatCount(value),
    unit,
    status: attention ? "attention" : "ok",
    ...(sparkline?.length ? { sparkline } : {}),
  };
}

export function buildAiFabricAnalysis(options: {
  events: readonly {
    event: NormalizedAiFabricEvent;
    indexName: string;
  }[];
  thresholds: ResolvedAiFabricThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  coveredSignals: {
    rdma: boolean;
    pfcWatchdog: boolean;
    fec: boolean;
    rail: boolean;
  };
}): AiFabricInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    coveredSignals,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);
  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const anyDegraded = anyBlocked || anyUnavailable;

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
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "blocked",
        bannerReason:
          outcomes.find((o) => o.state === "blocked")?.detail ??
          "Access denied for one or more source indexes.",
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
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "unavailable",
        bannerReason:
          outcomes.find((o) => o.state === "unavailable")?.detail ??
          "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before AI fabric events could be confirmed.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Capped",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped: true,
        bannerState: "partial",
        bannerReason:
          "Search hit row cap with zero matching rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    const onlyUnqualified = outcomes.every((o) =>
      (o.detail ?? "").includes("unqualified until live readback"),
    );
    if (onlyUnqualified && outcomes.length) {
      return {
        verdict:
          "AI fabric RDMA, UFM, and gNMI sources are not covered until live readback.",
        verdictStatus: "not_covered",
        coverageStatus: "not_covered",
        coverageLabel: "Not covered",
        kpis: [
          kpiTile("rdma", "RDMA Retransmits", undefined, "pkts", false, false),
          kpiTile("pfcwd", "PFC Watchdogs", undefined, "events", false, false),
          kpiTile(
            "fec",
            "Uncorrected FEC",
            undefined,
            "codewords",
            false,
            false,
          ),
          kpiTile("skew", "Rail Skew", undefined, "%", false, false),
        ],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped: false,
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "No AI fabric transport exceptions observed in configured sources.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel: "None observed",
      kpis: [
        kpiTile(
          "rdma",
          "RDMA Retransmits",
          undefined,
          "pkts",
          coveredSignals.rdma,
          false,
        ),
        kpiTile(
          "pfcwd",
          "PFC Watchdogs",
          undefined,
          "events",
          coveredSignals.pfcWatchdog,
          false,
        ),
        kpiTile(
          "fec",
          "Uncorrected FEC",
          undefined,
          "codewords",
          coveredSignals.fec,
          false,
        ),
        kpiTile(
          "skew",
          "Rail Skew",
          undefined,
          "%",
          coveredSignals.rail,
          false,
        ),
      ],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      outcomes,
      capped: false,
      bannerState: "empty",
      bannerReason:
        "No matching RDMA, PFC watchdog, FEC, or InfiniBand events observed in configured sources for this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    id: string;
    sourceKind: AiFabricConcreteKind;
    sourceLabel: string;
    fabric: string;
    device: string;
    rail: string;
    indexName: string;
    events: NormalizedAiFabricEvent[];
  }
  const groups = new Map<string, GroupBucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeAiFabricRowId(ev.sourceKind, ev.device, ev.rail);
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      groups.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        fabric: ev.fabric,
        device: ev.device,
        rail: ev.rail,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: AiFabricRow[] = [];
  for (const group of groups.values()) {
    const reasons = [...new Set(group.events.flatMap((e) => e.reasons))];
    const rdmaRetransmits = sumDefined(
      group.events.map((e) => e.rdmaRetransmits),
    );
    const pfcWatchdog = sumDefined(group.events.map((e) => e.pfcWatchdog));
    const fecUncorrected = sumDefined(
      group.events.map((e) => e.fecUncorrected),
    );
    const xmitWait = sumDefined(group.events.map((e) => e.xmitWait));
    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const primary = group.events[0];
    if (!primary) continue;
    const attention = reasons.length > 0;
    const extraMetrics = mergeExtraMetricValues(group.events);
    rows.push({
      id: group.id,
      attention,
      status: attention ? "attention" : "ok",
      sourceKind: group.sourceKind,
      sourceLabel: group.sourceLabel,
      fabric: group.fabric,
      device: group.device,
      rail: group.rail,
      interfaceOrPort: primary.interfaceOrPort,
      subsystem: primary.subsystem,
      signalLabel: primary.signalLabel,
      rdmaRetransmits,
      pfcWatchdog,
      fecUncorrected,
      xmitWait,
      indexName: group.indexName,
      sourcetypes: [],
      firstSeen: timestamps.length ? Math.min(...timestamps) : undefined,
      lastSeen: timestamps.length ? Math.max(...timestamps) : undefined,
      reasons,
      nativeDetails: [...new Set(group.events.flatMap((e) => e.nativeDetails))],
      ...(extraMetrics ? { extraMetrics } : {}),
    });
  }

  const rdmaTotal = sumDefined(rows.map((r) => r.rdmaRetransmits));
  const pfcTotal = sumDefined(rows.map((r) => r.pfcWatchdog));
  const fecTotal = sumDefined(rows.map((r) => r.fecUncorrected));

  const byDeviceKind = new Map<
    string,
    { sourceKind: AiFabricConcreteKind; device: string; values: number[] }
  >();
  for (const ev of events) {
    if (ev.event.transmitPkts === undefined) continue;
    const key = `${ev.event.sourceKind}\u001f${ev.event.device}`;
    const existing = byDeviceKind.get(key);
    if (existing) {
      existing.values.push(ev.event.transmitPkts);
    } else {
      byDeviceKind.set(key, {
        sourceKind: ev.event.sourceKind,
        device: ev.event.device,
        values: [ev.event.transmitPkts],
      });
    }
  }
  let maxSkew: number | undefined;
  const skewedByKey = new Map<string, number>();
  for (const [key, bucket] of byDeviceKind) {
    if (bucket.values.length < 2) continue;
    const max = Math.max(...bucket.values);
    const min = Math.min(...bucket.values);
    if (max <= 0) continue;
    const skew = ((max - min) / max) * 100;
    maxSkew = maxSkew === undefined ? skew : Math.max(maxSkew, skew);
    if (skew >= thresholds.railSkewWarnPct) {
      skewedByKey.set(key, skew);
    }
  }
  const skewAttention =
    maxSkew !== undefined && maxSkew >= thresholds.railSkewWarnPct;
  for (const row of rows) {
    const skew = skewedByKey.get(`${row.sourceKind}\u001f${row.device}`);
    if (skew === undefined) continue;
    row.railSkewPct = skew;
    const reason = `Rail skew ${Math.round(skew)}% (threshold ${thresholds.railSkewWarnPct}%)`;
    if (!row.reasons.some((r) => r.startsWith("Rail skew"))) {
      row.reasons.push(reason);
    }
    row.attention = true;
    row.status = "attention";
  }
  for (const row of rows) {
    const composed = composeAiFabricSignal(row);
    row.signalLabel = composed.label;
    row.signalCount = composed.count;
    row.signalUnit = composed.unit;
  }
  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    return a.device.localeCompare(b.device);
  });

  const attentionRows = rows.filter((r) => r.attention);
  const rdmaSpark = coveredSignals.rdma
    ? buildSparklineBuckets(
        events,
        earliest,
        latest,
        (e) => e.event.timestamp,
        (e) => e.event.rdmaRetransmits,
      )
    : [];
  const pfcSpark = coveredSignals.pfcWatchdog
    ? buildSparklineBuckets(
        events,
        earliest,
        latest,
        (e) => e.event.timestamp,
        (e) => e.event.pfcWatchdog,
      )
    : [];
  const fecSpark = coveredSignals.fec
    ? buildSparklineBuckets(
        events,
        earliest,
        latest,
        (e) => e.event.timestamp,
        (e) => e.event.fecUncorrected,
      )
    : [];
  const skewSpark = coveredSignals.rail
    ? buildSparklineBuckets(
        events,
        earliest,
        latest,
        (e) => e.event.timestamp,
        (e) => e.event.transmitPkts,
      )
    : [];
  const kpis: ProtocolKpi[] = [
    kpiTile(
      "rdma",
      "RDMA Retransmits",
      rdmaTotal,
      "pkts",
      coveredSignals.rdma,
      (rdmaTotal ?? 0) >= thresholds.rdmaRetransmitWarnCount &&
        rdmaTotal !== undefined,
      rdmaSpark,
    ),
    kpiTile(
      "pfcwd",
      "PFC Watchdogs",
      pfcTotal,
      "events",
      coveredSignals.pfcWatchdog,
      (pfcTotal ?? 0) >= thresholds.pfcWatchdogWarnCount &&
        pfcTotal !== undefined,
      pfcSpark,
    ),
    kpiTile(
      "fec",
      "Uncorrected FEC",
      fecTotal,
      "codewords",
      coveredSignals.fec,
      (fecTotal ?? 0) >= thresholds.fecUncorrectedWarnCount &&
        fecTotal !== undefined,
      fecSpark,
    ),
    kpiTile(
      "skew",
      "Rail Skew",
      maxSkew !== undefined ? Math.round(maxSkew) : undefined,
      "%",
      coveredSignals.rail,
      skewAttention,
      skewSpark,
    ),
  ];

  let verdict: string;
  let verdictStatus: ProtocolStatus;
  if (rows.length === 0) {
    verdict = "No AI fabric observations were returned for this window.";
    verdictStatus = "none_observed";
  } else if (attentionRows.length) {
    const named = attentionRows
      .slice(0, 3)
      .map((r) => r.device)
      .join(", ");
    verdict = `${attentionRows.length} of ${rows.length} nodes need attention: ${named}.`;
    verdictStatus = "attention";
  } else {
    verdict = `${rows.length} AI fabric nodes reported no transport exceptions.`;
    verdictStatus = "ok";
  }
  const qualified = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyDegraded || capped,
    outcomes,
  );

  const matrixRows = [...new Set(rows.map((r) => `${r.fabric} · ${r.device}`))];
  const matrixCols = [...new Set(rows.map((r) => r.rail))];
  const matrixCells: ProtocolMatrixCell[] = rows.map((r) => ({
    row: `${r.fabric} · ${r.device}`,
    col: r.rail,
    status: r.status,
    value:
      r.signalCount !== undefined
        ? `${formatCount(r.signalCount)}${r.signalUnit ? ` ${r.signalUnit}` : ""}`
        : "—",
    count: r.signalCount,
    detail: r.reasons.length ? r.reasons.join("; ") : undefined,
    itemId: r.id,
  }));

  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter((e) => e.event.flagged && e.event.timestamp > 0)
    .slice(0, 64)
    .map((e) => ({
      id: `${e.event.sourceKind}\u001f${e.event.device}\u001f${e.event.rail}\u001f${e.event.timestamp}`,
      lane: e.event.device,
      timestamp: e.event.timestamp,
      kind: "attention" as const,
      label: e.event.signalLabel,
      detail: e.event.reasons[0],
    }));

  let bannerState: AiFabricInvestigationResult["bannerState"];
  let bannerReason: string | undefined;
  if (anyBlocked || anyUnavailable || capped || anyPartialOutcome) {
    bannerState = "partial";
    bannerReason =
      outcomes.find(
        (o) =>
          o.state === "blocked" ||
          o.state === "unavailable" ||
          o.state === "partial",
      )?.detail ??
      (capped
        ? "Sample capped — unseen AI fabric events may exist outside the row cap."
        : undefined);
  }

  void anyDegraded;

  return {
    verdict: qualified.verdict,
    verdictStatus: qualified.verdictStatus,
    coverageStatus: qualified.verdictStatus,
    coverageLabel:
      qualified.verdictStatus === "attention"
        ? "Attention"
        : qualified.verdictStatus === "ok"
          ? "OK"
          : qualified.verdictStatus === "unknown"
            ? "Unknown"
            : "Observed",
    kpis,
    rows,
    matrixRows,
    matrixCols,
    matrixCells,
    timelineEvents,
    outcomes,
    capped,
    bannerState,
    bannerReason,
    checkedAt: nowSec,
  };
}

function quoteMetricForUrl(name: string): string {
  if (!METRIC_NAME_RE.test(name)) {
    throw new Error(`Invalid metric name "${name}" for drilldown URL.`);
  }
  return /[:-]/.test(name) ? `"${name}"` : name;
}

export function buildAiFabricRawEventsUrl(options: {
  index: string;
  sourceKind?: AiFabricConcreteKind;
  device?: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sourceKind = options.sourceKind ?? "cisco_ai_fabric";
  const dev = literal(options.device ?? "leaf-101", 128);
  let q: string;
  if (sourceKind === "cisco_ai_fabric") {
    const domain = `((sourcetype="cisco:dc:hyperfabric:performance" OR sourcetype="cisco:dc:hyperfabric:notification") OR ((sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog") (QOS OR PFCWD OR PFC_WATCHDOG)))`;
    q = `search index=${index} ${domain} (host="${dev}" OR device="${dev}" OR node_name="${dev}") | head 257`;
  } else {
    const metrics =
      sourceKind === "gpu_nic_rdma"
        ? GPU_NIC_RDMA_METRICS
        : sourceKind === "nvidia_ufm"
          ? NVIDIA_UFM_METRICS
          : OPENCONFIG_AI_METRICS;
    const dimensions =
      sourceKind === "gpu_nic_rdma"
        ? [...AI_FABRIC_RDMA_DIMENSIONS]
        : sourceKind === "nvidia_ufm"
          ? [...AI_FABRIC_UFM_DIMENSIONS]
          : [...AI_FABRIC_GNMI_DIMENSIONS];
    assertAiFabricMetricsPreDispatch(metrics, dimensions);
    const aggParts = metrics.map(
      (s) => `${s.agg}(${quoteMetricForUrl(s.metric)}) AS ${s.alias}`,
    );
    q = `| mstats ${aggParts.join(" ")} WHERE index=${index} (host="${dev}" OR device="${dev}") BY ${dimensions.join(" ")} | head 256`;
  }
  assertNoForbiddenFieldsInSpl("ai_fabric", q);
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface InvestigateAiFabricOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

function coveredSignalsForKinds(
  kinds: readonly AiFabricConcreteKind[],
  dispatched: boolean,
): {
  rdma: boolean;
  pfcWatchdog: boolean;
  fec: boolean;
  rail: boolean;
} {
  if (!dispatched) {
    return { rdma: false, pfcWatchdog: false, fec: false, rail: false };
  }
  return {
    rdma: kinds.includes("gpu_nic_rdma") && AI_FABRIC_RDMA_SCHEMA_QUALIFIED,
    pfcWatchdog:
      kinds.includes("cisco_ai_fabric") ||
      (kinds.includes("sonic_gnmi") && AI_FABRIC_GNMI_SCHEMA_QUALIFIED),
    fec:
      kinds.includes("cisco_ai_fabric") ||
      kinds.some(
        (k) =>
          (k === "sonic_gnmi" || k === "third_party_ai") &&
          AI_FABRIC_GNMI_SCHEMA_QUALIFIED,
      ),
    rail: kinds.some(
      (k) =>
        (k === "sonic_gnmi" || k === "third_party_ai") &&
        AI_FABRIC_GNMI_SCHEMA_QUALIFIED,
    ),
  };
}

function ciscoAiFabricEventSearches(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): { spl: string; keySuffix: "hf" | "syslog" }[] {
  const shared = {
    index: options.index,
    maxRows: options.maxRows,
    ...(options.filter ? { filter: options.filter } : {}),
  };
  const sourcetype = options.sourcetype;
  if (!sourcetype) {
    return [
      { spl: buildAiFabricHyperfabricSearch(shared), keySuffix: "hf" },
      { spl: buildAiFabricSyslogSearch(shared), keySuffix: "syslog" },
    ];
  }
  if (/hyperfabric/i.test(sourcetype)) {
    return [
      {
        spl: buildAiFabricHyperfabricSearch({ ...shared, sourcetype }),
        keySuffix: "hf",
      },
    ];
  }
  return [
    {
      spl: buildAiFabricSyslogSearch({ ...shared, sourcetype }),
      keySuffix: "syslog",
    },
  ];
}

export async function investigateAiFabric(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateAiFabricOptions = {},
): Promise<AiFabricInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "ai_fabric",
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
      timelineEvents: [],
      outcomes: [],
      capped: false,
      bannerState: "unavailable",
      bannerReason: `No ai_fabric profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const validators = options.profileValidators ?? {
    ai_fabric: validateAiFabricExtra,
  };

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedAiFabricEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    const primaryThresholds = resolveAiFabricThresholds(scoped[0]);
    const dispatchedKinds: AiFabricConcreteKind[] = [];
    const allExtraIds = extraMetricCatalogForLens("ai_fabric").map((e) => e.id);
    const collectEvent = (
      row: ProtocolRow,
      kind: AiFabricConcreteKind,
      thresholds: ResolvedAiFabricThresholds,
    ): NormalizedAiFabricEvent | undefined => {
      const norm = normalizeAiFabricRow(row, kind, thresholds);
      if (!norm) return undefined;
      const extraMetrics = collectExtraMetricValues(
        row,
        "ai_fabric",
        allExtraIds,
      ).filter((item) => item.value !== undefined);
      return extraMetrics.length ? { ...norm, extraMetrics } : norm;
    };

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveAiFabricThresholds(profile);
      const kinds = resolveAiFabricSourcesForProfile(thresholds);

      for (const kind of kinds) {
        if (isUnqualifiedKind(kind) && kind !== "cisco_ai_fabric") {
          outcomes.push({
            source: "protocol_ai_fabric",
            profile: profile.id,
            state: "complete",
            detail: UNQUALIFIED_DETAIL[kind],
          });
          continue;
        }
        dispatchedKinds.push(kind);

        if (kind === "cisco_ai_fabric") {
          const searches = ciscoAiFabricEventSearches({
            index: profile.index,
            ...(thresholds.sourcetype
              ? { sourcetype: thresholds.sourcetype }
              : {}),
            ...(request.filter ? { filter: request.filter } : {}),
            maxRows: 256,
          });
          if (AI_FABRIC_YANG_GRPC_SCHEMA_QUALIFIED) {
            const metricsRes = await runBoundedMetricsSummary(client, {
              ...buildAiFabricMetricsSummaryOptions({
                profile,
                sourceKind: "cisco_ai_fabric",
                earliest: profileRequest.earliest,
                latest: profileRequest.latest,
                filter: request.filter,
              }),
              signal,
              keySuffix: "yang_ai",
            });
            outcomes.push(metricsRes.outcome);
            if (metricsRes.capped) capped = true;
            for (const row of metricsRes.rows) {
              const norm = collectEvent(row, kind, thresholds);
              if (norm)
                collected.push({ event: norm, indexName: profile.index });
            }
          }
          for (const job of searches) {
            const res = await runBoundedProtocolSearch(client, {
              lens: "ai_fabric",
              profile,
              spl: job.spl,
              earliest: profileRequest.earliest,
              latest: profileRequest.latest,
              signal,
              keySuffix: job.keySuffix,
            });
            outcomes.push(res.outcome);
            if (res.capped) capped = true;
            for (const row of res.rows) {
              const norm = collectEvent(row, kind, thresholds);
              if (norm)
                collected.push({ event: norm, indexName: profile.index });
            }
          }
          continue;
        }

        const metricsRes = await runBoundedMetricsSummary(client, {
          ...buildAiFabricMetricsSummaryOptions({
            profile,
            sourceKind: kind,
            earliest: profileRequest.earliest,
            latest: profileRequest.latest,
            filter: request.filter,
          }),
          signal,
          keySuffix: kind,
        });
        outcomes.push(metricsRes.outcome);
        if (metricsRes.capped) capped = true;
        for (const row of metricsRes.rows) {
          const norm = collectEvent(row, kind, thresholds);
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildAiFabricAnalysis({
      events: collected,
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      coveredSignals: coveredSignalsForKinds(dispatchedKinds, true),
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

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

export async function summarizeAiFabric(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateAiFabricOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateAiFabric(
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
    lens: "ai_fabric",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
