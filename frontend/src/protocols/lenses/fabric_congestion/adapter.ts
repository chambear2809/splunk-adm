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
import { buildAllowedFieldsClause } from "../../shared/fields";
import { formatCount } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  qualifyVerdictForDegradedSources,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
} from "../../shared/runner";
import {
  DEFAULT_FABRIC_CONGESTION_THRESHOLDS,
  validateFabricCongestionExtra,
  type FabricCongestionExtraConfig,
  type FabricCongestionSourceKind,
  type ResolvedFabricCongestionThresholds,
} from "./validate";

export {
  DEFAULT_FABRIC_CONGESTION_THRESHOLDS,
  validateFabricCongestionExtra,
  type FabricCongestionExtraConfig,
  type FabricCongestionSourceKind,
  type ResolvedFabricCongestionThresholds,
};

export type FabricCongestionConcreteKind = Exclude<
  FabricCongestionSourceKind,
  "auto"
>;

export const SOURCE_KIND_LABELS: Record<FabricCongestionConcreteKind, string> =
  {
    nd_congestion: "ND Congestion",
    nd_anomalies: "ND Assurance",
    mso: "MSO / NDO",
    hyperfabric: "Hyperfabric",
    mds: "MDS SAN",
    arista_lanz: "Arista LANZ (Unqualified)",
  };

export const FABRIC_CONGESTION_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "sourceKind",
  "fabricName",
  "fabric",
  "nd_host",
  "site",
  "tenant",
  "vsan",
  "nodeName",
  "node",
  "switch",
  "device",
  "interface",
  "port",
  "port_channel",
  "subsystem",
  "queue",
  "pfc_count",
  "ecn_count",
  "b2b_zero_count",
  "pause_frames",
  "queue_drops",
  "congestion",
  "lanz_queue",
  "lanz_latency",
  "anomalyScore",
  "advisory",
  "category",
  "severity_id",
  "descr",
  "dropPktCount",
  "dropReasons",
] as const;

export function resolveFabricCongestionThresholds(
  profile?: BaseProtocolProfile,
): ResolvedFabricCongestionThresholds {
  const extra = profile?.extra as FabricCongestionExtraConfig | undefined;
  const sourceKind: FabricCongestionSourceKind =
    extra?.sourceKind === "nd_congestion" ||
    extra?.sourceKind === "nd_anomalies" ||
    extra?.sourceKind === "mso" ||
    extra?.sourceKind === "hyperfabric" ||
    extra?.sourceKind === "mds" ||
    extra?.sourceKind === "arista_lanz" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_FABRIC_CONGESTION_THRESHOLDS.sourceKind;

  const parseWarn = (val: unknown, fallback: number): number =>
    typeof val === "number" && Number.isInteger(val) && val >= 1
      ? val
      : fallback;

  return {
    sourceKind,
    ...(typeof extra?.sourcetype === "string" && extra.sourcetype.trim()
      ? { sourcetype: extra.sourcetype.trim() }
      : {}),
    pfcWarnCount: parseWarn(
      extra?.pfcWarnCount,
      DEFAULT_FABRIC_CONGESTION_THRESHOLDS.pfcWarnCount,
    ),
    ecnWarnCount: parseWarn(
      extra?.ecnWarnCount,
      DEFAULT_FABRIC_CONGESTION_THRESHOLDS.ecnWarnCount,
    ),
    b2bZeroWarnCount: parseWarn(
      extra?.b2bZeroWarnCount,
      DEFAULT_FABRIC_CONGESTION_THRESHOLDS.b2bZeroWarnCount,
    ),
  };
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeFabricCongestionRowId(
  sourceKind: FabricCongestionConcreteKind,
  fabric: string,
  switchName: string,
  subsystem: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const sanitized = `${sourceKind}__${cleanPart(fabric)}__${cleanPart(switchName)}__${cleanPart(subsystem)}`;
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `fc_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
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

export function buildFabricCongestionNdSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `sourcetype="cisco:dc:nd:congestion"`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["switchName", "nodeName", "fabricName", "nd_host", "host"],
      ["interfaceName", "interface", "port"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="nd_congestion", ` +
    `fabric=coalesce(fabricName, fabric, "unknown"), ` +
    `switch=coalesce(switchName, nodeName, switch, host), ` +
    `interface=coalesce(interfaceName, interface, port), ` +
    `subsystem=coalesce(subsystem, if(match(lower(coalesce(counterName, "")), "pfc"), "pfc", if(match(lower(coalesce(counterName, "")), "ecn"), "ecn", if(match(lower(coalesce(counterName, "")), "pause"), "pause", if(match(lower(coalesce(counterName, "")), "drop|discard"), "queue_drops", "congestion"))))), ` +
    `pfc_count=coalesce(pfc_count, if(match(lower(coalesce(counterName, "")), "pfc"), tonumber(event_value), null())), ` +
    `ecn_count=coalesce(ecn_count, if(match(lower(coalesce(counterName, "")), "ecn"), tonumber(event_value), null())), ` +
    `pause_frames=coalesce(pause_frames, if(match(lower(coalesce(counterName, "")), "pause"), tonumber(event_value), null())), ` +
    `queue_drops=coalesce(queue_drops, if(match(lower(coalesce(counterName, "")), "drop|discard"), tonumber(event_value), null())), ` +
    `congestion=coalesce(congestion, if(counterName=="congestionScore", event_value, null()), counterNameLabel, counterName) ` +
    tableClause
  );
}

export function buildFabricCongestionNdAnomaliesSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:dc:nd:anomalies" OR sourcetype="cisco:dc:nd:advisories")`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      [
        "nodeNames{}",
        "node_names",
        "nodeName",
        "entityName",
        "fabricName",
        "nd_host",
        "host",
      ],
      ["interface", "entityName"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| where (isnull(cleared) OR (lower(tostring(cleared))!="true" AND tostring(cleared)!="1")) AND lower(coalesce(nd_native_severity, severity, ""))!="cleared" ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="nd_anomalies", ` +
    `fabric=coalesce(fabricName, fabric, "unknown"), ` +
    `switch=coalesce(mvindex('nodeNames{}', 0), mvindex(node_names, 0), nodeName, entityName, switch, host), ` +
    `subsystem=coalesce(subsystem, if(sourcetype=="cisco:dc:nd:advisories", "nd_advisories", "nd_anomalies")), ` +
    `anomalyScore=coalesce(anomalyScore, advisoryScore), ` +
    `advisory=coalesce(advisory, if(sourcetype=="cisco:dc:nd:advisories", coalesce(title, advisoryStr), null())), ` +
    `descr=coalesce(descr, anomalyStr, advisoryStr, title), ` +
    `severity_id=coalesce(severity_id, severity, nd_native_severity), ` +
    `congestion=coalesce(congestion, category) ` +
    tableClause
  );
}

export function buildFabricCongestionMsoSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `sourcetype="cisco:dc:nd:mso"`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["mso_host", "apic_host", "name", "mso_site_id", "fabricName", "host"],
      [],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="mso", ` +
    `nd_host=coalesce(nd_host, mso_host, apic_host), ` +
    `site=coalesce(site, name, mso_site_id), ` +
    `fabric=coalesce(fabric, fabricName, site, mso_host, "unknown"), ` +
    `switch=coalesce(switch, apic_host, mso_host, host), ` +
    `tenant=coalesce(tenant, mvindex(templates_tenants, 0)), ` +
    `subsystem=coalesce(subsystem, "mso_site_health"), ` +
    `advisory=coalesce(advisory, mvindex(faults_message, 0), mvindex('faults_message{}', 0), mso_api_endpoint), ` +
    `congestion=coalesce(congestion, if(isnotnull(health_score), "health=".tostring(health_score), null())), ` +
    `descr=coalesce(descr, if(isnotnull(mvindex(faults_count, 0)) OR isnotnull(mvindex('faults_count{}', 0)), "faults=".coalesce(mvindex(faults_count, 0), mvindex('faults_count{}', 0))." ".coalesce(mvindex(faults_type, 0), mvindex('faults_type{}', 0), ""), if(isnotnull(health_score), "health_score=".tostring(health_score), null()))) ` +
    tableClause
  );
}

export function buildFabricCongestionHyperfabricSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:dc:hyperfabric:inventory" OR sourcetype="cisco:dc:hyperfabric:performance" OR sourcetype="cisco:dc:hyperfabric:notification")`;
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
        "vendor.name",
        "host",
      ],
      ["interface", "port", "vendor.interfaceName", "vendor.portId"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="hyperfabric", ` +
    `fabric=coalesce(fabricName, fabric_name, fabric_id, fabric, "unknown"), ` +
    `switch=coalesce(switch, node_name, nodeName, 'vendor.hostname', 'vendor.name', device_id, host), ` +
    `interface=coalesce(interface, 'vendor.interfaceName', 'vendor.portName', 'vendor.portId'), ` +
    `port=coalesce(port, 'vendor.portId', 'vendor.portName'), ` +
    `subsystem=coalesce(subsystem, if(sourcetype=="cisco:dc:hyperfabric:notification", "hf_notification", if(sourcetype=="cisco:dc:hyperfabric:inventory", "hf_inventory", "hf_performance"))), ` +
    `pfc_count=coalesce(pfc_count, 'vendor.pfcPauseCount', 'vendor.pfcCount'), ` +
    `ecn_count=coalesce(ecn_count, 'vendor.ecnMarkedCount', 'vendor.ecnCount'), ` +
    `pause_frames=coalesce(pause_frames, 'vendor.pauseFrames', 'vendor.rxPause', 'vendor.txPause'), ` +
    `queue_drops=coalesce(queue_drops, 'vendor.queueDrops', 'vendor.discards', 'vendor.outDiscards'), ` +
    `advisory=coalesce(advisory, signature, type), ` +
    `descr=coalesce(descr, description, body), ` +
    `severity_id=coalesce(severity_id, severity) ` +
    tableClause
  );
}

export function buildFabricCongestionMdsSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:dc:mds:congestion" OR sourcetype="cisco:dc:mds:san_analytics" OR sourcetype="cisco:dc:mds:alarm" OR sourcetype="cisco:dc:mds:performance")`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      [
        "vendor.switchName",
        "vendor.switch_name",
        "vendor.fabricName",
        "vendor.fabric_name",
        "fabric_db_id",
        "resource_id",
        "host",
      ],
      ["interface", "vendor.interfaceName", "vendor.ifName", "vendor.portName"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="mds", ` +
    `fabric=coalesce(fabricName, 'vendor.fabricName', 'vendor.fabric_name', fabric_db_id, fabric, "unknown"), ` +
    `switch=coalesce(switch, 'vendor.switchName', 'vendor.switch_name', resource_id, host), ` +
    `interface=coalesce(interface, 'vendor.interfaceName', 'vendor.ifName', 'vendor.portName'), ` +
    `vsan=coalesce(vsan, 'vendor.vsan', 'vendor.vsanId'), ` +
    `subsystem=coalesce(subsystem, case(sourcetype=="cisco:dc:mds:congestion", "mds_congestion", sourcetype=="cisco:dc:mds:san_analytics", "mds_san_analytics", sourcetype=="cisco:dc:mds:alarm", "mds_alarm", true(), "mds_performance")), ` +
    `b2b_zero_count=coalesce(b2b_zero_count, 'vendor.b2bZero', 'vendor.bbCreditZero'), ` +
    `queue_drops=coalesce(queue_drops, 'vendor.discards'), ` +
    `congestion=coalesce(congestion, resource_type, query_type), ` +
    `advisory=coalesce(advisory, 'vendor.alarmType', 'vendor.type', signature), ` +
    `descr=coalesce(descr, if(isnotnull(coalesce('vendor.description', 'vendor.message', description)) OR isnotnull(coalesce('vendor.txWait', 'vendor.pTxWait')) OR isnotnull(coalesce('vendor.creditLoss', 'vendor.creditLossCount')), trim(coalesce('vendor.description', 'vendor.message', description, "").if(isnotnull(coalesce('vendor.txWait', 'vendor.pTxWait')), " txWait=".tostring(coalesce('vendor.txWait', 'vendor.pTxWait')), "").if(isnotnull(coalesce('vendor.creditLoss', 'vendor.creditLossCount')), " creditLoss=".tostring(coalesce('vendor.creditLoss', 'vendor.creditLossCount')), "")), null())), ` +
    `severity_id=coalesce(severity_id, severity, vendor_severity) ` +
    tableClause
  );
}

/**
 * Arista Telemetry TA (Splunkbase 1918) LANZ path — UNQUALIFIED (TA archive not
 * extracted in research/extracted/). Fail-closed: only projects allowlisted
 * documented LANZ fields without inventing proprietary metric names.
 */
export function buildFabricCongestionAristaLanzSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="arista:lanz" OR sourcetype="arista:eos:lanz" OR sourcetype="arista:telemetry:lanz")`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["device", "switch", "node", "fabricName", "host"],
      ["interface", "port"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "fabric_congestion",
    FABRIC_CONGESTION_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval sourceKind="arista_lanz", ` +
    `fabric=coalesce(fabricName, fabric, "arista-lanz"), ` +
    `switch=coalesce(switch, device, node, nodeName, host), ` +
    `subsystem=coalesce(subsystem, "lanz_queue") ` +
    tableClause
  );
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` link for raw
 * congestion events, strictly scoped to the selected row's sourceKind domain.
 */
export function buildFabricCongestionRawEventsUrl(options: {
  index: string;
  sourceKind: FabricCongestionConcreteKind;
  sourcetypes: readonly string[];
  switchName: string;
  fabric?: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sw = literal(options.switchName, 128);
  const sts = options.sourcetypes.filter(Boolean);

  let stFilter: string;
  if (sts.length) {
    stFilter = `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")}) `;
  } else if (options.sourceKind === "nd_congestion") {
    stFilter = `sourcetype="cisco:dc:nd:congestion" `;
  } else if (options.sourceKind === "nd_anomalies") {
    stFilter = `(sourcetype="cisco:dc:nd:anomalies" OR sourcetype="cisco:dc:nd:advisories") `;
  } else if (options.sourceKind === "mso") {
    stFilter = `sourcetype="cisco:dc:nd:mso" `;
  } else if (options.sourceKind === "hyperfabric") {
    stFilter = `(sourcetype="cisco:dc:hyperfabric:inventory" OR sourcetype="cisco:dc:hyperfabric:performance" OR sourcetype="cisco:dc:hyperfabric:notification") `;
  } else if (options.sourceKind === "mds") {
    stFilter = `(sourcetype="cisco:dc:mds:congestion" OR sourcetype="cisco:dc:mds:san_analytics" OR sourcetype="cisco:dc:mds:alarm" OR sourcetype="cisco:dc:mds:performance") `;
  } else {
    stFilter = `(sourcetype="arista:lanz" OR sourcetype="arista:eos:lanz" OR sourcetype="arista:telemetry:lanz") `;
  }

  let devFilter: string;
  if (options.sourceKind === "nd_congestion") {
    devFilter = `(switchName="${sw}" OR nodeName="${sw}" OR host="${sw}")`;
  } else if (options.sourceKind === "nd_anomalies") {
    devFilter = `(nodeNames{}="${sw}" OR node_names="${sw}" OR nodeName="${sw}" OR entityName="${sw}" OR host="${sw}")`;
  } else if (options.sourceKind === "mso") {
    devFilter = `(apic_host="${sw}" OR mso_host="${sw}" OR host="${sw}")`;
  } else if (options.sourceKind === "hyperfabric") {
    devFilter = `(node_name="${sw}" OR vendor.hostname="${sw}" OR device_id="${sw}" OR host="${sw}")`;
  } else if (options.sourceKind === "mds") {
    devFilter = `(vendor.switchName="${sw}" OR vendor.switch_name="${sw}" OR resource_id="${sw}" OR host="${sw}")`;
  } else {
    devFilter = `(switch="${sw}" OR device="${sw}" OR node="${sw}" OR host="${sw}")`;
  }

  const RAW_EVENTS_FABRIC_FIELDS: Record<
    FabricCongestionConcreteKind,
    readonly string[]
  > = {
    nd_congestion: ["fabricName", "fabric", "nd_host"],
    nd_anomalies: ["fabricName", "fabric", "nd_host"],
    mso: ["fabricName", "fabric", "site", "name", "mso_site_id", "mso_host"],
    hyperfabric: ["fabricName", "fabric_name", "fabric_id", "fabric"],
    mds: [
      "fabricName",
      "vendor.fabricName",
      "vendor.fabric_name",
      "fabric_db_id",
      "fabric",
    ],
    arista_lanz: ["fabricName", "fabric"],
  };

  let fabricFilter = "";
  if (
    options.fabric &&
    options.fabric !== "unknown" &&
    options.fabric !== "arista-lanz"
  ) {
    const fab = literal(options.fabric, 128);
    const fields = RAW_EVENTS_FABRIC_FIELDS[options.sourceKind];
    fabricFilter = ` (${fields.map((f) => `${f}="${fab}"`).join(" OR ")})`;
  }

  const q = `search index=${index} ${stFilter}${devFilter}${fabricFilter}`;
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedFabricCongestionEvent {
  sourceKind: FabricCongestionConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  sourcetype: string;
  timestamp: number;
  fabric: string;
  switchName: string;
  subsystem: string;
  interfaceOrQueue?: string;
  vsan?: string;
  pfcCount?: number;
  ecnCount?: number;
  b2bZeroCount?: number;
  txWaitTicks?: number;
  creditLossCount?: number;
  pauseFrames?: number;
  queueDrops?: number;
  lanzQueue?: number;
  lanzLatency?: number;
  anomalyScore?: number;
  advisory?: string;
  congestionSignal?: string;
  severity?: string;
  hasCongestionTelemetry: boolean;
  flagged: boolean;
  nonCounterFlagged?: boolean;
  signalLabel: string;
  signalCount?: number;
  nativeDetails: string[];
}

export interface FabricCongestionRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: FabricCongestionConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  fabric: string;
  switchName: string;
  subsystem: string;
  interfaceOrQueue?: string;
  vsan?: string;
  signalLabel: string;
  signalCount?: number;
  pfcCount?: number;
  ecnCount?: number;
  b2bZeroCount?: number;
  txWaitTicks?: number;
  creditLossCount?: number;
  pauseOrDropCount?: number;
  lanzQueue?: number;
  lanzLatency?: number;
  hasCongestionTelemetry: boolean;
  eventCount: number;
  sourcetypes: string[];
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface FabricCongestionInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: FabricCongestionRow[];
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

function asString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function asFirstString(value: unknown): string {
  if (Array.isArray(value)) {
    for (const item of value) {
      const s = asString(item);
      if (s) return s;
    }
    return "";
  }
  return asString(value);
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

function asNonNegNumber(value: unknown): number | undefined {
  const n = asFiniteNumber(value);
  return n !== undefined ? Math.max(0, n) : undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) return num;
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed / 1000);
    }
  }
  return undefined;
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function detectSourceKind(
  row: ProtocolRow,
  hint?: FabricCongestionConcreteKind,
): FabricCongestionConcreteKind {
  const rawKind = asString(row.sourceKind);
  if (
    rawKind === "nd_congestion" ||
    rawKind === "nd_anomalies" ||
    rawKind === "mso" ||
    rawKind === "hyperfabric" ||
    rawKind === "mds" ||
    rawKind === "arista_lanz"
  ) {
    return rawKind;
  }
  const st = asString(row.sourcetype).toLowerCase();
  if (st === "cisco:dc:nd:congestion") return "nd_congestion";
  if (st === "cisco:dc:nd:anomalies" || st === "cisco:dc:nd:advisories") {
    return "nd_anomalies";
  }
  if (st === "cisco:dc:nd:mso") return "mso";
  if (st.startsWith("cisco:dc:hyperfabric")) return "hyperfabric";
  if (st.startsWith("cisco:dc:mds")) return "mds";
  if (st.includes("lanz") || st.startsWith("arista:")) return "arista_lanz";
  if (hint) return hint;
  if (row.lanz_queue !== undefined || row.lanz_latency !== undefined) {
    return "arista_lanz";
  }
  if (row.vsan !== undefined || row.b2b_zero_count !== undefined) return "mds";
  if (row.fabric_name !== undefined || row.node_name !== undefined) {
    return "hyperfabric";
  }
  if (row.mso_host !== undefined || row.mso_site_id !== undefined) {
    return "mso";
  }
  if (row.anomalyScore !== undefined || row.advisory !== undefined) {
    return "nd_anomalies";
  }
  return "nd_congestion";
}

function isSeverityElevated(sev: string): boolean {
  const lower = sev.trim().toLowerCase();
  return (
    lower === "critical" ||
    lower === "major" ||
    lower === "warning" ||
    lower === "minor" ||
    lower === "high" ||
    lower === "medium" ||
    lower === "1" ||
    lower === "2" ||
    lower === "3"
  );
}

/**
 * Normalizes one fabric congestion, anomaly, MSO, Hyperfabric, MDS SAN, or
 * Arista LANZ event while preserving strict source domain isolation and
 * never fabricating 0 for uncollected subsystems.
 */
export function normalizeFabricCongestionRow(
  row: ProtocolRow,
  hintKind?: FabricCongestionConcreteKind,
  thresholds: ResolvedFabricCongestionThresholds = DEFAULT_FABRIC_CONGESTION_THRESHOLDS,
): NormalizedFabricCongestionEvent | undefined {
  const kind = detectSourceKind(row, hintKind);
  const sourcetype = asString(row.sourcetype) || kind;
  const timestamp =
    asEpochSeconds(row._time) ??
    asEpochSeconds(row.event_timestamp) ??
    asEpochSeconds(row.ts) ??
    0;
  const host = asString(row.host);
  const vendor = asObject(row.vendor);

  if (kind === "nd_congestion") {
    const fabric =
      asString(row.fabric) ||
      asString(row.fabricName) ||
      asString(row.nd_host) ||
      "unknown";
    const switchName =
      asString(row.switch) ||
      asString(row.switchName) ||
      asString(row.nodeName) ||
      asString(row.node) ||
      host ||
      "unknown";
    const iface =
      asString(row.interface) ||
      asString(row.interfaceName) ||
      asString(row.port);
    const queue = asString(row.queue);
    const counterName = asString(row.counterName);
    const counterLower = counterName.toLowerCase();
    const eventVal = asNonNegNumber(row.event_value);

    const pfcCount =
      asNonNegNumber(row.pfc_count) ??
      (counterLower.includes("pfc") ? eventVal : undefined);
    const ecnCount =
      asNonNegNumber(row.ecn_count) ??
      (counterLower.includes("ecn") ? eventVal : undefined);
    const pauseFrames =
      asNonNegNumber(row.pause_frames) ??
      (!counterLower.includes("pfc") && counterLower.includes("pause")
        ? eventVal
        : undefined);
    const queueDrops =
      asNonNegNumber(row.queue_drops ?? row.dropPktCount) ??
      (counterLower.includes("drop") || counterLower.includes("discard")
        ? eventVal
        : undefined);

    const congRaw = asString(row.congestion);
    const congNum =
      asNonNegNumber(row.congestion) ??
      (counterName === "congestionScore" ? eventVal : undefined);

    const subsystem =
      asString(row.subsystem) ||
      (pfcCount !== undefined
        ? "pfc"
        : ecnCount !== undefined
          ? "ecn"
          : pauseFrames !== undefined
            ? "pause"
            : queueDrops !== undefined
              ? "queue_drops"
              : counterName || "congestion");

    const hasTelemetry =
      pfcCount !== undefined ||
      ecnCount !== undefined ||
      pauseFrames !== undefined ||
      queueDrops !== undefined ||
      congNum !== undefined ||
      Boolean(congRaw);

    const nonCounterFlagged = congNum !== undefined && congNum > 0;
    const flagged = nonCounterFlagged;

    const interfaceOrQueue =
      iface && queue ? `${iface} (${queue})` : iface || queue || undefined;

    const nativeDetails: string[] = [];
    if (fabric !== "unknown") nativeDetails.push(`fabricName: ${fabric}`);
    if (asString(row.nd_host))
      nativeDetails.push(`nd_host: ${asString(row.nd_host)}`);
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (queue) nativeDetails.push(`queue: ${queue}`);
    if (counterName) nativeDetails.push(`counterName: ${counterName}`);
    if (pfcCount !== undefined) nativeDetails.push(`pfc_count: ${pfcCount}`);
    if (ecnCount !== undefined) nativeDetails.push(`ecn_count: ${ecnCount}`);
    if (pauseFrames !== undefined) {
      nativeDetails.push(`pause_frames: ${pauseFrames}`);
    }
    if (queueDrops !== undefined) {
      nativeDetails.push(`queue_drops: ${queueDrops}`);
    }
    if (congNum !== undefined) {
      nativeDetails.push(`congestionScore: ${congNum}`);
    } else if (congRaw) {
      nativeDetails.push(`congestion: ${congRaw}`);
    }

    const signalCount =
      pfcCount ?? ecnCount ?? pauseFrames ?? queueDrops ?? congNum;
    const signalLabel = !hasTelemetry
      ? "Not covered"
      : pfcCount !== undefined
        ? "PFC"
        : ecnCount !== undefined
          ? "ECN"
          : pauseFrames !== undefined
            ? "Pause"
            : queueDrops !== undefined
              ? "Queue drops"
              : congRaw || "Congestion score";

    return {
      sourceKind: "nd_congestion",
      sourceLabel: SOURCE_KIND_LABELS.nd_congestion,
      unqualified: false,
      sourcetype,
      timestamp,
      fabric,
      switchName,
      subsystem,
      ...(interfaceOrQueue ? { interfaceOrQueue } : {}),
      ...(pfcCount !== undefined ? { pfcCount } : {}),
      ...(ecnCount !== undefined ? { ecnCount } : {}),
      ...(pauseFrames !== undefined ? { pauseFrames } : {}),
      ...(queueDrops !== undefined ? { queueDrops } : {}),
      ...(congRaw || congNum !== undefined
        ? { congestionSignal: congRaw || String(congNum) }
        : {}),
      hasCongestionTelemetry: hasTelemetry,
      flagged,
      ...(nonCounterFlagged ? { nonCounterFlagged: true } : {}),
      signalLabel,
      ...(signalCount !== undefined ? { signalCount } : {}),
      nativeDetails,
    };
  }

  if (kind === "nd_anomalies") {
    const fabric =
      asString(row.fabric) ||
      asString(row.fabricName) ||
      asString(row.nd_host) ||
      "unknown";
    const switchName =
      asString(row.switch) ||
      asFirstString(row["nodeNames{}"]) ||
      asFirstString(row.node_names) ||
      asString(row.nodeName) ||
      asString(row.entityName) ||
      host ||
      "unknown";
    const iface = asString(row.interface);
    const subsystem =
      asString(row.subsystem) ||
      (sourcetype === "cisco:dc:nd:advisories"
        ? "nd_advisories"
        : "nd_anomalies");
    const anomalyScore = asNonNegNumber(row.anomalyScore ?? row.advisoryScore);
    const advisory =
      asString(row.advisory) ||
      asString(row.title) ||
      asString(row.advisoryStr);
    const descr =
      asString(row.descr) || asString(row.anomalyStr) || advisory || "";
    const category = asString(row.category) || asString(row.congestion);
    const severity = asString(
      row.severity_id ?? row.severity ?? row.nd_native_severity,
    );
    const cleared =
      row.cleared === true ||
      asString(row.cleared).toLowerCase() === "true" ||
      asString(row.cleared) === "1" ||
      severity.toLowerCase() === "cleared";

    const hasTelemetry =
      anomalyScore !== undefined ||
      Boolean(advisory) ||
      Boolean(descr) ||
      Boolean(severity);

    const flagged =
      !cleared &&
      hasTelemetry &&
      ((anomalyScore !== undefined && anomalyScore > 0) ||
        isSeverityElevated(severity));

    const nativeDetails: string[] = [];
    if (fabric !== "unknown") nativeDetails.push(`fabricName: ${fabric}`);
    if (category) nativeDetails.push(`category: ${category}`);
    if (severity) nativeDetails.push(`severity: ${severity}`);
    if (anomalyScore !== undefined) {
      nativeDetails.push(`anomalyScore: ${anomalyScore}`);
    }
    if (advisory) nativeDetails.push(`advisory: ${advisory}`);
    if (descr && descr !== advisory) nativeDetails.push(`descr: ${descr}`);
    if (cleared) nativeDetails.push("cleared: true");

    return {
      sourceKind: "nd_anomalies",
      sourceLabel: SOURCE_KIND_LABELS.nd_anomalies,
      unqualified: false,
      sourcetype,
      timestamp,
      fabric,
      switchName,
      subsystem,
      ...(iface ? { interfaceOrQueue: iface } : {}),
      ...(anomalyScore !== undefined ? { anomalyScore } : {}),
      ...(advisory ? { advisory } : {}),
      ...(category ? { congestionSignal: category } : {}),
      ...(severity ? { severity } : {}),
      hasCongestionTelemetry: hasTelemetry,
      flagged,
      ...(flagged ? { nonCounterFlagged: true } : {}),
      signalLabel: !hasTelemetry
        ? "Not covered"
        : advisory || descr || category || "Anomaly",
      ...(anomalyScore !== undefined ? { signalCount: anomalyScore } : {}),
      nativeDetails,
    };
  }

  if (kind === "mso") {
    const site =
      asString(row.site) || asString(row.name) || asString(row.mso_site_id);
    const fabric =
      asString(row.fabric) ||
      asString(row.fabricName) ||
      site ||
      asString(row.mso_host) ||
      "unknown";
    const switchName =
      asString(row.switch) ||
      asString(row.apic_host) ||
      asString(row.mso_host) ||
      asString(row.nd_host) ||
      host ||
      "unknown";
    const tenant = asString(row.tenant) || asFirstString(row.templates_tenants);
    const subsystem = asString(row.subsystem) || "mso_site_health";
    const advisory =
      asString(row.advisory) ||
      asFirstString(row["faults_message{}"]) ||
      asFirstString(row.faults_message) ||
      asString(row.mso_api_endpoint);
    const descr = asString(row.descr);
    const congRaw = asString(row.congestion);
    const healthScore = asNonNegNumber(row.health_score);
    const faultsCount = asNonNegNumber(
      asFirstString(row["faults_count{}"] ?? row.faults_count),
    );
    const severity = asString(row.severity_id ?? row.severity);

    const healthFromCong = /^health=(\d+(?:\.\d+)?)$/.exec(congRaw);
    const parsedHealth =
      healthScore ?? (healthFromCong ? Number(healthFromCong[1]) : undefined);
    const faultsFromDescr = /faults=(\d+)/.exec(descr);
    const parsedFaults =
      faultsCount ?? (faultsFromDescr ? Number(faultsFromDescr[1]) : undefined);

    const faultsType =
      asFirstString(row["faults_type{}"] ?? row.faults_type) || "";

    const hasTelemetry =
      parsedHealth !== undefined ||
      parsedFaults !== undefined ||
      Boolean(advisory) ||
      Boolean(descr);

    const congestionFaultMatch =
      /\b(congestion|pfc|ecn|pause|drop|discard|buffer|qos|queue|credit|tail.?drop)\b/i.test(
        `${faultsType} ${advisory} ${descr}`,
      );

    const flagged =
      hasTelemetry &&
      congestionFaultMatch &&
      ((parsedFaults !== undefined && parsedFaults > 0) ||
        isSeverityElevated(severity));

    const nativeDetails: string[] = [];
    if (site) nativeDetails.push(`site: ${site}`);
    if (tenant) nativeDetails.push(`tenant: ${tenant}`);
    if (parsedHealth !== undefined) {
      nativeDetails.push(`health_score: ${parsedHealth}`);
    }
    if (parsedFaults !== undefined) {
      nativeDetails.push(`faults_count: ${parsedFaults}`);
    }
    if (advisory) nativeDetails.push(`advisory: ${advisory}`);
    if (descr) nativeDetails.push(`descr: ${descr}`);

    return {
      sourceKind: "mso",
      sourceLabel: SOURCE_KIND_LABELS.mso,
      unqualified: false,
      sourcetype,
      timestamp,
      fabric,
      switchName,
      subsystem,
      ...(tenant ? { interfaceOrQueue: `tenant:${tenant}` } : {}),
      ...(advisory ? { advisory } : {}),
      ...(congRaw ? { congestionSignal: congRaw } : {}),
      ...(severity ? { severity } : {}),
      hasCongestionTelemetry: hasTelemetry,
      flagged,
      ...(flagged ? { nonCounterFlagged: true } : {}),
      signalLabel: !hasTelemetry
        ? "Not covered"
        : flagged && parsedFaults !== undefined && parsedFaults > 0
          ? "MSO congestion faults"
          : parsedHealth !== undefined
            ? `Site health ${parsedHealth} (non-congestion)`
            : parsedFaults !== undefined && parsedFaults > 0
              ? `MSO non-congestion faults (${parsedFaults})`
              : advisory || "MSO health",
      ...(parsedFaults !== undefined ? { signalCount: parsedFaults } : {}),
      nativeDetails,
    };
  }

  if (kind === "hyperfabric") {
    const fabric =
      asString(row.fabric) ||
      asString(row.fabricName) ||
      asString(row.fabric_name) ||
      asString(row.fabric_id) ||
      "unknown";
    const switchName =
      asString(row.switch) ||
      asString(row.node_name) ||
      asString(row.nodeName) ||
      asString(vendor?.hostname) ||
      asString(vendor?.name) ||
      asString(row.device_id) ||
      host ||
      "unknown";
    const iface =
      asString(row.interface) ||
      asString(row.port) ||
      asString(vendor?.interfaceName) ||
      asString(vendor?.portName) ||
      asString(vendor?.portId);
    const subsystem =
      asString(row.subsystem) ||
      (sourcetype === "cisco:dc:hyperfabric:notification"
        ? "hf_notification"
        : sourcetype === "cisco:dc:hyperfabric:inventory"
          ? "hf_inventory"
          : "hf_performance");

    const pfcCount = asNonNegNumber(
      row.pfc_count ?? vendor?.pfcPauseCount ?? vendor?.pfcCount,
    );
    const ecnCount = asNonNegNumber(
      row.ecn_count ?? vendor?.ecnMarkedCount ?? vendor?.ecnCount,
    );
    const pauseFrames = asNonNegNumber(
      row.pause_frames ??
        vendor?.pauseFrames ??
        vendor?.rxPause ??
        vendor?.txPause,
    );
    const queueDrops = asNonNegNumber(
      row.queue_drops ??
        vendor?.queueDrops ??
        vendor?.discards ??
        vendor?.outDiscards,
    );
    const advisory =
      asString(row.advisory) || asString(row.signature) || asString(row.type);
    const descr =
      asString(row.descr) || asString(row.description) || asString(row.body);
    const severity = asString(row.severity_id ?? row.severity);

    const isNotification = subsystem === "hf_notification";
    const hasCounterTelemetry =
      pfcCount !== undefined ||
      ecnCount !== undefined ||
      pauseFrames !== undefined ||
      queueDrops !== undefined;
    const hasNotificationTelemetry =
      isNotification && (Boolean(advisory) || Boolean(descr));
    const hasTelemetry = hasCounterTelemetry || hasNotificationTelemetry;

    const nonCounterFlagged =
      hasNotificationTelemetry &&
      (isSeverityElevated(severity) ||
        /\b(congestion|pfc|ecn|pause|drop|discard|buffer)\b/i.test(
          `${advisory} ${descr}`,
        ));
    const flagged = nonCounterFlagged;

    const nativeDetails: string[] = [];
    if (fabric !== "unknown") nativeDetails.push(`fabric_name: ${fabric}`);
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (pfcCount !== undefined) nativeDetails.push(`pfc_count: ${pfcCount}`);
    if (ecnCount !== undefined) nativeDetails.push(`ecn_count: ${ecnCount}`);
    if (pauseFrames !== undefined) {
      nativeDetails.push(`pause_frames: ${pauseFrames}`);
    }
    if (queueDrops !== undefined) {
      nativeDetails.push(`queue_drops: ${queueDrops}`);
    }
    if (advisory) nativeDetails.push(`advisory: ${advisory}`);
    if (descr) nativeDetails.push(`descr: ${descr}`);
    if (severity) nativeDetails.push(`severity: ${severity}`);

    const signalCount = pfcCount ?? ecnCount ?? pauseFrames ?? queueDrops;
    const signalLabel = !hasTelemetry
      ? "Not covered"
      : pfcCount !== undefined
        ? "PFC"
        : ecnCount !== undefined
          ? "ECN"
          : pauseFrames !== undefined
            ? "Pause"
            : queueDrops !== undefined
              ? "Queue drops"
              : advisory || "Notification";

    return {
      sourceKind: "hyperfabric",
      sourceLabel: SOURCE_KIND_LABELS.hyperfabric,
      unqualified: false,
      sourcetype,
      timestamp,
      fabric,
      switchName,
      subsystem,
      ...(iface ? { interfaceOrQueue: iface } : {}),
      ...(pfcCount !== undefined ? { pfcCount } : {}),
      ...(ecnCount !== undefined ? { ecnCount } : {}),
      ...(pauseFrames !== undefined ? { pauseFrames } : {}),
      ...(queueDrops !== undefined ? { queueDrops } : {}),
      ...(advisory ? { advisory } : {}),
      ...(severity ? { severity } : {}),
      hasCongestionTelemetry: hasTelemetry,
      flagged,
      ...(nonCounterFlagged ? { nonCounterFlagged: true } : {}),
      signalLabel,
      ...(signalCount !== undefined ? { signalCount } : {}),
      nativeDetails,
    };
  }

  if (kind === "mds") {
    const fabric =
      asString(row.fabric) ||
      asString(row.fabricName) ||
      asString(vendor?.fabricName) ||
      asString(vendor?.fabric_name) ||
      asString(row.fabric_db_id) ||
      "unknown";
    const switchName =
      asString(row.switch) ||
      asString(vendor?.switchName) ||
      asString(vendor?.switch_name) ||
      asString(row.resource_id) ||
      host ||
      "unknown";
    const iface =
      asString(row.interface) ||
      asString(vendor?.interfaceName) ||
      asString(vendor?.ifName) ||
      asString(vendor?.portName);
    const vsan =
      asString(row.vsan) || asString(vendor?.vsan) || asString(vendor?.vsanId);
    const subsystem =
      asString(row.subsystem) ||
      (sourcetype === "cisco:dc:mds:congestion"
        ? "mds_congestion"
        : sourcetype === "cisco:dc:mds:san_analytics"
          ? "mds_san_analytics"
          : sourcetype === "cisco:dc:mds:alarm"
            ? "mds_alarm"
            : "mds_performance");

    const descr =
      asString(row.descr) ||
      asString(vendor?.description) ||
      asString(vendor?.message) ||
      asString(row.description);
    const txWaitDescrMatch = /\btxWait=(\d+(?:\.\d+)?)\b/.exec(descr);
    const creditLossDescrMatch = /\bcreditLoss=(\d+(?:\.\d+)?)\b/.exec(descr);

    const b2bZeroCount = asNonNegNumber(
      row.b2b_zero_count ?? vendor?.b2bZero ?? vendor?.bbCreditZero,
    );
    const txWaitTicks = asNonNegNumber(
      row.tx_wait ??
        vendor?.txWait ??
        vendor?.pTxWait ??
        (txWaitDescrMatch ? txWaitDescrMatch[1] : undefined),
    );
    const creditLossCount = asNonNegNumber(
      row.credit_loss ??
        vendor?.creditLoss ??
        vendor?.creditLossCount ??
        (creditLossDescrMatch ? creditLossDescrMatch[1] : undefined),
    );
    const queueDrops = asNonNegNumber(row.queue_drops ?? vendor?.discards);
    const congType =
      asString(row.congestion) ||
      asString(row.resource_type) ||
      asString(row.query_type);
    const advisory =
      asString(row.advisory) ||
      asString(vendor?.alarmType) ||
      asString(vendor?.type) ||
      asString(row.signature);
    const severity = asString(
      row.severity_id ?? row.severity ?? row.vendor_severity,
    );

    const isCongestedResource =
      congType === "congested_device" || congType === "congested_isl";
    const hasTelemetry =
      b2bZeroCount !== undefined ||
      txWaitTicks !== undefined ||
      creditLossCount !== undefined ||
      queueDrops !== undefined ||
      isCongestedResource ||
      (subsystem === "mds_alarm" && (Boolean(advisory) || Boolean(descr)));

    const nonCounterFlagged =
      isCongestedResource ||
      (subsystem === "mds_alarm" &&
        (isSeverityElevated(severity) || Boolean(advisory)));
    const flagged =
      (b2bZeroCount !== undefined &&
        b2bZeroCount >= thresholds.b2bZeroWarnCount) ||
      (txWaitTicks !== undefined &&
        txWaitTicks >= thresholds.b2bZeroWarnCount) ||
      (creditLossCount !== undefined && creditLossCount >= 1) ||
      (queueDrops !== undefined && queueDrops >= 1) ||
      nonCounterFlagged;

    const interfaceOrQueue =
      iface && vsan
        ? `${iface} (VSAN ${vsan})`
        : iface || (vsan ? `VSAN ${vsan}` : undefined);

    const nativeDetails: string[] = [];
    if (fabric !== "unknown") nativeDetails.push(`fabric: ${fabric}`);
    if (vsan) nativeDetails.push(`vsan: ${vsan}`);
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (congType) nativeDetails.push(`resource_type: ${congType}`);
    if (b2bZeroCount !== undefined) {
      nativeDetails.push(`b2b_zero_count: ${b2bZeroCount}`);
    }
    if (txWaitTicks !== undefined) {
      nativeDetails.push(
        `txWait: ${txWaitTicks} ticks (${txWaitTicks * 2.5} µs)`,
      );
    }
    if (creditLossCount !== undefined) {
      nativeDetails.push(`creditLoss: ${creditLossCount} events`);
    }
    if (queueDrops !== undefined) {
      nativeDetails.push(`queue_drops: ${queueDrops}`);
    }
    if (advisory) nativeDetails.push(`advisory: ${advisory}`);
    if (descr) nativeDetails.push(`descr: ${descr}`);

    const signalCount =
      b2bZeroCount ?? txWaitTicks ?? creditLossCount ?? queueDrops;
    const signalLabel = !hasTelemetry
      ? "Not covered"
      : b2bZeroCount !== undefined
        ? "B2B zero"
        : txWaitTicks !== undefined
          ? "txWait (2.5µs ticks)"
          : creditLossCount !== undefined
            ? "Credit loss"
            : queueDrops !== undefined
              ? "Queue drops"
              : isCongestedResource
                ? congType
                : advisory || "MDS alarm";

    return {
      sourceKind: "mds",
      sourceLabel: SOURCE_KIND_LABELS.mds,
      unqualified: false,
      sourcetype,
      timestamp,
      fabric,
      switchName,
      subsystem,
      ...(interfaceOrQueue ? { interfaceOrQueue } : {}),
      ...(vsan ? { vsan } : {}),
      ...(b2bZeroCount !== undefined ? { b2bZeroCount } : {}),
      ...(txWaitTicks !== undefined ? { txWaitTicks } : {}),
      ...(creditLossCount !== undefined ? { creditLossCount } : {}),
      ...(queueDrops !== undefined ? { queueDrops } : {}),
      ...(congType ? { congestionSignal: congType } : {}),
      ...(advisory ? { advisory } : {}),
      ...(severity ? { severity } : {}),
      hasCongestionTelemetry: hasTelemetry,
      flagged,
      ...(nonCounterFlagged ? { nonCounterFlagged: true } : {}),
      signalLabel,
      ...(signalCount !== undefined ? { signalCount } : {}),
      nativeDetails,
    };
  }

  // Arista Telemetry TA (1918) LANZ — UNQUALIFIED fail-closed optional path
  const fabric =
    asString(row.fabric) || asString(row.fabricName) || "arista-lanz";
  const switchName =
    asString(row.switch) ||
    asString(row.device) ||
    asString(row.node) ||
    asString(row.nodeName) ||
    host ||
    "unknown";
  const iface = asString(row.interface) || asString(row.port);
  const queue = asString(row.queue);
  const subsystem = asString(row.subsystem) || "lanz_queue";
  const lanzQueue = asNonNegNumber(row.lanz_queue);
  const lanzLatency = asNonNegNumber(row.lanz_latency);
  const queueDrops = asNonNegNumber(row.queue_drops ?? row.dropPktCount);
  const pfcCount = asNonNegNumber(row.pfc_count);
  const ecnCount = asNonNegNumber(row.ecn_count);

  const hasTelemetry =
    lanzQueue !== undefined ||
    lanzLatency !== undefined ||
    queueDrops !== undefined ||
    pfcCount !== undefined ||
    ecnCount !== undefined;

  const nonCounterFlagged =
    (lanzQueue !== undefined && lanzQueue > 0) ||
    (lanzLatency !== undefined && lanzLatency > 0);
  const flagged = nonCounterFlagged;

  const interfaceOrQueue =
    iface && queue ? `${iface} (${queue})` : iface || queue || undefined;

  const nativeDetails: string[] = [
    "qualification: Unqualified (Arista Telemetry TA 1918 archive not verified)",
  ];
  if (iface) nativeDetails.push(`interface: ${iface}`);
  if (queue) nativeDetails.push(`queue: ${queue}`);
  if (lanzQueue !== undefined)
    nativeDetails.push(`lanz_queue: ${lanzQueue} entries`);
  if (lanzLatency !== undefined) {
    nativeDetails.push(`lanz_latency: ${lanzLatency} ns`);
  }
  if (queueDrops !== undefined) {
    nativeDetails.push(`queue_drops: ${queueDrops}`);
  }
  if (pfcCount !== undefined) nativeDetails.push(`pfc_count: ${pfcCount}`);
  if (ecnCount !== undefined) nativeDetails.push(`ecn_count: ${ecnCount}`);

  const signalCount =
    lanzQueue ?? queueDrops ?? pfcCount ?? ecnCount ?? lanzLatency;
  const signalLabel = !hasTelemetry
    ? "Not covered"
    : lanzQueue !== undefined
      ? "LANZ queue"
      : lanzLatency !== undefined
        ? "LANZ latency"
        : queueDrops !== undefined
          ? "Queue drops"
          : pfcCount !== undefined
            ? "PFC"
            : "ECN";

  return {
    sourceKind: "arista_lanz",
    sourceLabel: SOURCE_KIND_LABELS.arista_lanz,
    unqualified: true,
    sourcetype,
    timestamp,
    fabric,
    switchName,
    subsystem,
    ...(interfaceOrQueue ? { interfaceOrQueue } : {}),
    ...(pfcCount !== undefined ? { pfcCount } : {}),
    ...(ecnCount !== undefined ? { ecnCount } : {}),
    ...(queueDrops !== undefined ? { queueDrops } : {}),
    ...(lanzQueue !== undefined ? { lanzQueue } : {}),
    ...(lanzLatency !== undefined ? { lanzLatency } : {}),
    hasCongestionTelemetry: hasTelemetry,
    flagged,
    ...(nonCounterFlagged ? { nonCounterFlagged: true } : {}),
    signalLabel,
    ...(signalCount !== undefined ? { signalCount } : {}),
    nativeDetails,
  };
}

function buildSparklineBuckets(
  events: readonly NormalizedFabricCongestionEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedFabricCongestionEvent) => number | undefined,
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const sums = new Array<number>(buckets).fill(0);
  const seen = new Array<boolean>(buckets).fill(false);
  for (const ev of events) {
    const val = extract(ev);
    if (val === undefined) continue;
    const ts = ev.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    sums[idx] += val;
    seen[idx] = true;
  }
  const activeBuckets = seen.filter(Boolean).length;
  return activeBuckets >= 2 ? sums : [];
}

function sumDefined(
  values: readonly (number | undefined)[],
): number | undefined {
  let sum = 0;
  let seen = false;
  for (const v of values) {
    if (v !== undefined) {
      sum += v;
      seen = true;
    }
  }
  return seen ? sum : undefined;
}

function maxDefined(
  values: readonly (number | undefined)[],
): number | undefined {
  let max: number | undefined;
  for (const v of values) {
    if (v !== undefined && (max === undefined || v > max)) {
      max = v;
    }
  }
  return max;
}

const MSO_IFACE_NOT_APPLICABLE_DETAIL =
  "MSO / NDO site-health telemetry does not carry interface fields; interface filter is not applicable (not covered).";

interface CounterDeltaResult {
  value?: number;
  reset: boolean;
  singleSample?: boolean;
  missingEntityKey?: boolean;
}

/**
 * Computes per-entity cumulative counter delta (`max - min` across monotonic
 * polls when >= 2 polls exist). A single counter sample cannot establish a
 * window delta and returns `{ value: undefined, reset: false, singleSample: true }`
 * so lifetime counters are never treated as new events in the UTC window.
 * Counter samples missing an entity key (`interfaceOrQueue`) are skipped rather
 * than merged under `""` so distinct entities cannot interleave into false resets.
 * If any chronological step decreases (counter reset), treats it as a reset
 * and uses the post-reset latest value with `reset: true`.
 */
function computeGroupCounterDelta(
  events: readonly NormalizedFabricCongestionEvent[],
  extract: (ev: NormalizedFabricCongestionEvent) => number | undefined,
): CounterDeltaResult | undefined {
  const byEntity = new Map<
    string,
    { timestamp: number; idx: number; value: number }[]
  >();
  let anyMissingEntityKey = false;
  events.forEach((ev, idx) => {
    const val = extract(ev);
    if (val === undefined) return;
    if (!ev.interfaceOrQueue) {
      anyMissingEntityKey = true;
      return;
    }
    const list = byEntity.get(ev.interfaceOrQueue) ?? [];
    list.push({ timestamp: ev.timestamp, idx, value: val });
    byEntity.set(ev.interfaceOrQueue, list);
  });
  if (byEntity.size === 0 && !anyMissingEntityKey) return undefined;
  if (byEntity.size === 0) {
    return { value: undefined, reset: false, missingEntityKey: true };
  }

  let total = 0;
  let anyReset = false;
  let anySingleSample = false;
  let hasMultiSample = false;
  for (const samples of byEntity.values()) {
    samples.sort((a, b) => a.timestamp - b.timestamp || a.idx - b.idx);
    if (samples.length === 1) {
      anySingleSample = true;
      continue;
    }
    hasMultiSample = true;
    let reset = false;
    for (let i = 1; i < samples.length; i += 1) {
      if (samples[i].value < samples[i - 1].value) {
        reset = true;
        break;
      }
    }
    if (reset) {
      anyReset = true;
      total += samples[samples.length - 1].value;
    } else {
      total += samples[samples.length - 1].value - samples[0].value;
    }
  }
  if (!hasMultiSample) {
    return {
      value: undefined,
      reset: false,
      ...(anySingleSample ? { singleSample: true } : {}),
      ...(anyMissingEntityKey ? { missingEntityKey: true } : {}),
    };
  }
  return {
    value: total,
    reset: anyReset,
    ...(anySingleSample ? { singleSample: true } : {}),
    ...(anyMissingEntityKey ? { missingEntityKey: true } : {}),
  };
}

/**
 * Pure aggregation of normalized isolated-domain fabric congestion events into
 * KPI tiles, Fabric/Switch × Subsystem HeatMatrix, Congestion SwimlaneTimeline,
 * and a single-sentence verdict above the fold.
 */
export function buildFabricCongestionAnalysis(options: {
  events: readonly {
    event: NormalizedFabricCongestionEvent;
    indexName: string;
  }[];
  thresholds: ResolvedFabricCongestionThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
}): FabricCongestionInvestigationResult {
  const { events, thresholds, earliest, latest, outcomes, capped } = options;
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
    const hasRealUnavailable = outcomes.some(
      (o) =>
        o.state === "unavailable" &&
        o.detail !== MSO_IFACE_NOT_APPLICABLE_DETAIL,
    );
    if (hasRealUnavailable) {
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
          outcomes.find(
            (o) =>
              o.state === "unavailable" &&
              o.detail !== MSO_IFACE_NOT_APPLICABLE_DETAIL,
          )?.detail ?? "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before fabric congestion events could be confirmed.",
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
          "Search hit row cap with zero matching congestion rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (outcomes.some((o) => o.detail === MSO_IFACE_NOT_APPLICABLE_DETAIL)) {
      return {
        verdict: MSO_IFACE_NOT_APPLICABLE_DETAIL,
        verdictStatus: "not_covered",
        coverageStatus: "not_covered",
        coverageLabel: "Not covered",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped: false,
        bannerState: "empty",
        bannerReason: MSO_IFACE_NOT_APPLICABLE_DETAIL,
        checkedAt: nowSec,
      };
    }
    return {
      verdict: "No fabric congestion observed in configured sources.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel: "None observed",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      outcomes,
      capped: false,
      bannerState: "empty",
      bannerReason:
        "No matching congestion, PFC/ECN, B2B-zero, or LANZ events observed in configured sources for this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    id: string;
    sourceKind: FabricCongestionConcreteKind;
    sourceLabel: string;
    unqualified: boolean;
    fabric: string;
    switchName: string;
    subsystem: string;
    indexName: string;
    events: NormalizedFabricCongestionEvent[];
  }

  const groups = new Map<string, GroupBucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeFabricCongestionRowId(
      ev.sourceKind,
      ev.fabric,
      ev.switchName,
      ev.subsystem,
    );
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      groups.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        unqualified: ev.unqualified,
        fabric: ev.fabric,
        switchName: ev.switchName,
        subsystem: ev.subsystem,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: FabricCongestionRow[] = [];
  const singleSampleRowIds = new Set<string>();
  const missingEntityRowIds = new Set<string>();
  for (const group of groups.values()) {
    const pfcRes = computeGroupCounterDelta(group.events, (e) => e.pfcCount);
    const ecnRes = computeGroupCounterDelta(group.events, (e) => e.ecnCount);
    const b2bRes = computeGroupCounterDelta(
      group.events,
      (e) => e.b2bZeroCount,
    );
    const txWaitTicks = maxDefined(group.events.map((e) => e.txWaitTicks));
    const creditLossCount = maxDefined(
      group.events.map((e) => e.creditLossCount),
    );
    const pauseRes = computeGroupCounterDelta(
      group.events,
      (e) => e.pauseFrames,
    );
    const dropsRes = computeGroupCounterDelta(
      group.events,
      (e) => e.queueDrops,
    );

    const pfcCount = pfcRes?.value;
    const ecnCount = ecnRes?.value;
    const b2bZeroCount = b2bRes?.value;
    const pauseOrDropCount =
      pauseRes?.value === undefined && dropsRes?.value === undefined
        ? undefined
        : (pauseRes?.value ?? 0) + (dropsRes?.value ?? 0);
    const lanzQueue = maxDefined(group.events.map((e) => e.lanzQueue));
    const lanzLatency = maxDefined(group.events.map((e) => e.lanzLatency));

    const anyCounterReset = Boolean(
      pfcRes?.reset ||
      ecnRes?.reset ||
      b2bRes?.reset ||
      pauseRes?.reset ||
      dropsRes?.reset,
    );
    const anySingleSampleCounter = Boolean(
      pfcRes?.singleSample ||
      ecnRes?.singleSample ||
      b2bRes?.singleSample ||
      pauseRes?.singleSample ||
      dropsRes?.singleSample,
    );
    const anyMissingEntityKey = Boolean(
      pfcRes?.missingEntityKey ||
      ecnRes?.missingEntityKey ||
      b2bRes?.missingEntityKey ||
      pauseRes?.missingEntityKey ||
      dropsRes?.missingEntityKey,
    );
    if (anySingleSampleCounter) {
      singleSampleRowIds.add(group.id);
    }
    if (anyMissingEntityKey) {
      missingEntityRowIds.add(group.id);
    }

    const hasCongestionTelemetry = group.events.some(
      (e) => e.hasCongestionTelemetry,
    );
    const nonCounterFlagged = group.events.some((e) => e.nonCounterFlagged);
    const counterFlagged =
      (pfcCount !== undefined && pfcCount >= thresholds.pfcWarnCount) ||
      (ecnCount !== undefined && ecnCount >= thresholds.ecnWarnCount) ||
      (b2bZeroCount !== undefined &&
        b2bZeroCount >= thresholds.b2bZeroWarnCount) ||
      (txWaitTicks !== undefined &&
        txWaitTicks >= thresholds.b2bZeroWarnCount) ||
      (creditLossCount !== undefined && creditLossCount >= 1) ||
      (pauseOrDropCount !== undefined && pauseOrDropCount >= 1);
    const anyFlagged = nonCounterFlagged || counterFlagged;

    let status: ProtocolStatus;
    if (!hasCongestionTelemetry) {
      status = "not_covered";
    } else if (anyFlagged) {
      status = "attention";
    } else if (
      anyCounterReset ||
      anySingleSampleCounter ||
      anyMissingEntityKey
    ) {
      status = "unknown";
    } else {
      status = "ok";
    }

    const leadEvent =
      group.events.find((e) => e.nonCounterFlagged) ??
      group.events.find((e) => e.flagged) ??
      group.events.find((e) => e.hasCongestionTelemetry) ??
      group.events[0];

    const hasUnknownCounterDelta =
      (anySingleSampleCounter || anyCounterReset || anyMissingEntityKey) &&
      pfcCount === undefined &&
      ecnCount === undefined &&
      b2bZeroCount === undefined &&
      pauseOrDropCount === undefined &&
      txWaitTicks === undefined &&
      creditLossCount === undefined &&
      lanzQueue === undefined &&
      lanzLatency === undefined;
    const signalCount = hasUnknownCounterDelta
      ? undefined
      : (pfcCount ??
        ecnCount ??
        b2bZeroCount ??
        txWaitTicks ??
        creditLossCount ??
        pauseOrDropCount ??
        lanzQueue ??
        lanzLatency ??
        maxDefined(group.events.map((e) => e.signalCount)));

    const rowReasons: string[] = [];
    if (!hasCongestionTelemetry) {
      rowReasons.push(
        `${group.sourceLabel}: subsystem "${group.subsystem}" does not report congestion, PFC/ECN, B2B-zero, or queue-drop counters.`,
      );
    } else if (anyFlagged) {
      if (pfcCount !== undefined && pfcCount >= thresholds.pfcWarnCount) {
        rowReasons.push(
          `PFC pause count ${formatCount(pfcCount)} >= warn threshold (${thresholds.pfcWarnCount}).`,
        );
      }
      if (ecnCount !== undefined && ecnCount >= thresholds.ecnWarnCount) {
        rowReasons.push(
          `ECN mark count ${formatCount(ecnCount)} >= warn threshold (${thresholds.ecnWarnCount}).`,
        );
      }
      if (
        b2bZeroCount !== undefined &&
        b2bZeroCount >= thresholds.b2bZeroWarnCount
      ) {
        rowReasons.push(
          `B2B credit-zero count ${formatCount(b2bZeroCount)} >= warn threshold (${thresholds.b2bZeroWarnCount}).`,
        );
      }
      if (
        txWaitTicks !== undefined &&
        txWaitTicks >= thresholds.b2bZeroWarnCount
      ) {
        rowReasons.push(
          `MDS txWait ${formatCount(txWaitTicks)} ticks (${formatCount(txWaitTicks * 2.5)} µs) >= warn threshold (${thresholds.b2bZeroWarnCount}).`,
        );
      }
      if (creditLossCount !== undefined && creditLossCount >= 1) {
        rowReasons.push(
          `MDS credit loss observed (${formatCount(creditLossCount)} ${creditLossCount === 1 ? "event" : "events"}).`,
        );
      }
      if (pauseOrDropCount !== undefined && pauseOrDropCount >= 1) {
        rowReasons.push(
          `Pause / queue drops observed (${formatCount(pauseOrDropCount)}).`,
        );
      }
      if (!rowReasons.length) {
        rowReasons.push(
          `${group.sourceLabel}: ${leadEvent.signalLabel} observed on ${group.switchName}.`,
        );
      }
    } else if (anyCounterReset) {
      rowReasons.push(
        "Counter reset detected during window; pre-reset delta is unknown (using post-reset latest value).",
      );
    } else if (anyMissingEntityKey) {
      rowReasons.push(
        "Counter entity identity (interface or queue) is missing; window delta cannot be computed without interleaving series (delta unknown).",
      );
    } else if (anySingleSampleCounter) {
      rowReasons.push(
        "Single counter sample observed; two or more polls are required to compute a window delta (delta unknown).",
      );
    } else {
      rowReasons.push(
        `${group.sourceLabel}: ${leadEvent.signalLabel} within configured thresholds.`,
      );
    }
    if (anyCounterReset && anyFlagged) {
      rowReasons.push(
        "Counter reset detected during window; using post-reset latest value.",
      );
    }
    if (anySingleSampleCounter && anyFlagged) {
      rowReasons.push(
        "Some counter entities had only a single sample; their window delta is unknown.",
      );
    }
    if (anyMissingEntityKey && (anyFlagged || anyCounterReset)) {
      rowReasons.push(
        "Some counter samples lacked an interface or queue identity; their window delta was skipped (unknown).",
      );
    }
    if (group.unqualified) {
      rowReasons.push(
        "Unqualified source: Splunkbase Arista Telemetry TA (1918) archive is not yet verified.",
      );
    }

    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);
    const interfaceOrQueue = group.events.find(
      (e) => e.interfaceOrQueue,
    )?.interfaceOrQueue;
    const vsan = group.events.find((e) => e.vsan)?.vsan;

    rows.push({
      id: group.id,
      attention: status === "attention",
      sourceKind: group.sourceKind,
      sourceLabel: group.sourceLabel,
      unqualified: group.unqualified,
      fabric: group.fabric,
      switchName: group.switchName,
      subsystem: group.subsystem,
      ...(interfaceOrQueue ? { interfaceOrQueue } : {}),
      ...(vsan ? { vsan } : {}),
      signalLabel: leadEvent.signalLabel,
      ...(signalCount !== undefined ? { signalCount } : {}),
      ...(pfcCount !== undefined ? { pfcCount } : {}),
      ...(ecnCount !== undefined ? { ecnCount } : {}),
      ...(b2bZeroCount !== undefined ? { b2bZeroCount } : {}),
      ...(txWaitTicks !== undefined ? { txWaitTicks } : {}),
      ...(creditLossCount !== undefined ? { creditLossCount } : {}),
      ...(pauseOrDropCount !== undefined ? { pauseOrDropCount } : {}),
      ...(lanzQueue !== undefined ? { lanzQueue } : {}),
      ...(lanzLatency !== undefined ? { lanzLatency } : {}),
      hasCongestionTelemetry,
      eventCount: group.events.length,
      sourcetypes,
      nativeDetails,
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  const statusRank: Record<ProtocolStatus, number> = {
    attention: 0,
    unknown: 1,
    not_covered: 2,
    ok: 3,
    none_observed: 4,
  };
  rows.sort((a, b) => {
    const sr = statusRank[a.status] - statusRank[b.status];
    if (sr !== 0) return sr;
    const sc = (b.signalCount ?? -1) - (a.signalCount ?? -1);
    if (sc !== 0) return sc;
    return (
      a.fabric.localeCompare(b.fabric) ||
      a.switchName.localeCompare(b.switchName) ||
      a.subsystem.localeCompare(b.subsystem)
    );
  });

  // 4 single-metric KPIs with units — missing telemetry renders "Not covered" (never synthetic 0)
  // Computed from per-entity delta rows so cumulative polls are never summed across polls.
  const allEvents = events.map((e) => e.event);
  const totalPfc = sumDefined(rows.map((r) => r.pfcCount));
  const totalEcn = sumDefined(rows.map((r) => r.ecnCount));
  const totalB2b = sumDefined(rows.map((r) => r.b2bZeroCount));
  const totalTxWait = sumDefined(rows.map((r) => r.txWaitTicks));
  const totalCreditLoss = sumDefined(rows.map((r) => r.creditLossCount));
  const totalPauseDrops = sumDefined(rows.map((r) => r.pauseOrDropCount));

  const pfcSpark =
    totalPfc !== undefined
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) => e.pfcCount)
      : [];
  const ecnSpark =
    totalEcn !== undefined
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) => e.ecnCount)
      : [];
  const b2bSpark =
    totalB2b !== undefined
      ? buildSparklineBuckets(
          allEvents,
          earliest,
          latest,
          (e) => e.b2bZeroCount,
        )
      : [];
  const txWaitSpark =
    totalTxWait !== undefined
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) => e.txWaitTicks)
      : [];
  const creditLossSpark =
    totalCreditLoss !== undefined
      ? buildSparklineBuckets(
          allEvents,
          earliest,
          latest,
          (e) => e.creditLossCount,
        )
      : [];
  const pauseDropSpark =
    totalPauseDrops !== undefined
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
          e.pauseFrames === undefined && e.queueDrops === undefined
            ? undefined
            : (e.pauseFrames ?? 0) + (e.queueDrops ?? 0),
        )
      : [];

  const capPrefix = capped ? "≥ " : "";
  const capHintSuffix = capped ? " (lower bound; sample capped)" : "";

  const slot3Kpi: ProtocolKpi =
    totalB2b !== undefined || totalTxWait === undefined
      ? {
          id: "b2b-zero",
          label: "B2B Zero",
          value:
            totalB2b !== undefined
              ? `${capPrefix}${formatCount(totalB2b)}`
              : "Not covered",
          ...(totalB2b !== undefined
            ? { unit: totalB2b === 1 ? "event" : "events" }
            : {}),
          status:
            totalB2b === undefined
              ? "not_covered"
              : totalB2b >= thresholds.b2bZeroWarnCount
                ? "attention"
                : "ok",
          ...(capped ? { hint: `B2B credit-zero delta${capHintSuffix}` } : {}),
          ...(b2bSpark.length ? { sparkline: b2bSpark } : {}),
        }
      : {
          id: "mds-tx-wait",
          label: "MDS txWait",
          value: `${capPrefix}${formatCount(totalTxWait)}`,
          unit: "2.5µs ticks",
          hint: `MDS FC transmit-wait (${formatCount(totalTxWait * 2.5)} µs total)${capHintSuffix}`,
          status:
            totalTxWait >= thresholds.b2bZeroWarnCount ? "attention" : "ok",
          ...(txWaitSpark.length ? { sparkline: txWaitSpark } : {}),
        };

  const slot4Kpi: ProtocolKpi =
    totalPauseDrops !== undefined || totalCreditLoss === undefined
      ? {
          id: "pause-drops",
          label: "Pause / Drops",
          value:
            totalPauseDrops !== undefined
              ? `${capPrefix}${formatCount(totalPauseDrops)}`
              : "Not covered",
          ...(totalPauseDrops !== undefined
            ? { unit: totalPauseDrops === 1 ? "pkt" : "pkts" }
            : {}),
          status:
            totalPauseDrops === undefined
              ? "not_covered"
              : totalPauseDrops >= 1
                ? "attention"
                : "ok",
          ...(capped ? { hint: `Pause and drop delta${capHintSuffix}` } : {}),
          ...(pauseDropSpark.length ? { sparkline: pauseDropSpark } : {}),
        }
      : {
          id: "mds-credit-loss",
          label: "MDS Credit Loss",
          value: `${capPrefix}${formatCount(totalCreditLoss)}`,
          unit: totalCreditLoss === 1 ? "event" : "events",
          status: totalCreditLoss >= 1 ? "attention" : "ok",
          ...(capped ? { hint: `MDS credit loss events${capHintSuffix}` } : {}),
          ...(creditLossSpark.length ? { sparkline: creditLossSpark } : {}),
        };

  const kpis: ProtocolKpi[] = [
    {
      id: "pfc-count",
      label: "PFC Frames",
      value:
        totalPfc !== undefined
          ? `${capPrefix}${formatCount(totalPfc)}`
          : "Not covered",
      ...(totalPfc !== undefined
        ? { unit: totalPfc === 1 ? "frame" : "frames" }
        : {}),
      status:
        totalPfc === undefined
          ? "not_covered"
          : totalPfc >= thresholds.pfcWarnCount
            ? "attention"
            : "ok",
      ...(capped ? { hint: `PFC pause frame delta${capHintSuffix}` } : {}),
      ...(pfcSpark.length ? { sparkline: pfcSpark } : {}),
    },
    {
      id: "ecn-count",
      label: "ECN Marks",
      value:
        totalEcn !== undefined
          ? `${capPrefix}${formatCount(totalEcn)}`
          : "Not covered",
      ...(totalEcn !== undefined
        ? { unit: totalEcn === 1 ? "mark" : "marks" }
        : {}),
      status:
        totalEcn === undefined
          ? "not_covered"
          : totalEcn >= thresholds.ecnWarnCount
            ? "attention"
            : "ok",
      ...(capped ? { hint: `ECN marked packet delta${capHintSuffix}` } : {}),
      ...(ecnSpark.length ? { sparkline: ecnSpark } : {}),
    },
    slot3Kpi,
    slot4Kpi,
  ];

  // HeatMatrix: Fabric / Switch × Subsystem
  const rowOrder = new Map<string, { attention: boolean; rank: number }>();
  const colSet = new Set<string>();
  const rowLabelFor = (r: FabricCongestionRow) =>
    `${r.fabric} · ${r.switchName}`;

  for (const r of rows) {
    const label = rowLabelFor(r);
    const prev = rowOrder.get(label) ?? { attention: false, rank: 4 };
    prev.attention = prev.attention || r.attention;
    prev.rank = Math.min(prev.rank, statusRank[r.status]);
    rowOrder.set(label, prev);
    colSet.add(r.subsystem);
  }
  const matrixRows = [...rowOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        a[1].rank - b[1].rank ||
        a[0].localeCompare(b[0]),
    )
    .map(([label]) => label);
  const matrixCols = [...colSet].sort((a, b) => a.localeCompare(b));

  const cellBuckets = new Map<string, FabricCongestionRow[]>();
  for (const r of rows) {
    const key = `${rowLabelFor(r)}\0${r.subsystem}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }
  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellBuckets.values()) {
    const lead = groupRows[0];
    const rowStatus = groupRows.some((r) => r.status === "attention")
      ? "attention"
      : groupRows.some((r) => r.status === "unknown")
        ? "unknown"
        : groupRows.some((r) => r.status === "ok")
          ? "ok"
          : "not_covered";
    const totalVal = sumDefined(groupRows.map((r) => r.signalCount));
    const cellValue =
      rowStatus === "not_covered"
        ? "Not covered"
        : totalVal !== undefined
          ? formatCount(totalVal)
          : lead.signalLabel;
    matrixCells.push({
      row: rowLabelFor(lead),
      col: lead.subsystem,
      status: rowStatus,
      value: cellValue,
      ...(totalVal !== undefined ? { count: totalVal } : {}),
      detail: groupRows
        .map((r) => `${r.sourceLabel}: ${r.reasons[0] ?? r.signalLabel}`)
        .join("; "),
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline grouped by isolated source domain & switch
  const rowStatusById = new Map(rows.map((r) => [r.id, r.status]));
  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event }, idx) => {
      const rowId = makeFabricCongestionRowId(
        event.sourceKind,
        event.fabric,
        event.switchName,
        event.subsystem,
      );
      const rowStatus = rowStatusById.get(rowId);
      const kind: ProtocolTimelineEvent["kind"] = !event.hasCongestionTelemetry
        ? "info"
        : event.nonCounterFlagged || rowStatus === "attention"
          ? "attention"
          : rowStatus === "unknown"
            ? "info"
            : "ok";
      const valText =
        event.signalCount !== undefined && rowStatus !== "unknown"
          ? ` (${formatCount(event.signalCount)})`
          : "";
      return {
        id: `${rowId}\u001f${idx}`,
        lane: `${event.sourceLabel} · ${event.switchName}`,
        timestamp: event.timestamp,
        kind,
        label: `${event.subsystem}: ${event.signalLabel}${valText}`,
        detail: `${event.fabric} · ${event.switchName}`,
      };
    });

  // Single-sentence plain-language verdict above the fold
  const flaggedRows = rows.filter((r) => r.status === "attention");
  const unknownRows = rows.filter((r) => r.status === "unknown");
  const notCoveredRows = rows.filter((r) => r.status === "not_covered");
  const coveredRows = rows.filter((r) => r.hasCongestionTelemetry);
  const anyUnqualified = rows.some((r) => r.unqualified);
  const anySingleSampleGroup = unknownRows.some((r) =>
    singleSampleRowIds.has(r.id),
  );
  const anyMissingKeyGroup = unknownRows.some((r) =>
    missingEntityRowIds.has(r.id),
  );

  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (flaggedRows.length > 0) {
    const domains = [...new Set(flaggedRows.map((r) => r.sourceLabel))].slice(
      0,
      2,
    );
    const noun = flaggedRows.length === 1 ? "subsystem" : "subsystems";
    verdict = `Fabric congestion or elevated counters detected across ${flaggedRows.length} ${noun} (${domains.join(", ")}).`;
    verdictStatus = "attention";
  } else if (unknownRows.length > 0) {
    verdict = anyMissingKeyGroup
      ? `Counter entity identity missing on ${unknownRows.length} fabric ${unknownRows.length === 1 ? "subsystem" : "subsystems"}; window delta is unknown.`
      : anySingleSampleGroup
        ? `Single counter sample on ${unknownRows.length} fabric ${unknownRows.length === 1 ? "subsystem" : "subsystems"}; two or more polls are required to compute a window delta.`
        : `Counter reset detected on ${unknownRows.length} fabric ${unknownRows.length === 1 ? "subsystem" : "subsystems"}; pre-reset delta is unknown.`;
    verdictStatus = "unknown";
  } else if (coveredRows.length > 0) {
    const uncovNote =
      notCoveredRows.length > 0
        ? ` (${notCoveredRows.length} without congestion telemetry)`
        : "";
    verdict = `All ${coveredRows.length} covered fabric subsystems are within congestion thresholds${uncovNote}.`;
    verdictStatus = "ok";
  } else {
    verdict = `${rows.length} fabric ${rows.length === 1 ? "subsystem" : "subsystems"} reported without congestion, PFC/ECN, or B2B-zero telemetry.`;
    verdictStatus = "not_covered";
  }

  if (anyUnqualified && verdictStatus === "ok") {
    verdict = `${verdict} Arista LANZ remains unqualified.`;
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : coveredRows.length === 0
      ? "not_covered"
      : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    coveredRows.length === 0 && !anyPartial
      ? "Not covered"
      : notCoveredRows.length > 0 && !anyPartial
        ? `${activeCount} ${activeCount === 1 ? "source" : "sources"} · ${notCoveredRows.length} without telemetry`
        : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); congestion visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); congestion visibility is incomplete.`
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
    timelineEvents,
    outcomes,
    capped,
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateFabricCongestionOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

export function resolveSourcesForProfile(
  thresholds: ResolvedFabricCongestionThresholds,
): FabricCongestionConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  if (thresholds.sourcetype) {
    throw new Error(
      'fabric_congestion extra.sourcetype requires an explicit non-"auto" sourceKind.',
    );
  }
  return [
    "nd_congestion",
    "nd_anomalies",
    "mso",
    "hyperfabric",
    "mds",
    "arista_lanz",
  ];
}

export function buildSearchForKind(options: {
  kind: FabricCongestionConcreteKind;
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  switch (options.kind) {
    case "nd_congestion":
      return buildFabricCongestionNdSearch(options);
    case "nd_anomalies":
      return buildFabricCongestionNdAnomaliesSearch(options);
    case "mso":
      return buildFabricCongestionMsoSearch(options);
    case "hyperfabric":
      return buildFabricCongestionHyperfabricSearch(options);
    case "mds":
      return buildFabricCongestionMdsSearch(options);
    case "arista_lanz":
      return buildFabricCongestionAristaLanzSearch(options);
  }
}

/**
 * Executes the on-demand Fabric Congestion & PFC/ECN investigation across
 * configured `fabric_congestion` profiles, running each isolated domain
 * (ACI/ND, MSO, Hyperfabric, MDS SAN, Arista LANZ) as its own bounded search
 * without cross-joins and rechecking `adm_protocol_profiles` fingerprint.
 */
export async function investigateFabricCongestion(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateFabricCongestionOptions = {},
): Promise<FabricCongestionInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "fabric_congestion",
    request.scope,
    request.earliest,
    request.latest,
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
      bannerReason: `No fabric_congestion profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedFabricCongestionEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    const primaryThresholds = resolveFabricCongestionThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveFabricCongestionThresholds(profile);
      const kinds = resolveSourcesForProfile(thresholds);
      const hasIfaceFilter = Boolean(request.filter?.iface?.trim());

      const perKindResults = await Promise.all(
        kinds.map(async (kind) => {
          signal.throwIfAborted();
          if (kind === "mso" && hasIfaceFilter) {
            return {
              kind,
              res: {
                rows: [],
                capped: false,
                outcome: {
                  source: profile.source,
                  profile: profile.id,
                  state: "unavailable" as const,
                  detail: MSO_IFACE_NOT_APPLICABLE_DETAIL,
                  ...(profile.sharedIndexScopes?.length
                    ? { sharedIndexScopes: profile.sharedIndexScopes }
                    : {}),
                },
              },
            };
          }
          const spl = buildSearchForKind({
            kind,
            index: profile.index,
            sourcetype: thresholds.sourcetype,
            filter: request.filter,
            maxRows: 256,
          });
          const res = await runBoundedProtocolSearch(client, {
            lens: "fabric_congestion",
            profile,
            spl,
            earliest: profileRequest.earliest,
            latest: profileRequest.latest,
            signal,
            keySuffix: kind,
          });
          return { kind, res };
        }),
      );

      for (const { kind, res } of perKindResults) {
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeFabricCongestionRow(row, kind, thresholds);
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildFabricCongestionAnalysis({
      events: collected,
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    fabric_congestion: validateFabricCongestionExtra,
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
 * Hub "Check all" summary runner for `fabric_congestion`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeFabricCongestion(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateFabricCongestionOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateFabricCongestion(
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
    lens: "fabric_congestion",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
