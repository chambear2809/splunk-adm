import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
import { ARISTA_1918_SCHEMA_QUALIFIED } from "../../../data/sflowProfile";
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
  MAX_TREND_ENTITIES,
  buildBoundedMstatsSummarySpl,
  buildBoundedMstatsTrendSpl,
  runBoundedMetricsSummary,
  runBoundedMetricsTrend,
  type BoundedMetricsSummaryOptions,
  type BoundedMetricsTrendOptions,
  type MetricFilterClause,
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
  DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
  GNMI_DOM_SCHEMA_QUALIFIED,
  validateOpticsHardwareExtra,
  type OpticsHardwareExtraConfig,
  type OpticsHardwareSourceKind,
  type ResolvedOpticsHardwareThresholds,
} from "./validate";

export {
  DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
  validateOpticsHardwareExtra,
  type OpticsHardwareExtraConfig,
  type OpticsHardwareSourceKind,
  type ResolvedOpticsHardwareThresholds,
};

export type OpticsHardwareConcreteKind = Exclude<
  OpticsHardwareSourceKind,
  "auto"
>;

export const SOURCE_KIND_LABELS: Record<OpticsHardwareConcreteKind, string> = {
  sc4snmp_metrics: "SC4SNMP",
  meraki_optics: "Meraki",
  catalyst_health: "Catalyst Center",
  arista_dom: "Arista (Unqualified)",
  gnmi_dom: "gNMI DOM (Unqualified)",
};

export const OPTICS_HARDWARE_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "device",
  "serial",
  "interface",
  "ifName",
  "ifAlias",
  "ifIndex",
  "entPhysicalName",
  "entPhysicalDescr",
  "entPhySensorValue",
  "entPhySensorType",
  "entPhySensorScale",
  "entPhySensorPrecision",
  "entPhySensorOperStatus",
  "transceiver",
  "dom_tx_power",
  "dom_rx_power",
  "dom_temp",
  "dom_voltage",
  "psu_status",
  "fan_status",
  "cpu_pct",
  "mem_pct",
  "category",
  "severity_id",
  "mnemonics",
  "descr",
  "metric_name",
] as const;

export const SC4SNMP_OPTICS_SENSOR_METRICS = [
  {
    metric: "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue",
    agg: "latest",
    alias: "entPhySensorValue",
  },
  {
    metric: "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorType",
    agg: "latest",
    alias: "entPhySensorType",
  },
  {
    metric: "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorScale",
    agg: "latest",
    alias: "entPhySensorScale",
  },
  {
    metric: "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorPrecision",
    agg: "latest",
    alias: "entPhySensorPrecision",
  },
  {
    metric: "sc4snmp.ENTITY-SENSOR-MIB.entPhySensorOperStatus",
    agg: "latest",
    alias: "entPhySensorOperStatus",
  },
] as const;

export const SC4SNMP_CISCO_SENSOR_METRICS = [
  {
    metric: "sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorValue",
    agg: "latest",
    alias: "entPhySensorValue",
  },
  {
    metric: "sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorType",
    agg: "latest",
    alias: "entPhySensorType",
  },
  {
    metric: "sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorScale",
    agg: "latest",
    alias: "entPhySensorScale",
  },
  {
    metric: "sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorPrecision",
    agg: "latest",
    alias: "entPhySensorPrecision",
  },
  {
    metric: "sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorStatus",
    agg: "latest",
    alias: "entPhySensorOperStatus",
  },
] as const;

export const SC4SNMP_CHASSIS_METRICS = [
  {
    metric: "sc4snmp.CISCO-ENVMON-MIB.ciscoEnvMonSupplyState",
    agg: "latest",
    alias: "psu_status",
  },
  {
    metric: "sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad",
    agg: "avg",
    alias: "cpu_pct",
  },
  {
    metric: "sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed",
    agg: "latest",
    alias: "hr_storage_used",
  },
  {
    metric: "sc4snmp.HOST-RESOURCES-MIB.hrStorageSize",
    agg: "latest",
    alias: "hr_storage_size",
  },
] as const;

/** RFC 3433 EntitySensorDataScale enum (1=yocto .. 9=units .. 17=yotta). */
export const ENTITY_SENSOR_SCALE_TABLE: Readonly<
  Record<number, { name: string; exponent: number }>
> = {
  1: { name: "yocto", exponent: -24 },
  2: { name: "zepto", exponent: -21 },
  3: { name: "atto", exponent: -18 },
  4: { name: "femto", exponent: -15 },
  5: { name: "pico", exponent: -12 },
  6: { name: "nano", exponent: -9 },
  7: { name: "micro", exponent: -6 },
  8: { name: "milli", exponent: -3 },
  9: { name: "units", exponent: 0 },
  10: { name: "kilo", exponent: 3 },
  11: { name: "mega", exponent: 6 },
  12: { name: "giga", exponent: 9 },
  13: { name: "tera", exponent: 12 },
  // RFC 3433 Section 3 EntitySensorDataScale enum places exa(14) before peta(15);
  // SI exponents are exa = 10^18 and peta = 10^15.
  14: { name: "exa", exponent: 18 },
  15: { name: "peta", exponent: 15 },
  16: { name: "zetta", exponent: 21 },
  17: { name: "yotta", exponent: 24 },
};

const SCALE_NAME_TO_CODE = new Map<string, number>(
  Object.entries(ENTITY_SENSOR_SCALE_TABLE).map(([code, meta]) => [
    meta.name,
    Number(code),
  ]),
);

export interface EntPhySensorConversionResult {
  covered: boolean;
  rawValue?: number;
  scaleCode?: number;
  scaleName?: string;
  scaleExponent?: number;
  precision?: number;
  effectiveExponent?: number;
  scaledValue?: number;
  unit?: "dBm" | "W" | "°C" | "V" | "RPM" | "raw";
  dbm?: number;
  los?: boolean;
  tempC?: number;
  volts?: number;
  missingReason?: string;
}

export function resolveOpticsHardwareThresholds(
  profile?: BaseProtocolProfile,
): ResolvedOpticsHardwareThresholds {
  const extra = profile?.extra as OpticsHardwareExtraConfig | undefined;
  const sourceKind: OpticsHardwareSourceKind =
    extra?.sourceKind === "sc4snmp_metrics" ||
    extra?.sourceKind === "arista_dom" ||
    extra?.sourceKind === "meraki_optics" ||
    extra?.sourceKind === "catalyst_health" ||
    extra?.sourceKind === "gnmi_dom" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_OPTICS_HARDWARE_THRESHOLDS.sourceKind;

  const parseIntOrDefault = (
    val: unknown,
    min: number,
    max: number,
    fallback: number,
  ): number =>
    typeof val === "number" && Number.isInteger(val) && val >= min && val <= max
      ? val
      : fallback;

  return {
    sourceKind,
    rxWarnDbm: parseIntOrDefault(
      extra?.rxWarnDbm,
      -40,
      10,
      DEFAULT_OPTICS_HARDWARE_THRESHOLDS.rxWarnDbm,
    ),
    txWarnDbm: parseIntOrDefault(
      extra?.txWarnDbm,
      -40,
      10,
      DEFAULT_OPTICS_HARDWARE_THRESHOLDS.txWarnDbm,
    ),
    tempWarnC: parseIntOrDefault(
      extra?.tempWarnC,
      1,
      120,
      DEFAULT_OPTICS_HARDWARE_THRESHOLDS.tempWarnC,
    ),
    cpuWarnPct: parseIntOrDefault(
      extra?.cpuWarnPct,
      1,
      100,
      DEFAULT_OPTICS_HARDWARE_THRESHOLDS.cpuWarnPct,
    ),
    memWarnPct: parseIntOrDefault(
      extra?.memWarnPct,
      1,
      100,
      DEFAULT_OPTICS_HARDWARE_THRESHOLDS.memWarnPct,
    ),
  };
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeOpticsHardwareRowId(
  sourceKind: OpticsHardwareConcreteKind,
  device: string,
  subsystem: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const sanitized = `${sourceKind}__${cleanPart(device)}__${cleanPart(subsystem)}`;
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `oh_${sanitized}`;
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

function asObject(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

export function parseEntitySensorScale(
  raw: unknown,
): { code: number; name: string; exponent: number } | undefined {
  const num = asFiniteNumber(raw);
  if (num !== undefined && Number.isInteger(num)) {
    const entry = ENTITY_SENSOR_SCALE_TABLE[num];
    if (entry) return { code: num, name: entry.name, exponent: entry.exponent };
    return undefined;
  }
  const text = asString(raw).toLowerCase();
  if (!text) return undefined;
  const code = SCALE_NAME_TO_CODE.get(text);
  if (code !== undefined) {
    const entry = ENTITY_SENSOR_SCALE_TABLE[code];
    return { code, name: entry.name, exponent: entry.exponent };
  }
  return undefined;
}

export function parseEntitySensorPrecision(raw: unknown): number | undefined {
  const num = asFiniteNumber(raw);
  if (num === undefined || !Number.isInteger(num)) return undefined;
  if (num < -8 || num > 9) return undefined;
  return num;
}

/**
 * Converts RFC 3433 `entPhySensorValue` using `entPhySensorScale` (1..17) and
 * `entPhySensorPrecision` (-8..9): `value * 10^(scaleExponent - precision)`.
 *
 * Fail-closed: if `entPhySensorScale` OR `entPhySensorPrecision` is missing or
 * invalid, returns `{ covered: false }` and NEVER fabricates a synthetic `0 dBm`
 * or `0°C`.
 */
export function convertEntPhySensorReading(options: {
  rawValue: unknown;
  scale: unknown;
  precision: unknown;
  sensorType?: unknown;
  labelHint?: string;
}): EntPhySensorConversionResult {
  const rawValue = asFiniteNumber(options.rawValue);
  if (rawValue === undefined) {
    return {
      covered: false,
      missingReason: "entPhySensorValue missing or non-numeric.",
    };
  }
  const parsedScale = parseEntitySensorScale(options.scale);
  if (!parsedScale) {
    return {
      covered: false,
      rawValue,
      missingReason:
        "entPhySensorScale missing or invalid; optical reading cannot be scaled.",
    };
  }
  const precision = parseEntitySensorPrecision(options.precision);
  if (precision === undefined) {
    return {
      covered: false,
      rawValue,
      scaleCode: parsedScale.code,
      scaleName: parsedScale.name,
      scaleExponent: parsedScale.exponent,
      missingReason:
        "entPhySensorPrecision missing or invalid; optical reading cannot be scaled.",
    };
  }

  const effectiveExponent = parsedScale.exponent - precision;
  const scaledValue =
    Math.round(rawValue * Math.pow(10, effectiveExponent) * 1e9) / 1e9;

  const typeCode = asFiniteNumber(options.sensorType);
  const typeText = asString(options.sensorType).toLowerCase();
  const hint = (options.labelHint ?? "").toLowerCase();

  let unit: EntPhySensorConversionResult["unit"] = "raw";
  let dbm: number | undefined;
  let los: boolean | undefined;
  let tempC: number | undefined;
  let volts: number | undefined;

  if (typeCode === 14 || typeText === "dbm") {
    unit = "dBm";
    dbm = scaledValue;
  } else if (typeCode === 6 || typeText === "watts") {
    unit = "W";
    const mw = scaledValue * 1000;
    if (mw > 0) {
      dbm = Math.round(10 * Math.log10(mw) * 100) / 100;
    } else {
      los = true;
    }
  } else if (typeCode === 8 || typeText === "celsius") {
    unit = "°C";
    tempC = scaledValue;
  } else if (
    typeCode === 3 ||
    typeCode === 4 ||
    typeText === "voltsdc" ||
    typeText === "voltsac" ||
    typeText === "volts"
  ) {
    unit = "V";
    volts = scaledValue;
  } else if (typeCode === 10 || typeText === "rpm") {
    unit = "RPM";
  } else if (
    typeCode === undefined &&
    !typeText &&
    (hint.includes("dbm") ||
      hint.includes("rx power") ||
      hint.includes("tx power") ||
      hint.includes("optical"))
  ) {
    unit = "dBm";
    dbm = scaledValue;
  } else if (typeCode === undefined && !typeText && hint.includes("temp")) {
    unit = "°C";
    tempC = scaledValue;
  } else if (typeCode === undefined && !typeText && hint.includes("volt")) {
    unit = "V";
    volts = scaledValue;
  }

  return {
    covered: true,
    rawValue,
    scaleCode: parsedScale.code,
    scaleName: parsedScale.name,
    scaleExponent: parsedScale.exponent,
    precision,
    effectiveExponent,
    scaledValue,
    unit,
    ...(dbm !== undefined ? { dbm } : {}),
    ...(los ? { los: true } : {}),
    ...(tempC !== undefined ? { tempC } : {}),
    ...(volts !== undefined ? { volts } : {}),
  };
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

function buildMetricsFilterClauses(
  filter: ProtocolFilter | undefined,
  includeIface: boolean,
): MetricFilterClause[] {
  const clauses: MetricFilterClause[] = [];
  if (filter?.device) {
    clauses.push({
      field: "host",
      op: "=",
      values: [filter.device],
    });
  }
  if (includeIface && filter?.iface) {
    const iface = filter.iface.trim();
    if (/^\d+$/.test(iface)) {
      clauses.push({
        field: "ifIndex",
        op: "=",
        values: [iface],
      });
    } else {
      clauses.push({
        field: "ifName",
        op: "=",
        values: [iface],
      });
    }
  }
  return clauses;
}

export function buildOpticsSc4snmpSensorSummaryOptions(options: {
  profile: BaseProtocolProfile;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
  ciscoEntityMib?: boolean;
  rankOrder?: "asc" | "desc";
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const filters = buildMetricsFilterClauses(options.filter, true);
  return {
    lens: "optics_hardware",
    profile: options.profile,
    metrics: options.ciscoEntityMib
      ? SC4SNMP_CISCO_SENSOR_METRICS
      : SC4SNMP_OPTICS_SENSOR_METRICS,
    dimensions: [
      "host",
      "entPhysicalName",
      "entPhysicalDescr",
      "ifName",
      "ifIndex",
    ],
    ...(filters.length ? { filters } : {}),
    rankBy: "entPhySensorValue",
    rankOrder: options.rankOrder ?? "asc",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildOpticsSc4snmpSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
  ciscoEntityMib?: boolean;
  rankOrder?: "asc" | "desc";
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "sc4snmp-optics",
    source: "protocol_optics_hardware",
    lens: "optics_hardware",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "sc4snmp",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildOpticsSc4snmpSensorSummaryOptions({
      profile,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
      ciscoEntityMib: options.ciscoEntityMib,
      rankOrder: options.rankOrder,
    }),
  );
}

export function buildOpticsSc4snmpChassisSummaryOptions(options: {
  profile: BaseProtocolProfile;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const filters = buildMetricsFilterClauses(options.filter, false);
  return {
    lens: "optics_hardware",
    profile: options.profile,
    metrics: SC4SNMP_CHASSIS_METRICS,
    dimensions: [
      "host",
      "entPhysicalName",
      "hrStorageDescr",
      "hrStorageType",
      "ciscoEnvMonSupplyStatusDescr",
    ],
    ...(filters.length ? { filters } : {}),
    rankBy: "cpu_pct",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildOpticsSc4snmpChassisSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "sc4snmp-chassis",
    source: "protocol_optics_hardware",
    lens: "optics_hardware",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "sc4snmp",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildOpticsSc4snmpChassisSummaryOptions({
      profile,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
    }),
  );
}

export function buildOpticsSc4snmpTrendOptions(options: {
  profile: BaseProtocolProfile;
  entityValues: readonly string[];
  earliest: number;
  latest: number;
  maxRows?: number;
}): Omit<BoundedMetricsTrendOptions, "signal" | "keySuffix"> {
  return {
    lens: "optics_hardware",
    profile: options.profile,
    metrics: [
      SC4SNMP_OPTICS_SENSOR_METRICS[0],
      SC4SNMP_CHASSIS_METRICS[0],
      SC4SNMP_CHASSIS_METRICS[1],
    ],
    dimensions: ["host", "entPhysicalName"],
    entityField: "host",
    entityValues: options.entityValues.slice(0, MAX_TREND_ENTITIES),
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildOpticsSc4snmpTrendSpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  entityValues: readonly string[];
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "sc4snmp-optics-trend",
    source: "protocol_optics_hardware",
    lens: "optics_hardware",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "sc4snmp",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsTrendSpl(
    buildOpticsSc4snmpTrendOptions({
      profile,
      entityValues: options.entityValues,
      earliest: options.earliest,
      latest: options.latest,
      maxRows: options.maxRows,
    }),
  );
}

/**
 * Arista Telemetry TA (Splunkbase 1918) optical DOM / table-scale path — UNQUALIFIED.
 * Fail-closed: conservative `arista:eos:optics` sourcetype projecting only
 * pre-allowlisted fields without inventing unextracted metric names.
 */
export function buildOpticsAristaDomSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="arista:eos:optics"`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["device", "host", "serial"],
      ["interface", "ifName", "transceiver"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "optics_hardware",
    OPTICS_HARDWARE_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval device=coalesce(device, host, serial), ` +
    `ifName=coalesce(ifName, interface), ` +
    `entPhysicalName=coalesce(entPhysicalName, transceiver, ifName) ` +
    tableClause
  );
}

/**
 * Meraki optical transceiver & power module JSON search (`KV_MODE=JSON`).
 * Strictly excludes `meraki:wirelessdevicespacketlossbydevice`, `packet_loss`,
 * `http_url`, and nested JSON blobs.
 */
export function buildOpticsMerakiSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `(sourcetype="meraki:portstransceiversreadingshistorybyswitch" OR sourcetype="meraki:powermodulesstatusesbydevice")`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["host", "name", "serial", "device"],
      ["ifName", "interface", "portId", "port.portId", "entPhysicalName"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "optics_hardware",
    OPTICS_HARDWARE_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval _rxIdx=mvfind('readings{}.metric', "^(rxPower|rx_power)$"), ` +
    `_txIdx=mvfind('readings{}.metric', "^(txPower|tx_power|xmitPower)$"), ` +
    `_tempIdx=mvfind('readings{}.metric', "^(temperature|temp)$"), ` +
    `_voltIdx=mvfind('readings{}.metric', "^voltage$") ` +
    `| eval device=coalesce(host, name, serial, device), ` +
    `host=coalesce(host, name, serial, device), ` +
    `serial=coalesce(serial, device), ` +
    `ifName=coalesce(ifName, 'port.portId', portId, interface), ` +
    `transceiver=coalesce(transceiver, 'transceiver.partNumber', 'transceiver.vendor', 'transceiver.serial'), ` +
    `dom_rx_power=coalesce(dom_rx_power, rxPower, if(isnum(_rxIdx), mvindex('readings{}.value', _rxIdx), null())), ` +
    `dom_tx_power=coalesce(dom_tx_power, txPower, if(isnum(_txIdx), mvindex('readings{}.value', _txIdx), null())), ` +
    `dom_temp=coalesce(dom_temp, temperature, if(isnum(_tempIdx), mvindex('readings{}.value', _tempIdx), null())), ` +
    `dom_voltage=coalesce(dom_voltage, voltage, if(isnum(_voltIdx), mvindex('readings{}.value', _voltIdx), null())), ` +
    `psu_status=coalesce(psu_status, mvjoin('slots{}.status', ","), status), ` +
    `entPhysicalName=coalesce(entPhysicalName, mvjoin('slots{}.slot', ","), ifName, transceiver), ` +
    `descr=coalesce(descr, mvjoin('slots{}.model', ","), model), ` +
    `metric_name=coalesce(metric_name, mvjoin('readings{}.metric', ","), metric) ` +
    tableClause
  );
}

/**
 * Cisco Catalyst Center `cisco:dnac:devicehealth` and `cisco:dnac:issue`
 * search for CPU/memory health and hardware/PSU/thermal/optic issues.
 */
export function buildOpticsCatalystSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `(sourcetype="cisco:dnac:devicehealth" OR sourcetype="cisco:dnac:issue")`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["DeviceName", "IpAddress", "DeviceIpAddress", "host", "SerialNumber"],
      ["IssueSpecificEntityValue", "ifName", "interface"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "optics_hardware",
    OPTICS_HARDWARE_PROJECTED_FIELDS,
  );
  const issueTextExpr =
    'lower(coalesce(IssueSpecificName, IssueName, IssueSpecificDescription, IssueSpecificSummary, ""))';
  return (
    `search ${predicates.join(" ")} ` +
    `| where sourcetype!="cisco:dnac:issue" OR (upper(coalesce(IssueStatus, status, ""))!="RESOLVED" AND upper(coalesce(IssueStatus, status, ""))!="IGNORED") ` +
    `| head ${headLimit} ` +
    `| eval device=coalesce(DeviceName, IpAddress, DeviceIpAddress, host), ` +
    `host=coalesce(host, DeviceName, IpAddress, DeviceIpAddress), ` +
    `serial=coalesce(serial, SerialNumber), ` +
    `cpu_pct=coalesce(cpu_pct, CPUUtilization), ` +
    `mem_pct=coalesce(mem_pct, MemoryUtilization), ` +
    `category=coalesce(category, IssueSpecificCategory, IssueCategory), ` +
    `severity_id=coalesce(severity_id, IssueSpecificSeverity, IssuePriority, if(Reachability=="Unreachable" OR (isnotnull(OverallHealth) AND OverallHealth>0 AND OverallHealth<4), "2", null())), ` +
    `mnemonics=coalesce(mnemonics, IssueSpecificName, IssueName), ` +
    `descr=coalesce(descr, IssueSpecificDescription, IssueSpecificSummary, if(isnotnull(OverallHealth), "OverallHealth=".tostring(OverallHealth).if(isnotnull(Reachability), " Reachability=".Reachability, ""), Reachability)), ` +
    `psu_status=coalesce(psu_status, if(match(${issueTextExpr}, "\\b(psu|power\\s*supply|power\\s*module|power\\s*shelf|power\\s*rail|redundant\\s*power)\\b") AND NOT match(${issueTextExpr}, "\\bpoe\\b|power\\s+over\\s+ethernet|inline\\s+power|power\\s+budget"), "fault", null())), ` +
    `fan_status=coalesce(fan_status, if(match(${issueTextExpr}, "fan|thermal|overtemp|temperature"), "fault", null())), ` +
    `transceiver=coalesce(transceiver, if(match(${issueTextExpr}, "sfp|qsfp|transceiver|optic|dom|rx power|tx power"), coalesce(IssueSpecificEntityValue, "optical"), null())) ` +
    tableClause
  );
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` link for raw events
 * (or `| mstats` inspection for SC4SNMP metrics) using the same predicates as
 * the summary search.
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

export function buildOpticsRawEventsUrl(options: {
  index: string;
  sourceKind: OpticsHardwareConcreteKind;
  sourcetypes: readonly string[];
  device: string;
  subsystem?: string;
  interfaceName?: string;
  entPhysicalName?: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const dev = literal(options.device, 128);
  const iface = tryLiteral(options.interfaceName, 128);
  const entPhys = tryLiteral(options.entPhysicalName, 128);
  let q: string;
  if (options.sourceKind === "sc4snmp_metrics") {
    const metricFilters: string[] = [`index=${index}`, `host="${dev}"`];
    if (iface) metricFilters.push(`ifName="${iface}"`);
    if (entPhys && entPhys !== iface) {
      metricFilters.push(`entPhysicalName="${entPhys}"`);
    }
    q =
      `| mstats latest("sc4snmp.ENTITY-SENSOR-MIB.entPhySensorValue") AS entPhySensorValue ` +
      `latest("sc4snmp.CISCO-ENTITY-SENSOR-MIB.entSensorValue") AS ciscoEntSensorValue ` +
      `latest("sc4snmp.CISCO-ENVMON-MIB.ciscoEnvMonSupplyState") AS psu_status ` +
      `avg("sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad") AS cpu_pct ` +
      `latest("sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed") AS hr_storage_used ` +
      `latest("sc4snmp.HOST-RESOURCES-MIB.hrStorageSize") AS hr_storage_size ` +
      `WHERE ${metricFilters.join(" AND ")} BY host entPhysicalName entPhysicalDescr ifName ifIndex | head 256`;
  } else {
    const sts = options.sourcetypes.filter(Boolean);
    const stClause = sts.length
      ? `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")})`
      : options.sourceKind === "meraki_optics"
        ? `(sourcetype="meraki:portstransceiversreadingshistorybyswitch" OR sourcetype="meraki:powermodulesstatusesbydevice")`
        : options.sourceKind === "catalyst_health"
          ? `(sourcetype="cisco:dnac:devicehealth" OR sourcetype="cisco:dnac:issue")`
          : `sourcetype="arista:eos:optics"`;
    const devClause =
      options.sourceKind === "catalyst_health"
        ? `(DeviceName="${dev}" OR IpAddress="${dev}" OR DeviceIpAddress="${dev}" OR host="${dev}")`
        : `(host="${dev}" OR device="${dev}" OR name="${dev}" OR serial="${dev}")`;
    const ifaceClause = iface
      ? options.sourceKind === "catalyst_health"
        ? ` AND (IssueSpecificEntityValue="${iface}" OR ifName="${iface}" OR interface="${iface}")`
        : ` AND (ifName="${iface}" OR interface="${iface}" OR port.portId="${iface}" OR entPhysicalName="${iface}")`
      : "";
    q = `search index=${index} ${stClause} ${devClause}${ifaceClause}`;
  }
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedOpticsHardwareEvent {
  sourceKind: OpticsHardwareConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  sourcetype: string;
  timestamp: number;
  device: string;
  serial?: string;
  subsystem: string;
  entPhysicalName?: string;
  interfaceName?: string;
  transceiver?: string;
  /** True when the event represents an optical DOM sensor/transceiver. */
  isOpticalSensor: boolean;
  /** True when optical DOM readings were successfully converted (never synthetic 0). */
  hasOpticalCoverage: boolean;
  /** True when vendor DOM threshold MIBs or explicit threshold limits are present. */
  hasThresholdCoverage: boolean;
  domRxPowerDbm?: number;
  domTxPowerDbm?: number;
  lossOfSignal?: boolean;
  domTempC?: number;
  domVoltageV?: number;
  rawSensorValue?: number;
  scaleCode?: number;
  scaleName?: string;
  scaleExponent?: number;
  precision?: number;
  sensorOperStatus?: string;
  psuStatus?: string;
  psuFault?: boolean;
  fanStatus?: string;
  fanFault?: boolean;
  cpuPct?: number;
  memPct?: number;
  storageTypeUnknown?: boolean;
  tcamAlert?: boolean;
  flagged: boolean;
  reasons: string[];
  nativeDetails: string[];
}

export interface OpticsHardwareRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: OpticsHardwareConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  device: string;
  serial?: string;
  subsystem: string;
  entPhysicalName?: string;
  interfaceName?: string;
  transceiver?: string;
  isOpticalSensor: boolean;
  hasOpticalCoverage: boolean;
  hasThresholdCoverage: boolean;
  domRxPowerDbm?: number;
  domTxPowerDbm?: number;
  lossOfSignal?: boolean;
  domTempC?: number;
  domVoltageV?: number;
  rawSensorValue?: number;
  scaleCode?: number;
  scaleName?: string;
  scaleExponent?: number;
  precision?: number;
  sensorOperStatus?: string;
  psuStatus?: string;
  psuFault: boolean;
  psuRedundancyCue?: string;
  fanStatus?: string;
  fanFault: boolean;
  cpuPct?: number;
  memPct?: number;
  tcamAlert: boolean;
  eventCount: number;
  sourcetypes: string[];
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
  /** Priority tier for Overview sorting: 0=optics, 1=PSU, 2=CPU/mem/TCAM/fan, 3=other. */
  severityTier: number;
}

export interface OpticsHardwareInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: OpticsHardwareRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  timelineEvents: ProtocolTimelineEvent[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  trendCapped?: boolean;
  bannerState?:
    "empty" | "partial" | "blocked" | "unavailable" | "stale_config";
  bannerReason?: string;
  checkedAt: number;
}

const PSU_OK_VALUES = new Set([
  "1",
  "normal",
  "ok",
  "powering",
  "active",
  "online",
  "up",
  "good",
]);

const PSU_FAULT_VALUES = new Set([
  "2",
  "3",
  "4",
  "5",
  "6",
  "warning",
  "critical",
  "shutdown",
  "notpresent",
  "notfunctioning",
  "not_functioning",
  "failed",
  "fail",
  "fault",
  "offline",
  "disconnected",
  "down",
  "degraded",
  "not connected",
]);

const SENSOR_OPER_STATUS_LABELS: Readonly<Record<number, string>> = {
  1: "ok",
  2: "unavailable",
  3: "nonoperational",
};

function interpretPsuStatus(raw: unknown): {
  label?: string;
  fault?: boolean;
} {
  const text = asString(raw);
  if (!text) return {};
  const lower = text.toLowerCase();
  const numeric = asFiniteNumber(raw);
  if (numeric === 1) return { label: "normal", fault: false };
  if (numeric === 2) return { label: "warning", fault: true };
  if (numeric === 3) return { label: "critical", fault: true };
  if (numeric === 4) return { label: "shutdown", fault: true };
  if (numeric === 5) return { label: "notPresent", fault: true };
  if (numeric === 6) return { label: "notFunctioning", fault: true };
  if (PSU_FAULT_VALUES.has(lower)) return { label: text, fault: true };
  if (PSU_OK_VALUES.has(lower)) return { label: text, fault: false };
  if (
    lower.includes("fail") ||
    lower.includes("fault") ||
    lower.includes("warn")
  )
    return { label: text, fault: true };
  return { label: text, fault: false };
}

function interpretSensorOperStatus(raw: unknown): {
  label?: string;
  fault: boolean;
} {
  if (raw === undefined || raw === null || raw === "") return { fault: false };
  const num = asFiniteNumber(raw);
  if (num !== undefined && Number.isInteger(num)) {
    const label = SENSOR_OPER_STATUS_LABELS[num] ?? String(num);
    return { label, fault: num !== 1 };
  }
  const text = asString(raw).toLowerCase();
  if (!text) return { fault: false };
  const fault =
    text === "nonoperational" ||
    text === "unavailable" ||
    text === "failed" ||
    text === "fault" ||
    text === "critical";
  return { label: text, fault };
}

/**
 * Normalizes a single SC4SNMP `| mstats` optics/chassis row.
 * Applies RFC 3433 `entPhySensorScale` + `entPhySensorPrecision` conversion
 * and fails closed (`hasOpticalCoverage: false`) when scale or precision is missing.
 */
export function normalizeSc4snmpOpticsRow(
  row: ProtocolRow,
  thresholds: ResolvedOpticsHardwareThresholds = DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
): NormalizedOpticsHardwareEvent | undefined {
  const device = asString(row.host) || asString(row.device);
  if (!device) return undefined;

  const ts = asEpochSeconds(row._time) ?? 0;
  const ifName = asString(row.ifName) || asString(row.interface);
  const entPhysicalName =
    asString(row.entPhysicalName) ||
    asString(row.ciscoEnvMonSupplyStatusDescr) ||
    asString(row.hrStorageDescr);
  const transceiver = asString(row.transceiver);
  const metricName = asString(row.metric_name);

  const hasSensorValue = row.entPhySensorValue !== undefined;
  const hasPsu =
    row.psu_status !== undefined && asString(row.psu_status) !== "";
  const cpuRaw = asFiniteNumber(row.cpu_pct);
  const cpuPct =
    cpuRaw !== undefined && cpuRaw >= 0 && cpuRaw <= 100
      ? Math.round(cpuRaw * 10) / 10
      : undefined;
  const memRaw = asFiniteNumber(row.mem_pct);
  const storageUsed = asFiniteNumber(row.hr_storage_used);
  const storageSize = asFiniteNumber(row.hr_storage_size);
  const rawStorageType = asString(row.hrStorageType);
  const storageType = rawStorageType === "-" ? "" : rawStorageType;
  const isRamStorage =
    Boolean(storageType) &&
    (/^(?:HOST-RESOURCES-TYPES::)?hrStorageRam$/i.test(storageType) ||
      /^\.?1\.3\.6\.1\.2\.1\.25\.2\.1\.2$/.test(storageType));
  const hasStorageNumbers =
    storageUsed !== undefined || storageSize !== undefined;
  const storageTypeUnknown = hasStorageNumbers && !storageType;
  const computedMemPct =
    isRamStorage &&
    storageUsed !== undefined &&
    storageSize !== undefined &&
    storageSize > 0 &&
    storageUsed >= 0 &&
    storageUsed <= storageSize
      ? Math.round((storageUsed / storageSize) * 1000) / 10
      : undefined;
  const memPct =
    computedMemPct !== undefined
      ? computedMemPct
      : memRaw !== undefined && memRaw >= 0 && memRaw <= 100
        ? Math.round(memRaw * 10) / 10
        : undefined;

  if (
    !hasSensorValue &&
    !hasPsu &&
    cpuPct === undefined &&
    memPct === undefined &&
    !storageTypeUnknown
  ) {
    return undefined;
  }

  const labelHint = `${entPhysicalName} ${ifName} ${metricName}`.trim();
  const isRxHint = /\brx\b|receive/i.test(labelHint);
  const isTxHint = /\btx\b|transmit/i.test(labelHint);
  const isTempHint = /temp|celsius|thermal/i.test(labelHint);
  const isVoltHint = /volt|vcc/i.test(labelHint);

  let domRxPowerDbm: number | undefined;
  let domTxPowerDbm: number | undefined;
  let lossOfSignal = false;
  let domTempC: number | undefined;
  let domVoltageV: number | undefined;
  let rawSensorValue: number | undefined;
  let scaleCode: number | undefined;
  let scaleName: string | undefined;
  let scaleExponent: number | undefined;
  let precision: number | undefined;
  let isOpticalSensor = false;
  let hasOpticalCoverage = false;

  const reasons: string[] = [];
  const nativeDetails: string[] = [];
  let flagged = false;

  const oper = interpretSensorOperStatus(row.entPhySensorOperStatus);
  if (oper.fault && oper.label) {
    flagged = true;
    reasons.push(`Sensor operStatus is ${oper.label}.`);
  }

  if (hasSensorValue) {
    const conv = convertEntPhySensorReading({
      rawValue: row.entPhySensorValue,
      scale: row.entPhySensorScale,
      precision: row.entPhySensorPrecision,
      sensorType: row.entPhySensorType,
      labelHint,
    });
    rawSensorValue = conv.rawValue;
    scaleCode = conv.scaleCode;
    scaleName = conv.scaleName;
    scaleExponent = conv.scaleExponent;
    precision = conv.precision;

    const looksOptical =
      conv.unit === "dBm" ||
      conv.unit === "W" ||
      isRxHint ||
      isTxHint ||
      Boolean(transceiver) ||
      /dom|optic|sfp|qsfp|xcvr|transceiver/i.test(labelHint);

    isOpticalSensor = looksOptical;

    if (!conv.covered) {
      hasOpticalCoverage = false;
      if (conv.missingReason) {
        nativeDetails.push(conv.missingReason);
      }
    } else {
      const isPsuPowerHint =
        /\bpsu\b|power\s*supply/i.test(labelHint) &&
        !isRxHint &&
        !isTxHint &&
        !/optic|sfp|qsfp|xcvr|transceiver/i.test(labelHint);
      if (conv.dbm !== undefined) {
        hasOpticalCoverage = true;
        if (isTxHint && !isRxHint) {
          domTxPowerDbm = conv.dbm;
        } else {
          domRxPowerDbm = conv.dbm;
        }
      } else if (conv.los && isOpticalSensor && !isPsuPowerHint) {
        hasOpticalCoverage = true;
        lossOfSignal = true;
        flagged = true;
        const direction = isTxHint && !isRxHint ? "Tx" : "Rx";
        reasons.push(
          `Optical ${direction} power is ${conv.scaledValue} W (loss of signal / LOS).`,
        );
      } else if (conv.tempC !== undefined) {
        domTempC = conv.tempC;
        if (isOpticalSensor) hasOpticalCoverage = true;
      } else if (conv.volts !== undefined) {
        domVoltageV = conv.volts;
        if (isOpticalSensor) hasOpticalCoverage = true;
      } else if (isTempHint && conv.scaledValue !== undefined) {
        domTempC = conv.scaledValue;
        if (isOpticalSensor) hasOpticalCoverage = true;
      } else if (isVoltHint && conv.scaledValue !== undefined) {
        domVoltageV = conv.scaledValue;
        if (isOpticalSensor) hasOpticalCoverage = true;
      }
      if (conv.scaleName && conv.scaleExponent !== undefined) {
        nativeDetails.push(
          `raw=${conv.rawValue}, scale=${conv.scaleName}(${conv.scaleCode}, 10^${conv.scaleExponent}), precision=${conv.precision}`,
        );
      }
    }
  }

  if (domRxPowerDbm !== undefined && domRxPowerDbm <= thresholds.rxWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Rx power ${domRxPowerDbm.toFixed(1)} dBm <= warn threshold (${thresholds.rxWarnDbm} dBm).`,
    );
  }
  if (domTxPowerDbm !== undefined && domTxPowerDbm <= thresholds.txWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Tx power ${domTxPowerDbm.toFixed(1)} dBm <= warn threshold (${thresholds.txWarnDbm} dBm).`,
    );
  }
  if (domTempC !== undefined && domTempC >= thresholds.tempWarnC) {
    flagged = true;
    reasons.push(
      `Temperature ${domTempC.toFixed(1)}°C ≥ warn threshold (${thresholds.tempWarnC}°C).`,
    );
  }

  const psu = hasPsu ? interpretPsuStatus(row.psu_status) : {};
  if (psu.fault) {
    flagged = true;
    reasons.push(`PSU state "${psu.label}" indicates power module fault.`);
  }

  if (cpuPct !== undefined && cpuPct >= thresholds.cpuWarnPct) {
    flagged = true;
    reasons.push(
      `CPU utilization ${cpuPct.toFixed(1)}% ≥ warn threshold (${thresholds.cpuWarnPct}%).`,
    );
  }
  if (memPct !== undefined && memPct >= thresholds.memWarnPct) {
    flagged = true;
    reasons.push(
      `Memory utilization ${memPct.toFixed(1)}% ≥ warn threshold (${thresholds.memWarnPct}%).`,
    );
  }
  if (memRaw !== undefined && memRaw > 100) {
    nativeDetails.push(
      `hrStorageUsed=${memRaw} raw units (hrStorageSize absent; mem % not covered)`,
    );
  }
  if (storageTypeUnknown && memPct === undefined) {
    nativeDetails.push(
      "hrStorageType absent; storage pool cannot be confirmed as hrStorageRam (memory % unknown).",
    );
  }

  const subsystem =
    entPhysicalName ||
    ifName ||
    transceiver ||
    (hasPsu
      ? "PSU"
      : cpuPct !== undefined || memPct !== undefined || storageTypeUnknown
        ? "Chassis"
        : "Sensor");

  if (ifName) nativeDetails.push(`ifName: ${ifName}`);
  if (row.ifIndex !== undefined) nativeDetails.push(`ifIndex: ${row.ifIndex}`);
  if (metricName) nativeDetails.push(`metric: ${metricName}`);

  return {
    sourceKind: "sc4snmp_metrics",
    sourceLabel: SOURCE_KIND_LABELS.sc4snmp_metrics,
    unqualified: false,
    sourcetype: asString(row.sourcetype) || "sc4snmp:metric",
    timestamp: ts,
    device,
    subsystem,
    ...(entPhysicalName ? { entPhysicalName } : {}),
    ...(ifName ? { interfaceName: ifName } : {}),
    ...(transceiver ? { transceiver } : {}),
    isOpticalSensor,
    hasOpticalCoverage,
    // Standard ENTITY-SENSOR-MIB does not expose optical threshold MIB tables
    hasThresholdCoverage: false,
    ...(domRxPowerDbm !== undefined ? { domRxPowerDbm } : {}),
    ...(domTxPowerDbm !== undefined ? { domTxPowerDbm } : {}),
    ...(lossOfSignal ? { lossOfSignal: true } : {}),
    ...(domTempC !== undefined ? { domTempC } : {}),
    ...(domVoltageV !== undefined ? { domVoltageV } : {}),
    ...(rawSensorValue !== undefined ? { rawSensorValue } : {}),
    ...(scaleCode !== undefined ? { scaleCode } : {}),
    ...(scaleName ? { scaleName } : {}),
    ...(scaleExponent !== undefined ? { scaleExponent } : {}),
    ...(precision !== undefined ? { precision } : {}),
    ...(oper.label ? { sensorOperStatus: oper.label } : {}),
    ...(psu.label ? { psuStatus: psu.label, psuFault: psu.fault } : {}),
    ...(cpuPct !== undefined ? { cpuPct } : {}),
    ...(memPct !== undefined ? { memPct } : {}),
    ...(storageTypeUnknown ? { storageTypeUnknown: true } : {}),
    flagged,
    reasons,
    nativeDetails,
  };
}

/**
 * Normalizes an unqualified Arista 1918 (`arista:eos:optics`) event using only
 * pre-allowlisted fields. Missing DOM thresholds remain `Not covered` (never `ok`).
 */
export function normalizeAristaDomRow(
  row: ProtocolRow,
  thresholds: ResolvedOpticsHardwareThresholds = DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
): NormalizedOpticsHardwareEvent | undefined {
  const device =
    asString(row.device) || asString(row.host) || asString(row.serial);
  if (!device) return undefined;

  const ts = asEpochSeconds(row._time) ?? 0;
  const ifName = asString(row.ifName) || asString(row.interface);
  const transceiver = asString(row.transceiver);
  const serial = asString(row.serial) || undefined;

  const domRx = asFiniteNumber(row.dom_rx_power);
  const domTx = asFiniteNumber(row.dom_tx_power);
  const domTemp = asFiniteNumber(row.dom_temp);
  const domVolt = asFiniteNumber(row.dom_voltage);
  const cpuRaw = asFiniteNumber(row.cpu_pct);
  const memRaw = asFiniteNumber(row.mem_pct);
  const cpuPct =
    cpuRaw !== undefined && cpuRaw >= 0 && cpuRaw <= 100 ? cpuRaw : undefined;
  const memPct =
    memRaw !== undefined && memRaw >= 0 && memRaw <= 100 ? memRaw : undefined;

  const psu =
    row.psu_status !== undefined ? interpretPsuStatus(row.psu_status) : {};
  const fanRaw = asString(row.fan_status);
  const fanFault =
    fanRaw !== "" &&
    /fail|fault|warn|crit|stop|down/i.test(fanRaw.toLowerCase());

  const descr = asString(row.descr);
  const mnemonics = asString(row.mnemonics);
  const tcamAlert = /tcam|table.?scale|fib.?full|hardware.?table/i.test(
    `${descr} ${mnemonics}`.toLowerCase(),
  );

  const isOpticalSensor =
    domRx !== undefined ||
    domTx !== undefined ||
    domTemp !== undefined ||
    domVolt !== undefined ||
    Boolean(transceiver) ||
    Boolean(ifName);
  const hasOpticalCoverage =
    domRx !== undefined ||
    domTx !== undefined ||
    domTemp !== undefined ||
    domVolt !== undefined;

  const reasons: string[] = [];
  let flagged = false;

  if (domRx !== undefined && domRx <= thresholds.rxWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Rx power ${domRx.toFixed(1)} dBm <= warn threshold (${thresholds.rxWarnDbm} dBm).`,
    );
  }
  if (domTx !== undefined && domTx <= thresholds.txWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Tx power ${domTx.toFixed(1)} dBm <= warn threshold (${thresholds.txWarnDbm} dBm).`,
    );
  }
  if (domTemp !== undefined && domTemp >= thresholds.tempWarnC) {
    flagged = true;
    reasons.push(
      `Optical temperature ${domTemp.toFixed(1)}°C ≥ warn threshold (${thresholds.tempWarnC}°C).`,
    );
  }
  if (psu.fault) {
    flagged = true;
    reasons.push(`PSU status "${psu.label}" indicates power fault.`);
  }
  if (fanFault) {
    flagged = true;
    reasons.push(`Fan status "${fanRaw}" indicates cooling fault.`);
  }
  if (cpuPct !== undefined && cpuPct >= thresholds.cpuWarnPct) {
    flagged = true;
    reasons.push(
      `CPU utilization ${cpuPct.toFixed(1)}% ≥ warn threshold (${thresholds.cpuWarnPct}%).`,
    );
  }
  if (memPct !== undefined && memPct >= thresholds.memWarnPct) {
    flagged = true;
    reasons.push(
      `Memory utilization ${memPct.toFixed(1)}% ≥ warn threshold (${thresholds.memWarnPct}%).`,
    );
  }
  if (tcamAlert) {
    flagged = true;
    reasons.push(
      `Hardware table-scale alert: ${descr || mnemonics || "TCAM utilization"}.`,
    );
  }

  const subsystem =
    asString(row.entPhysicalName) ||
    ifName ||
    transceiver ||
    (tcamAlert ? "TCAM / Table Scale" : "Optics");

  const nativeDetails: string[] = [];
  if (serial) nativeDetails.push(`serial: ${serial}`);
  if (transceiver) nativeDetails.push(`transceiver: ${transceiver}`);
  if (descr) nativeDetails.push(`descr: ${descr}`);

  return {
    sourceKind: "arista_dom",
    sourceLabel: SOURCE_KIND_LABELS.arista_dom,
    unqualified: !ARISTA_1918_SCHEMA_QUALIFIED,
    sourcetype: asString(row.sourcetype) || "arista:eos:optics",
    timestamp: ts,
    device,
    ...(serial ? { serial } : {}),
    subsystem,
    ...(ifName ? { interfaceName: ifName } : {}),
    ...(transceiver ? { transceiver } : {}),
    isOpticalSensor,
    hasOpticalCoverage,
    // Arista 1918 is unqualified; vendor DOM thresholds are not verified/covered
    hasThresholdCoverage: false,
    ...(domRx !== undefined ? { domRxPowerDbm: domRx } : {}),
    ...(domTx !== undefined ? { domTxPowerDbm: domTx } : {}),
    ...(domTemp !== undefined ? { domTempC: domTemp } : {}),
    ...(domVolt !== undefined ? { domVoltageV: domVolt } : {}),
    ...(psu.label ? { psuStatus: psu.label, psuFault: psu.fault } : {}),
    ...(fanRaw ? { fanStatus: fanRaw, fanFault } : {}),
    ...(cpuPct !== undefined ? { cpuPct } : {}),
    ...(memPct !== undefined ? { memPct } : {}),
    ...(tcamAlert ? { tcamAlert: true } : {}),
    flagged,
    reasons,
    nativeDetails,
  };
}

/**
 * Normalizes Cisco Meraki TA 3.5.0 JSON rows for
 * `meraki:portstransceiversreadingshistorybyswitch` and
 * `meraki:powermodulesstatusesbydevice` (handles both raw nested JSON and flat
 * SPL-evaluated fields).
 */
export function normalizeMerakiOpticsRows(
  row: ProtocolRow,
  thresholds: ResolvedOpticsHardwareThresholds = DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
): NormalizedOpticsHardwareEvent[] {
  const sourcetype =
    asString(row.sourcetype) ||
    "meraki:portstransceiversreadingshistorybyswitch";
  const serial = asString(row.serial) || undefined;
  const device =
    asString(row.device) || asString(row.host) || asString(row.name) || serial;
  if (!device) return [];

  const ts = asEpochSeconds(row._time ?? row.ts) ?? 0;

  // 1. Power module statuses (meraki:powermodulesstatusesbydevice)
  if (
    sourcetype === "meraki:powermodulesstatusesbydevice" ||
    Array.isArray(row.slots) ||
    (row.psu_status !== undefined && asString(row.psu_status) !== "")
  ) {
    const out: NormalizedOpticsHardwareEvent[] = [];
    if (Array.isArray(row.slots) && row.slots.length > 0) {
      for (let i = 0; i < row.slots.length; i += 1) {
        const slotObj = asObject(row.slots[i]);
        if (!slotObj) continue;
        const slotName = asString(slotObj.slot) || String(i + 1);
        const slotModel = asString(slotObj.model);
        const slotSerial = asString(slotObj.serial) || serial;
        const psu = interpretPsuStatus(slotObj.status);
        const flagged = Boolean(psu.fault);
        const reasons = flagged
          ? [`PSU slot ${slotName} status is "${psu.label}".`]
          : [];
        const nativeDetails: string[] = [];
        if (slotSerial) nativeDetails.push(`serial: ${slotSerial}`);
        if (slotModel) nativeDetails.push(`model: ${slotModel}`);
        out.push({
          sourceKind: "meraki_optics",
          sourceLabel: SOURCE_KIND_LABELS.meraki_optics,
          unqualified: false,
          sourcetype,
          timestamp: ts,
          device,
          ...(slotSerial ? { serial: slotSerial } : {}),
          subsystem: `PSU-${slotName}`,
          isOpticalSensor: false,
          hasOpticalCoverage: false,
          hasThresholdCoverage: false,
          psuStatus: psu.label ?? "unknown",
          psuFault: Boolean(psu.fault),
          flagged,
          reasons,
          nativeDetails,
        });
      }
      if (out.length) return out;
    }

    const rawStatuses = asString(row.psu_status)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const rawSlots = asString(row.entPhysicalName)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const rawModels = asString(row.descr)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    if (rawStatuses.length > 0) {
      for (let i = 0; i < rawStatuses.length; i += 1) {
        const psu = interpretPsuStatus(rawStatuses[i]);
        const slotName = rawSlots[i] || String(i + 1);
        const flagged = Boolean(psu.fault);
        const reasons = flagged
          ? [`PSU slot ${slotName} status is "${psu.label}".`]
          : [];
        const nativeDetails: string[] = [];
        if (serial) nativeDetails.push(`serial: ${serial}`);
        if (rawModels[i]) nativeDetails.push(`model: ${rawModels[i]}`);
        out.push({
          sourceKind: "meraki_optics",
          sourceLabel: SOURCE_KIND_LABELS.meraki_optics,
          unqualified: false,
          sourcetype,
          timestamp: ts,
          device,
          ...(serial ? { serial } : {}),
          subsystem: rawSlots[i]?.startsWith("PSU")
            ? rawSlots[i]
            : `PSU-${slotName}`,
          isOpticalSensor: false,
          hasOpticalCoverage: false,
          hasThresholdCoverage: false,
          psuStatus: psu.label ?? "unknown",
          psuFault: Boolean(psu.fault),
          flagged,
          reasons,
          nativeDetails,
        });
      }
      return out;
    }
  }

  // 2. Transceiver DOM readings (meraki:portstransceiversreadingshistorybyswitch)
  const portObj = asObject(row.port);
  const xcvrObj = asObject(row.transceiver);
  const ifName =
    asString(row.ifName) ||
    asString(row.interface) ||
    asString(portObj?.portId) ||
    asString(row.entPhysicalName) ||
    "Port";
  const transceiver =
    asString(
      row.transceiver && typeof row.transceiver === "string"
        ? row.transceiver
        : "",
    ) ||
    asString(xcvrObj?.partNumber) ||
    asString(xcvrObj?.vendor) ||
    undefined;

  let domRx = asFiniteNumber(row.dom_rx_power ?? row.rxPower);
  let domTx = asFiniteNumber(row.dom_tx_power ?? row.txPower);
  let domTemp = asFiniteNumber(row.dom_temp ?? row.temperature);
  let domVolt = asFiniteNumber(row.dom_voltage ?? row.voltage);
  let hasThresholdCoverage = false;
  const reasons: string[] = [];
  let flagged = false;

  if (Array.isArray(row.readings)) {
    for (const item of row.readings) {
      const rObj = asObject(item);
      if (!rObj) continue;
      const metric = asString(rObj.metric).toLowerCase();
      const val = asFiniteNumber(rObj.value);
      if (val === undefined) continue;
      if (metric === "rxpower" || metric === "rx_power") domRx = val;
      else if (
        metric === "txpower" ||
        metric === "tx_power" ||
        metric === "xmitpower"
      )
        domTx = val;
      else if (metric === "temperature" || metric === "temp") domTemp = val;
      else if (metric === "voltage") domVolt = val;

      const thObj = asObject(rObj.thresholds);
      if (thObj) {
        hasThresholdCoverage = true;
        const crit = asObject(thObj.critical);
        const warn = asObject(thObj.warning);
        const critLow = asFiniteNumber(crit?.lower);
        const critHigh = asFiniteNumber(crit?.upper);
        const warnLow = asFiniteNumber(warn?.lower);
        const warnHigh = asFiniteNumber(warn?.upper);
        if (critLow !== undefined && val <= critLow) {
          flagged = true;
          reasons.push(`${rObj.metric} ${val} <= critical lower (${critLow}).`);
        } else if (warnLow !== undefined && val <= warnLow) {
          flagged = true;
          reasons.push(`${rObj.metric} ${val} <= warning lower (${warnLow}).`);
        }
        if (critHigh !== undefined && val >= critHigh) {
          flagged = true;
          reasons.push(`${rObj.metric} ${val} ≥ critical upper (${critHigh}).`);
        } else if (warnHigh !== undefined && val >= warnHigh) {
          flagged = true;
          reasons.push(`${rObj.metric} ${val} ≥ warning upper (${warnHigh}).`);
        }
      }
    }
  }

  if (domRx !== undefined && domRx <= thresholds.rxWarnDbm) {
    flagged = true;
    const msg = `Optical Rx power ${domRx.toFixed(1)} dBm <= warn threshold (${thresholds.rxWarnDbm} dBm).`;
    if (!reasons.includes(msg)) reasons.push(msg);
  }
  if (domTx !== undefined && domTx <= thresholds.txWarnDbm) {
    flagged = true;
    const msg = `Optical Tx power ${domTx.toFixed(1)} dBm <= warn threshold (${thresholds.txWarnDbm} dBm).`;
    if (!reasons.includes(msg)) reasons.push(msg);
  }
  if (domTemp !== undefined && domTemp >= thresholds.tempWarnC) {
    flagged = true;
    const msg = `Transceiver temperature ${domTemp.toFixed(1)}°C ≥ warn threshold (${thresholds.tempWarnC}°C).`;
    if (!reasons.includes(msg)) reasons.push(msg);
  }

  const hasOpticalCoverage =
    domRx !== undefined ||
    domTx !== undefined ||
    domTemp !== undefined ||
    domVolt !== undefined;

  const nativeDetails: string[] = [];
  if (serial) nativeDetails.push(`serial: ${serial}`);
  if (transceiver) nativeDetails.push(`transceiver: ${transceiver}`);

  return [
    {
      sourceKind: "meraki_optics",
      sourceLabel: SOURCE_KIND_LABELS.meraki_optics,
      unqualified: false,
      sourcetype,
      timestamp: ts,
      device,
      ...(serial ? { serial } : {}),
      subsystem: ifName,
      interfaceName: ifName,
      ...(transceiver ? { transceiver } : {}),
      isOpticalSensor: true,
      hasOpticalCoverage,
      hasThresholdCoverage,
      ...(domRx !== undefined ? { domRxPowerDbm: domRx } : {}),
      ...(domTx !== undefined ? { domTxPowerDbm: domTx } : {}),
      ...(domTemp !== undefined ? { domTempC: domTemp } : {}),
      ...(domVolt !== undefined ? { domVoltageV: domVolt } : {}),
      flagged,
      reasons,
      nativeDetails,
    },
  ];
}

/**
 * Normalizes Cisco Catalyst Center (`cisco:dnac:devicehealth` and
 * `cisco:dnac:issue`) rows. Optical dBm stays `Not covered` unless the event
 * actually carries numeric DOM fields.
 */
export function normalizeCatalystHealthRow(
  row: ProtocolRow,
  thresholds: ResolvedOpticsHardwareThresholds = DEFAULT_OPTICS_HARDWARE_THRESHOLDS,
): NormalizedOpticsHardwareEvent | undefined {
  const sourcetype = asString(row.sourcetype) || "cisco:dnac:devicehealth";
  const issueStatus = asString(row.IssueStatus ?? row.status).toUpperCase();
  if (
    sourcetype === "cisco:dnac:issue" &&
    (issueStatus === "RESOLVED" || issueStatus === "IGNORED")
  ) {
    return undefined;
  }
  const device =
    asString(row.device) ||
    asString(row.DeviceName) ||
    asString(row.host) ||
    asString(row.IpAddress) ||
    asString(row.DeviceIpAddress);
  if (!device) return undefined;

  const ts =
    asEpochSeconds(
      row._time ?? row.LastUpdateTime ?? row.IssueSpecificTimestamp,
    ) ?? 0;
  const serial =
    asString(row.serial) || asString(row.SerialNumber) || undefined;
  const cpuRaw = asFiniteNumber(row.cpu_pct ?? row.CPUUtilization);
  const memRaw = asFiniteNumber(row.mem_pct ?? row.MemoryUtilization);
  const cpuPct =
    cpuRaw !== undefined && cpuRaw >= 0 && cpuRaw <= 100 ? cpuRaw : undefined;
  const memPct =
    memRaw !== undefined && memRaw >= 0 && memRaw <= 100 ? memRaw : undefined;

  const domRx = asFiniteNumber(row.dom_rx_power);
  const domTx = asFiniteNumber(row.dom_tx_power);
  const domTemp = asFiniteNumber(row.dom_temp);
  const domVolt = asFiniteNumber(row.dom_voltage);
  const hasOpticalCoverage =
    domRx !== undefined ||
    domTx !== undefined ||
    domTemp !== undefined ||
    domVolt !== undefined;

  const mnemonics =
    asString(row.mnemonics) ||
    asString(row.IssueSpecificName) ||
    asString(row.IssueName);
  const descr =
    asString(row.descr) ||
    asString(row.IssueSpecificDescription) ||
    asString(row.IssueSpecificSummary);
  const sev = asString(
    row.severity_id ?? row.IssueSpecificSeverity ?? row.IssuePriority,
  ).toLowerCase();
  const textBlob = `${mnemonics} ${descr}`.toLowerCase();

  const psuText = asString(row.psu_status);
  const isPoeIssue =
    /\bpoe\b|power\s+over\s+ethernet|inline\s+power|power\s+budget/i.test(
      textBlob,
    );
  const psuFault =
    Boolean(psuText && /fault|fail|down|crit/i.test(psuText)) ||
    (!isPoeIssue &&
      /\b(psu|power\s*supply|power\s*module|power\s*shelf|power\s*rail|redundant\s*power)\b/i.test(
        textBlob,
      ));
  const fanText = asString(row.fan_status);
  const fanFault =
    Boolean(fanText && /fault|fail|down|crit/i.test(fanText)) ||
    /fan|thermal|overtemp|temperature/.test(textBlob);
  const transceiver =
    asString(row.transceiver) ||
    (/sfp|qsfp|transceiver|optic|dom|rx power|tx power/.test(textBlob)
      ? "optical"
      : undefined);
  const isOpticalSensor = hasOpticalCoverage || Boolean(transceiver);

  const overallHealth = asFiniteNumber(row.OverallHealth);
  const reachability = asString(row.Reachability);
  const reasons: string[] = [];
  let flagged = false;

  if (domRx !== undefined && domRx <= thresholds.rxWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Rx power ${domRx.toFixed(1)} dBm <= warn threshold (${thresholds.rxWarnDbm} dBm).`,
    );
  }
  if (domTx !== undefined && domTx <= thresholds.txWarnDbm) {
    flagged = true;
    reasons.push(
      `Optical Tx power ${domTx.toFixed(1)} dBm <= warn threshold (${thresholds.txWarnDbm} dBm).`,
    );
  }
  if (psuFault) {
    flagged = true;
    reasons.push(
      `Catalyst PSU alert: ${mnemonics || descr || psuText || "power module fault"}.`,
    );
  }
  if (fanFault) {
    flagged = true;
    reasons.push(
      `Catalyst thermal/fan alert: ${mnemonics || descr || fanText || "cooling fault"}.`,
    );
  }
  if (cpuPct !== undefined && cpuPct >= thresholds.cpuWarnPct) {
    flagged = true;
    reasons.push(
      `CPU utilization ${cpuPct.toFixed(1)}% ≥ warn threshold (${thresholds.cpuWarnPct}%).`,
    );
  }
  if (memPct !== undefined && memPct >= thresholds.memWarnPct) {
    flagged = true;
    reasons.push(
      `Memory utilization ${memPct.toFixed(1)}% ≥ warn threshold (${thresholds.memWarnPct}%).`,
    );
  }
  if (reachability.toLowerCase() === "unreachable") {
    flagged = true;
    reasons.push("Catalyst device Reachability is Unreachable.");
  }
  if (overallHealth !== undefined && overallHealth > 0 && overallHealth < 4) {
    flagged = true;
    reasons.push(`Catalyst OverallHealth score is ${overallHealth}/10.`);
  }
  if (
    sourcetype === "cisco:dnac:issue" &&
    !psuFault &&
    !fanFault &&
    (sev === "high" || sev === "p1" || sev === "critical" || sev === "2")
  ) {
    flagged = true;
    reasons.push(
      `Catalyst issue (${sev}): ${mnemonics || descr || "hardware assurance alert"}.`,
    );
  }

  const subsystem = psuFault
    ? "PSU"
    : fanFault
      ? "Thermal / Fan"
      : transceiver
        ? `Optics (${transceiver})`
        : "Chassis";

  const nativeDetails: string[] = [];
  if (serial) nativeDetails.push(`serial: ${serial}`);
  if (mnemonics) nativeDetails.push(`issue: ${mnemonics}`);
  if (descr) nativeDetails.push(`detail: ${descr}`);

  return {
    sourceKind: "catalyst_health",
    sourceLabel: SOURCE_KIND_LABELS.catalyst_health,
    unqualified: false,
    sourcetype,
    timestamp: ts,
    device,
    ...(serial ? { serial } : {}),
    subsystem,
    ...(transceiver ? { transceiver } : {}),
    isOpticalSensor,
    hasOpticalCoverage,
    hasThresholdCoverage: false,
    ...(domRx !== undefined ? { domRxPowerDbm: domRx } : {}),
    ...(domTx !== undefined ? { domTxPowerDbm: domTx } : {}),
    ...(domTemp !== undefined ? { domTempC: domTemp } : {}),
    ...(domVolt !== undefined ? { domVoltageV: domVolt } : {}),
    ...(psuFault ? { psuStatus: psuText || "fault", psuFault: true } : {}),
    ...(fanFault ? { fanStatus: fanText || "fault", fanFault: true } : {}),
    ...(cpuPct !== undefined ? { cpuPct } : {}),
    ...(memPct !== undefined ? { memPct } : {}),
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

function computePriorityTier(row: {
  domRxPowerDbm?: number;
  domTxPowerDbm?: number;
  lossOfSignal?: boolean;
  psuFault: boolean;
  fanFault: boolean;
  cpuPct?: number;
  memPct?: number;
  tcamAlert: boolean;
  thresholds: ResolvedOpticsHardwareThresholds;
}): number {
  const opticBad =
    Boolean(row.lossOfSignal) ||
    (row.domRxPowerDbm !== undefined &&
      row.domRxPowerDbm <= row.thresholds.rxWarnDbm) ||
    (row.domTxPowerDbm !== undefined &&
      row.domTxPowerDbm <= row.thresholds.txWarnDbm);
  if (opticBad) return 0;
  if (row.psuFault) return 1;
  if (
    row.tcamAlert ||
    row.fanFault ||
    (row.cpuPct !== undefined && row.cpuPct >= row.thresholds.cpuWarnPct) ||
    (row.memPct !== undefined && row.memPct >= row.thresholds.memWarnPct)
  ) {
    return 2;
  }
  return 3;
}

function formatAttentionCellLabel(r: OpticsHardwareRow): string {
  if (
    r.lossOfSignal &&
    r.domRxPowerDbm === undefined &&
    r.domTxPowerDbm === undefined
  ) {
    return "LOS (<=0 W)";
  }
  if (r.domRxPowerDbm !== undefined) {
    return `Rx ${r.domRxPowerDbm.toFixed(1)} dBm`;
  }
  if (r.domTxPowerDbm !== undefined) {
    return `Tx ${r.domTxPowerDbm.toFixed(1)} dBm`;
  }
  if (r.psuFault) {
    return `PSU ${r.psuStatus ?? "fault"}`;
  }
  if (r.tcamAlert) return "TCAM alert";
  if (r.fanFault) return `Fan ${r.fanStatus ?? "fault"}`;
  if (r.cpuPct !== undefined && r.cpuPct >= 85) {
    return `CPU ${Math.round(r.cpuPct)}%`;
  }
  if (r.memPct !== undefined && r.memPct >= 85) {
    return `Mem ${Math.round(r.memPct)}%`;
  }
  return "Attention";
}

/**
 * Aggregates normalized optics & hardware events into KPIs, Overview rows
 * (sorted degrading optics -> PSU failures -> CPU/mem/TCAM alerts -> healthy),
 * Device × Subsystem HeatMatrix, and a single-sentence verdict above the fold.
 */
const GNMI_DOM_UNQUALIFIED_DETAIL =
  "OTel OpenConfig gNMI transceiver DOM is unqualified until live readback — optics telemetry is not covered.";

export function buildOpticsHardwareAnalysis(options: {
  events: readonly {
    event: NormalizedOpticsHardwareEvent;
    indexName: string;
  }[];
  trendEvents?: readonly NormalizedOpticsHardwareEvent[];
  thresholds: ResolvedOpticsHardwareThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  trendCapped?: boolean;
  unqualifiedOnly?: boolean;
}): OpticsHardwareInvestigationResult {
  const {
    events,
    trendEvents = [],
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    trendCapped = false,
    unqualifiedOnly = false,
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
        o.state === "unavailable" && o.detail !== GNMI_DOM_UNQUALIFIED_DETAIL,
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
              o.detail !== GNMI_DOM_UNQUALIFIED_DETAIL,
          )?.detail ?? "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before optics or hardware telemetry could be confirmed.",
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
    if (unqualifiedOnly) {
      const reason =
        outcomes.find((o) => typeof o.detail === "string")?.detail ??
        (!ARISTA_1918_SCHEMA_QUALIFIED
          ? "Arista Telemetry TA (Splunkbase 1918) is unqualified — optical DOM and hardware table-scale are not covered."
          : undefined);
      if (reason) {
        return {
          verdict: reason,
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
          bannerReason: reason,
          checkedAt: nowSec,
        };
      }
    }
    return {
      verdict:
        "No optical DOM, PSU, or chassis sensor events observed in configured sources.",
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
        "No matching SC4SNMP sensors, Meraki transceivers/PSUs, or Catalyst hardware events observed for this UTC window.",
      checkedAt: nowSec,
    };
  }

  // Group events into rows by (sourceKind, device, subsystem)
  interface Bucket {
    id: string;
    sourceKind: OpticsHardwareConcreteKind;
    sourceLabel: string;
    unqualified: boolean;
    device: string;
    subsystem: string;
    indexName: string;
    events: NormalizedOpticsHardwareEvent[];
  }
  const buckets = new Map<string, Bucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeOpticsHardwareRowId(ev.sourceKind, ev.device, ev.subsystem);
    const existing = buckets.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      buckets.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        unqualified: ev.unqualified,
        device: ev.device,
        subsystem: ev.subsystem,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  // Compute per-device PSU redundancy summary across all PSU events
  const devicePsuStats = new Map<
    string,
    { total: number; faulted: number; ok: number }
  >();
  for (const b of buckets.values()) {
    const hasPsu = b.events.some((e) => e.psuStatus !== undefined);
    if (!hasPsu) continue;
    const latestPsu = [...b.events]
      .reverse()
      .find((e) => e.psuStatus !== undefined);
    const stat = devicePsuStats.get(b.device) ?? {
      total: 0,
      faulted: 0,
      ok: 0,
    };
    stat.total += 1;
    if (latestPsu?.psuFault) stat.faulted += 1;
    else stat.ok += 1;
    devicePsuStats.set(b.device, stat);
  }

  const rows: OpticsHardwareRow[] = [];
  for (const bucket of buckets.values()) {
    const latestEv = bucket.events[bucket.events.length - 1];
    const leadEv =
      bucket.events.find((e) => e.flagged) ??
      bucket.events.find((e) => e.hasOpticalCoverage) ??
      latestEv;

    const isOpticalSensor = bucket.events.some((e) => e.isOpticalSensor);
    const hasOpticalCoverage = bucket.events.some((e) => e.hasOpticalCoverage);
    const hasThresholdCoverage = bucket.events.some(
      (e) => e.hasThresholdCoverage,
    );

    const domRxPowerDbm = latestEv.domRxPowerDbm ?? leadEv.domRxPowerDbm;
    const domTxPowerDbm = latestEv.domTxPowerDbm ?? leadEv.domTxPowerDbm;
    const lossOfSignal = bucket.events.some((e) => e.lossOfSignal);
    const domTempC = latestEv.domTempC ?? leadEv.domTempC;
    const domVoltageV = latestEv.domVoltageV ?? leadEv.domVoltageV;

    const psuEv = [...bucket.events]
      .reverse()
      .find((e) => e.psuStatus !== undefined);
    const psuStatus = psuEv?.psuStatus;
    const psuFault = Boolean(psuEv?.psuFault);

    let psuRedundancyCue: string | undefined;
    if (psuStatus !== undefined) {
      const pStats = devicePsuStats.get(bucket.device);
      if (pStats) {
        if (psuFault && pStats.ok > 0) {
          psuRedundancyCue = `PSU redundancy lost — ${pStats.faulted} of ${pStats.total} PSUs faulted; remaining PSU carrying chassis load.`;
        } else if (psuFault) {
          psuRedundancyCue = `Chassis power critical — ${pStats.faulted} of ${pStats.total} observed PSUs faulted; no redundant PSU remaining.`;
        } else if (pStats.total >= 2 && pStats.faulted === 0) {
          psuRedundancyCue = `PSU redundancy intact (${pStats.ok}/${pStats.total} powering).`;
        } else {
          psuRedundancyCue = `Single PSU observed (${psuStatus}); redundancy not observed.`;
        }
      }
    }

    const fanEv = [...bucket.events]
      .reverse()
      .find((e) => e.fanStatus !== undefined);
    const fanStatus = fanEv?.fanStatus;
    const fanFault = Boolean(fanEv?.fanFault);

    const cpuValues = bucket.events
      .map((e) => e.cpuPct)
      .filter((v): v is number => v !== undefined);
    const cpuPct = cpuValues.length ? Math.max(...cpuValues) : undefined;
    const memValues = bucket.events
      .map((e) => e.memPct)
      .filter((v): v is number => v !== undefined);
    const memPct = memValues.length ? Math.max(...memValues) : undefined;

    const tcamAlert = bucket.events.some((e) => e.tcamAlert);
    const storageTypeUnknown = bucket.events.some((e) => e.storageTypeUnknown);
    const anyFlagged = bucket.events.some((e) => e.flagged);

    // Status determination (Review Focus #4: threshold MIBs or scale/precision absent -> never OK)
    let status: ProtocolStatus;
    const reasonSet = new Set<string>(bucket.events.flatMap((e) => e.reasons));

    if (anyFlagged) {
      status = "attention";
    } else if (storageTypeUnknown && memPct === undefined) {
      status = "unknown";
      reasonSet.add(
        "hrStorageType is absent; storage pool cannot be confirmed as physical RAM (hrStorageRam).",
      );
    } else if (isOpticalSensor && !hasOpticalCoverage) {
      status = "not_covered";
      reasonSet.add(
        "Optical DOM scale/precision or power readings are not covered in this feed.",
      );
    } else if (isOpticalSensor && !hasThresholdCoverage) {
      status = "not_covered";
      reasonSet.add(
        "Vendor DOM threshold MIBs are absent; threshold pass/fail is not covered.",
      );
    } else if (
      psuStatus !== undefined ||
      fanStatus !== undefined ||
      cpuPct !== undefined ||
      memPct !== undefined ||
      (isOpticalSensor && hasOpticalCoverage && hasThresholdCoverage)
    ) {
      status = "ok";
    } else {
      status = "not_covered";
      reasonSet.add("Hardware health telemetry is not covered on this row.");
    }

    if (bucket.unqualified) {
      reasonSet.add(
        "Unqualified source: Splunkbase Arista Telemetry TA (1918) is pending extraction.",
      );
    }

    const timestamps = bucket.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const sourcetypes = [...new Set(bucket.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(bucket.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);

    const severityTier = computePriorityTier({
      domRxPowerDbm,
      domTxPowerDbm,
      lossOfSignal,
      psuFault,
      fanFault,
      cpuPct,
      memPct,
      tcamAlert,
      thresholds,
    });

    rows.push({
      id: bucket.id,
      attention: status === "attention",
      sourceKind: bucket.sourceKind,
      sourceLabel: bucket.sourceLabel,
      unqualified: bucket.unqualified,
      device: bucket.device,
      ...(leadEv.serial ? { serial: leadEv.serial } : {}),
      subsystem: bucket.subsystem,
      ...(leadEv.entPhysicalName
        ? { entPhysicalName: leadEv.entPhysicalName }
        : {}),
      ...(leadEv.interfaceName ? { interfaceName: leadEv.interfaceName } : {}),
      ...(leadEv.transceiver ? { transceiver: leadEv.transceiver } : {}),
      isOpticalSensor,
      hasOpticalCoverage,
      hasThresholdCoverage,
      ...(domRxPowerDbm !== undefined ? { domRxPowerDbm } : {}),
      ...(domTxPowerDbm !== undefined ? { domTxPowerDbm } : {}),
      ...(lossOfSignal ? { lossOfSignal: true } : {}),
      ...(domTempC !== undefined ? { domTempC } : {}),
      ...(domVoltageV !== undefined ? { domVoltageV } : {}),
      ...(leadEv.rawSensorValue !== undefined
        ? { rawSensorValue: leadEv.rawSensorValue }
        : {}),
      ...(leadEv.scaleCode !== undefined
        ? { scaleCode: leadEv.scaleCode }
        : {}),
      ...(leadEv.scaleName ? { scaleName: leadEv.scaleName } : {}),
      ...(leadEv.scaleExponent !== undefined
        ? { scaleExponent: leadEv.scaleExponent }
        : {}),
      ...(leadEv.precision !== undefined
        ? { precision: leadEv.precision }
        : {}),
      ...(leadEv.sensorOperStatus
        ? { sensorOperStatus: leadEv.sensorOperStatus }
        : {}),
      ...(psuStatus !== undefined ? { psuStatus } : {}),
      psuFault,
      ...(psuRedundancyCue ? { psuRedundancyCue } : {}),
      ...(fanStatus !== undefined ? { fanStatus } : {}),
      fanFault,
      ...(cpuPct !== undefined ? { cpuPct } : {}),
      ...(memPct !== undefined ? { memPct } : {}),
      tcamAlert,
      eventCount: bucket.events.length,
      sourcetypes,
      nativeDetails,
      status,
      reasons: [...reasonSet],
      indexName: bucket.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
      severityTier,
    });
  }

  // Sort: Attention (degrading Rx/Tx optics -> PSU faults -> CPU/mem/TCAM) first,
  // then not_covered, then ok.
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
    const tr = a.severityTier - b.severityTier;
    if (tr !== 0) return tr;
    if (a.severityTier === 0 && b.severityTier === 0) {
      const aDbm = a.domRxPowerDbm ?? a.domTxPowerDbm ?? 0;
      const bDbm = b.domRxPowerDbm ?? b.domTxPowerDbm ?? 0;
      if (aDbm !== bDbm) return aDbm - bDbm;
    }
    return (
      a.device.localeCompare(b.device) || a.subsystem.localeCompare(b.subsystem)
    );
  });

  // 4 single-metric KPIs with units
  const opticalRows = rows.filter((r) => r.isOpticalSensor);
  const degradedOpticsCount = opticalRows.filter(
    (r) =>
      r.attention &&
      (Boolean(r.lossOfSignal) ||
        (r.domRxPowerDbm !== undefined &&
          r.domRxPowerDbm <= thresholds.rxWarnDbm) ||
        (r.domTxPowerDbm !== undefined &&
          r.domTxPowerDbm <= thresholds.txWarnDbm) ||
        (r.domTempC !== undefined && r.domTempC >= thresholds.tempWarnC) ||
        r.sensorOperStatus === "nonoperational" ||
        r.sensorOperStatus === "unavailable"),
  ).length;
  const anyOpticalValues = opticalRows.some((r) => r.hasOpticalCoverage);

  const psuRows = rows.filter((r) => r.psuStatus !== undefined);
  const psuFaultsCount = psuRows.filter((r) => r.psuFault).length;

  const cpuRows = rows.filter((r) => r.cpuPct !== undefined);
  const cpuHotCount = cpuRows.filter(
    (r) => (r.cpuPct ?? 0) >= thresholds.cpuWarnPct,
  ).length;

  const notCoveredSensorsCount = rows.filter(
    (r) =>
      r.status === "not_covered" ||
      (r.isOpticalSensor && !r.hasThresholdCoverage),
  ).length;

  const sparkSource = trendEvents.length
    ? trendEvents
    : events.map((e) => e.event);
  const opticsSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) =>
      e.lossOfSignal
        ? 1
        : e.domRxPowerDbm !== undefined
          ? e.domRxPowerDbm <= thresholds.rxWarnDbm
            ? 1
            : 0
          : undefined,
  );
  const psuSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) => (e.psuFault !== undefined ? (e.psuFault ? 1 : 0) : undefined),
  );
  const cpuSpark = buildSparklineBuckets(
    sparkSource,
    earliest,
    latest,
    (e) => e.timestamp,
    (e) => e.cpuPct,
  );

  const isDegradedSample = capped || anyPartial;
  const capPrefix = capped ? "≥ " : "";
  const capHintSuffix = capped ? " (lower bound; sample capped)" : "";
  const trendHintSuffix = trendCapped
    ? " (sparkline trend truncated at 256 rows)"
    : "";

  const kpis: ProtocolKpi[] = [
    {
      id: "degraded-optics",
      label: "Degraded optics",
      value: anyOpticalValues
        ? `${capPrefix}${formatCount(degradedOpticsCount)}`
        : "Not covered",
      ...(anyOpticalValues
        ? { unit: degradedOpticsCount === 1 ? "optic" : "optics" }
        : {}),
      status: !anyOpticalValues
        ? "not_covered"
        : degradedOpticsCount > 0
          ? "attention"
          : opticalRows.some((r) => r.hasThresholdCoverage)
            ? isDegradedSample
              ? "unknown"
              : "ok"
            : "not_covered",
      hint: `Optics with Rx ≤ ${thresholds.rxWarnDbm} dBm, Tx ≤ ${thresholds.txWarnDbm} dBm, or Temp ≥ ${thresholds.tempWarnC}°C${capHintSuffix}${opticsSpark.length ? trendHintSuffix : ""}`,
      ...(opticsSpark.length ? { sparkline: opticsSpark } : {}),
    },
    {
      id: "psu-faults",
      label: "PSU faults",
      value: psuRows.length
        ? `${capPrefix}${formatCount(psuFaultsCount)}`
        : "Not covered",
      ...(psuRows.length
        ? { unit: psuFaultsCount === 1 ? "fault" : "faults" }
        : {}),
      status: !psuRows.length
        ? "not_covered"
        : psuFaultsCount > 0
          ? "attention"
          : isDegradedSample
            ? "unknown"
            : "ok",
      hint: `Power modules reporting non-normal or disconnected state${capHintSuffix}${psuSpark.length ? trendHintSuffix : ""}`,
      ...(psuSpark.length ? { sparkline: psuSpark } : {}),
    },
    {
      id: "cpu-hot",
      label: "CPU hot",
      value: cpuRows.length
        ? `${capPrefix}${formatCount(cpuHotCount)}`
        : "Not covered",
      ...(cpuRows.length ? { unit: cpuHotCount === 1 ? "host" : "hosts" } : {}),
      status: !cpuRows.length
        ? "not_covered"
        : cpuHotCount > 0
          ? "attention"
          : isDegradedSample
            ? "unknown"
            : "ok",
      hint: `Hosts with CPU ≥ ${thresholds.cpuWarnPct}%${capHintSuffix}${cpuSpark.length ? trendHintSuffix : ""}`,
      ...(cpuSpark.length ? { sparkline: cpuSpark } : {}),
    },
    {
      id: "not-covered-sensors",
      label: "Not covered sensors",
      value: `${capPrefix}${formatCount(notCoveredSensorsCount)}`,
      unit: notCoveredSensorsCount === 1 ? "sensor" : "sensors",
      status:
        notCoveredSensorsCount > 0
          ? "not_covered"
          : isDegradedSample
            ? "unknown"
            : "ok",
      hint: `Sensors missing scale, precision, or vendor DOM threshold MIBs${capHintSuffix}`,
    },
  ];

  // Matrix: Device × Transceiver/Subsystem
  const rowOrder = new Map<string, { attention: boolean; rank: number }>();
  const colSet = new Set<string>();
  for (const r of rows) {
    const prev = rowOrder.get(r.device) ?? { attention: false, rank: 4 };
    prev.attention = prev.attention || r.attention;
    prev.rank = Math.min(prev.rank, statusRank[r.status]);
    rowOrder.set(r.device, prev);
    colSet.add(r.subsystem);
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

  const cellBuckets = new Map<string, OpticsHardwareRow[]>();
  for (const r of rows) {
    const key = `${r.device}\0${r.subsystem}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }
  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellBuckets.values()) {
    const lead = groupRows[0];
    const rawCellStatus: ProtocolStatus = groupRows.some(
      (r) => r.status === "attention",
    )
      ? "attention"
      : groupRows.some((r) => r.status === "unknown")
        ? "unknown"
        : groupRows.some((r) => r.status === "ok")
          ? "ok"
          : "not_covered";
    const cellStatus: ProtocolStatus =
      rawCellStatus === "ok" && isDegradedSample ? "unknown" : rawCellStatus;
    const cellValue =
      cellStatus === "attention"
        ? formatAttentionCellLabel(lead)
        : cellStatus === "not_covered"
          ? "Not covered"
          : cellStatus === "unknown"
            ? "Unknown"
            : lead.psuStatus
              ? lead.psuStatus
              : lead.cpuPct !== undefined
                ? `CPU ${Math.round(lead.cpuPct)}%`
                : "OK";
    matrixCells.push({
      row: lead.device,
      col: lead.subsystem,
      status: cellStatus,
      value: cellValue,
      detail: lead.reasons[0] ?? `${lead.sourceLabel}: ${lead.subsystem}`,
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline for timestamped alerts/readings
  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event }, idx) => ({
      id: `${makeOpticsHardwareRowId(event.sourceKind, event.device, event.subsystem)}\u001f${idx}`,
      lane: `${event.device} · ${event.subsystem}`,
      timestamp: event.timestamp,
      kind: event.flagged ? "attention" : "ok",
      label: event.flagged
        ? (event.reasons[0] ?? `${event.sourceLabel} alert`)
        : event.domRxPowerDbm !== undefined
          ? `Rx ${event.domRxPowerDbm.toFixed(1)} dBm`
          : event.psuStatus
            ? `PSU ${event.psuStatus}`
            : event.cpuPct !== undefined
              ? `CPU ${Math.round(event.cpuPct)}%`
              : event.subsystem,
      detail: event.reasons.join("; ") || undefined,
    }));

  // Single-sentence verdict above the fold (no raw >= thresholds in verdict)
  const flaggedRows = rows.filter((r) => r.status === "attention");
  const unknownRows = rows.filter((r) => r.status === "unknown");
  const coveredOkRows = rows.filter((r) => r.status === "ok");
  const notCoveredRows = rows.filter((r) => r.status === "not_covered");
  const anyUnqualified = rows.some((r) => r.unqualified);

  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (flaggedRows.length > 0) {
    const devices = [...new Set(flaggedRows.map((r) => r.device))].slice(0, 2);
    const noun = flaggedRows.length === 1 ? "subsystem" : "subsystems";
    verdict = `${flaggedRows.length} optical or hardware ${noun} need attention on ${devices.join(", ")}.`;
    verdictStatus = "attention";
  } else if (unknownRows.length > 0) {
    verdict = `${unknownRows.length} hardware ${unknownRows.length === 1 ? "subsystem has" : "subsystems have"} unknown storage/memory coverage (hrStorageType absent).`;
    verdictStatus = "unknown";
  } else if (coveredOkRows.length > 0 && notCoveredRows.length === 0) {
    verdict = `All ${coveredOkRows.length} covered hardware subsystems are within expected bounds.`;
    verdictStatus = "ok";
  } else if (coveredOkRows.length > 0) {
    verdict = `${coveredOkRows.length} hardware subsystems are within bounds; ${notCoveredRows.length} lack scale or threshold coverage.`;
    verdictStatus = "attention";
  } else {
    verdict = `${rows.length} optical or hardware ${rows.length === 1 ? "sensor" : "sensors"} observed without threshold or scale coverage.`;
    verdictStatus = "not_covered";
  }

  if (anyUnqualified && !verdict.toLowerCase().includes("unqualified")) {
    verdict = `${verdict} Arista 1918 remains unqualified.`;
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : unknownRows.length > 0 &&
        flaggedRows.length === 0 &&
        coveredOkRows.length === 0
      ? "unknown"
      : coveredOkRows.length === 0 && flaggedRows.length === 0
        ? "not_covered"
        : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    coveredOkRows.length === 0 && flaggedRows.length === 0 && !anyPartial
      ? "Not covered"
      : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); optics and hardware visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); optics and hardware visibility is incomplete.`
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

export interface InvestigateOpticsHardwareOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

function isUnqualifiedOpticsKind(kind: OpticsHardwareConcreteKind): boolean {
  if (kind === "gnmi_dom") return !GNMI_DOM_SCHEMA_QUALIFIED;
  if (kind === "arista_dom") return !ARISTA_1918_SCHEMA_QUALIFIED;
  return false;
}

export function resolveOpticsSourcesForProfile(
  thresholds: ResolvedOpticsHardwareThresholds,
): OpticsHardwareConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  const kinds: OpticsHardwareConcreteKind[] = [
    "sc4snmp_metrics",
    "meraki_optics",
    "catalyst_health",
  ];
  if (ARISTA_1918_SCHEMA_QUALIFIED) kinds.push("arista_dom");
  return kinds;
}

/**
 * Executes the on-demand Optics & Hardware Health investigation across
 * configured `optics_hardware` profiles, keeping SC4SNMP `| mstats`, Meraki
 * JSON, Catalyst DeviceHealth/Issue, and unqualified Arista DOM strictly
 * isolated without cross-joins.
 */
export async function investigateOpticsHardware(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateOpticsHardwareOptions = {},
): Promise<OpticsHardwareInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "optics_hardware",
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
      bannerReason: `No optics_hardware profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedOpticsHardwareEvent;
      indexName: string;
    }[] = [];
    const trendCollected: NormalizedOpticsHardwareEvent[] = [];
    let capped = false;
    let trendCapped = false;
    const primaryThresholds = resolveOpticsHardwareThresholds(scoped[0]);
    const allKinds = new Set<OpticsHardwareConcreteKind>();

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveOpticsHardwareThresholds(profile);
      const kinds = resolveOpticsSourcesForProfile(thresholds);
      for (const k of kinds) allKinds.add(k);

      const tasks: Promise<void>[] = [];

      if (kinds.includes("sc4snmp_metrics")) {
        tasks.push(
          (async () => {
            signal.throwIfAborted();
            const [sensorRes, ciscoSensorRes, chassisRes] = await Promise.all([
              runBoundedMetricsSummary(client, {
                ...buildOpticsSc4snmpSensorSummaryOptions({
                  profile,
                  earliest: profileRequest.earliest,
                  latest: profileRequest.latest,
                  filter: request.filter,
                  maxRows: 256,
                }),
                signal,
                keySuffix: "sc4snmp_sensor",
              }),
              runBoundedMetricsSummary(client, {
                ...buildOpticsSc4snmpSensorSummaryOptions({
                  profile,
                  earliest: profileRequest.earliest,
                  latest: profileRequest.latest,
                  filter: request.filter,
                  maxRows: 256,
                  ciscoEntityMib: true,
                }),
                signal,
                keySuffix: "sc4snmp_cisco_sensor",
              }),
              runBoundedMetricsSummary(client, {
                ...buildOpticsSc4snmpChassisSummaryOptions({
                  profile,
                  earliest: profileRequest.earliest,
                  latest: profileRequest.latest,
                  filter: request.filter,
                  maxRows: 256,
                }),
                signal,
                keySuffix: "sc4snmp_chassis",
              }),
            ]);

            outcomes.push(sensorRes.outcome);
            if (
              ciscoSensorRes.outcome.state === "blocked" ||
              ciscoSensorRes.outcome.state === "unavailable" ||
              ciscoSensorRes.rows.length > 0
            ) {
              outcomes.push(ciscoSensorRes.outcome);
            }
            if (
              chassisRes.outcome.state === "blocked" ||
              chassisRes.outcome.state === "unavailable" ||
              chassisRes.rows.length > 0
            ) {
              outcomes.push(chassisRes.outcome);
            }
            if (
              sensorRes.capped ||
              ciscoSensorRes.capped ||
              chassisRes.capped
            ) {
              capped = true;
            }

            // When sensor summary hit 256-row cap with asc sort (prioritizing
            // negative Rx dBm / LOS), fetch a bounded desc pass so high-temp
            // or high-power sensors are also represented.
            const highFollowUps: Promise<ProtocolRow[]>[] = [];
            if (sensorRes.capped) {
              highFollowUps.push(
                runBoundedMetricsSummary(client, {
                  ...buildOpticsSc4snmpSensorSummaryOptions({
                    profile,
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    filter: request.filter,
                    maxRows: 256,
                    rankOrder: "desc",
                  }),
                  signal,
                  keySuffix: "sc4snmp_sensor_high",
                })
                  .then((r) => r.rows)
                  .catch((error) => {
                    if (signal.aborted) throw error;
                    return [];
                  }),
              );
            }
            if (ciscoSensorRes.capped) {
              highFollowUps.push(
                runBoundedMetricsSummary(client, {
                  ...buildOpticsSc4snmpSensorSummaryOptions({
                    profile,
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    filter: request.filter,
                    maxRows: 256,
                    ciscoEntityMib: true,
                    rankOrder: "desc",
                  }),
                  signal,
                  keySuffix: "sc4snmp_cisco_sensor_high",
                })
                  .then((r) => r.rows)
                  .catch((error) => {
                    if (signal.aborted) throw error;
                    return [];
                  }),
              );
            }
            const highRows = (await Promise.all(highFollowUps)).flat();

            const seenSensorKeys = new Set<string>();
            const dedupedSensorRows: ProtocolRow[] = [];
            for (const row of [
              ...sensorRes.rows,
              ...ciscoSensorRes.rows,
              ...highRows,
            ]) {
              const sKey = [
                asString(row.host),
                asString(row.entPhysicalName),
                asString(row.entPhysicalDescr),
                asString(row.ifName),
                asString(row.ifIndex),
                asString(row.metric_name),
              ].join("\0");
              if (seenSensorKeys.has(sKey)) continue;
              seenSensorKeys.add(sKey);
              dedupedSensorRows.push(row);
            }

            const profileEvents: NormalizedOpticsHardwareEvent[] = [];
            for (const row of [...dedupedSensorRows, ...chassisRes.rows]) {
              const norm = normalizeSc4snmpOpticsRow(row, thresholds);
              if (norm) {
                profileEvents.push(norm);
                collected.push({ event: norm, indexName: profile.index });
              }
            }

            if (profileEvents.length > 0) {
              signal.throwIfAborted();
              const topHosts = Array.from(
                new Set(profileEvents.map((e) => e.device).filter(Boolean)),
              ).slice(0, MAX_TREND_ENTITIES);
              if (topHosts.length > 0) {
                const trendRes = await runBoundedMetricsTrend(client, {
                  ...buildOpticsSc4snmpTrendOptions({
                    profile,
                    entityValues: topHosts,
                    earliest: profileRequest.earliest,
                    latest: profileRequest.latest,
                    maxRows: 256,
                  }),
                  signal,
                  keySuffix: "sc4snmp_trend",
                });
                if (
                  trendRes.outcome.state === "blocked" ||
                  trendRes.outcome.state === "unavailable"
                ) {
                  outcomes.push(trendRes.outcome);
                }
                if (trendRes.capped) trendCapped = true;
                for (const row of trendRes.rows) {
                  const norm = normalizeSc4snmpOpticsRow(row, thresholds);
                  if (norm) trendCollected.push(norm);
                }
              }
            }
          })(),
        );
      }

      if (kinds.includes("meraki_optics")) {
        tasks.push(
          (async () => {
            signal.throwIfAborted();
            const spl = buildOpticsMerakiSearch({
              index: profile.index,
              filter: request.filter,
              maxRows: 256,
            });
            const res = await runBoundedProtocolSearch(client, {
              lens: "optics_hardware",
              profile,
              spl,
              earliest: profileRequest.earliest,
              latest: profileRequest.latest,
              signal,
              keySuffix: "meraki_optics",
            });
            outcomes.push(res.outcome);
            if (res.capped) capped = true;
            for (const row of res.rows) {
              for (const norm of normalizeMerakiOpticsRows(row, thresholds)) {
                collected.push({ event: norm, indexName: profile.index });
              }
            }
          })(),
        );
      }

      if (kinds.includes("catalyst_health")) {
        tasks.push(
          (async () => {
            signal.throwIfAborted();
            const spl = buildOpticsCatalystSearch({
              index: profile.index,
              filter: request.filter,
              maxRows: 256,
            });
            const res = await runBoundedProtocolSearch(client, {
              lens: "optics_hardware",
              profile,
              spl,
              earliest: profileRequest.earliest,
              latest: profileRequest.latest,
              signal,
              keySuffix: "catalyst_health",
            });
            outcomes.push(res.outcome);
            if (res.capped) capped = true;
            for (const row of res.rows) {
              const norm = normalizeCatalystHealthRow(row, thresholds);
              if (norm)
                collected.push({ event: norm, indexName: profile.index });
            }
          })(),
        );
      }

      if (kinds.includes("gnmi_dom")) {
        if (!GNMI_DOM_SCHEMA_QUALIFIED) {
          outcomes.push({
            source: "protocol_optics_hardware",
            profile: profile.id,
            state: "unavailable",
            detail: GNMI_DOM_UNQUALIFIED_DETAIL,
          });
        }
      }

      if (kinds.includes("arista_dom")) {
        tasks.push(
          (async () => {
            signal.throwIfAborted();
            const spl = buildOpticsAristaDomSearch({
              index: profile.index,
              filter: request.filter,
              maxRows: 256,
            });
            const res = await runBoundedProtocolSearch(client, {
              lens: "optics_hardware",
              profile,
              spl,
              earliest: profileRequest.earliest,
              latest: profileRequest.latest,
              signal,
              keySuffix: "arista_dom",
            });
            outcomes.push(res.outcome);
            if (res.capped) capped = true;
            for (const row of res.rows) {
              const norm = normalizeAristaDomRow(row, thresholds);
              if (norm)
                collected.push({ event: norm, indexName: profile.index });
            }
          })(),
        );
      }

      await Promise.all(tasks);
    }

    const unqualifiedOnly =
      allKinds.size > 0 && [...allKinds].every(isUnqualifiedOpticsKind);

    return buildOpticsHardwareAnalysis({
      events: collected,
      ...(trendCollected.length ? { trendEvents: trendCollected } : {}),
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      trendCapped,
      unqualifiedOnly,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    optics_hardware: validateOpticsHardwareExtra,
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
 * Hub "Check all" summary runner for `optics_hardware`.
 */
export async function summarizeOpticsHardware(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateOpticsHardwareOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateOpticsHardware(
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
    lens: "optics_hardware",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
