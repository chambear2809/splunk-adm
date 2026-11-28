export type OpticsHardwareSourceKind =
  | "auto"
  | "sc4snmp_metrics"
  | "arista_dom"
  | "meraki_optics"
  | "catalyst_health"
  | "gnmi_dom";

/** OpenConfig gNMI transceiver DOM remains live-unverified. */
export const GNMI_DOM_SCHEMA_QUALIFIED = false as const;

export interface OpticsHardwareExtraConfig {
  sourceKind?: OpticsHardwareSourceKind;
  rxWarnDbm?: number;
  txWarnDbm?: number;
  tempWarnC?: number;
  cpuWarnPct?: number;
  memWarnPct?: number;
}

export interface ResolvedOpticsHardwareThresholds {
  sourceKind: OpticsHardwareSourceKind;
  rxWarnDbm: number;
  txWarnDbm: number;
  tempWarnC: number;
  cpuWarnPct: number;
  memWarnPct: number;
}

export const DEFAULT_OPTICS_HARDWARE_THRESHOLDS: ResolvedOpticsHardwareThresholds =
  {
    sourceKind: "auto",
    rxWarnDbm: -12,
    txWarnDbm: -10,
    tempWarnC: 70,
    cpuWarnPct: 85,
    memWarnPct: 85,
  };

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "rxWarnDbm",
  "txWarnDbm",
  "tempWarnC",
  "cpuWarnPct",
  "memWarnPct",
]);

const ALLOWED_SOURCE_KINDS = new Set<OpticsHardwareSourceKind>([
  "auto",
  "sc4snmp_metrics",
  "arista_dom",
  "meraki_optics",
  "catalyst_health",
  "gnmi_dom",
]);

function validateIntThreshold(
  value: unknown,
  fieldName: string,
  min: number,
  max: number,
): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(
      `optics_hardware extra.${fieldName} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `optics_hardware`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls in the lens adapter or React view into `protocols-core`.
 */
export function validateOpticsHardwareExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    throw new Error("optics_hardware profile extra must be a plain object.");
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported optics_hardware profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as OpticsHardwareSourceKind)
    ) {
      throw new Error(
        'optics_hardware extra.sourceKind must be "auto", "sc4snmp_metrics", "arista_dom", "meraki_optics", "catalyst_health", or "gnmi_dom".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.rxWarnDbm !== undefined) {
    out.rxWarnDbm = validateIntThreshold(extra.rxWarnDbm, "rxWarnDbm", -40, 10);
  }
  if (extra.txWarnDbm !== undefined) {
    out.txWarnDbm = validateIntThreshold(extra.txWarnDbm, "txWarnDbm", -40, 10);
  }
  if (extra.tempWarnC !== undefined) {
    out.tempWarnC = validateIntThreshold(extra.tempWarnC, "tempWarnC", 1, 120);
  }
  if (extra.cpuWarnPct !== undefined) {
    out.cpuWarnPct = validateIntThreshold(
      extra.cpuWarnPct,
      "cpuWarnPct",
      1,
      100,
    );
  }
  if (extra.memWarnPct !== undefined) {
    out.memWarnPct = validateIntThreshold(
      extra.memWarnPct,
      "memWarnPct",
      1,
      100,
    );
  }
  return Object.keys(out).length ? out : undefined;
}
