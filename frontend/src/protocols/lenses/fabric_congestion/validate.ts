export type FabricCongestionSourceKind =
  | "auto"
  | "nd_congestion"
  | "nd_anomalies"
  | "mso"
  | "hyperfabric"
  | "mds"
  | "arista_lanz";

export interface FabricCongestionExtraConfig {
  sourceKind?: FabricCongestionSourceKind;
  sourcetype?: string;
  pfcWarnCount?: number;
  ecnWarnCount?: number;
  b2bZeroWarnCount?: number;
}

export interface ResolvedFabricCongestionThresholds {
  sourceKind: FabricCongestionSourceKind;
  sourcetype?: string;
  pfcWarnCount: number;
  ecnWarnCount: number;
  b2bZeroWarnCount: number;
}

export const DEFAULT_FABRIC_CONGESTION_THRESHOLDS: ResolvedFabricCongestionThresholds =
  {
    sourceKind: "auto",
    pfcWarnCount: 1,
    ecnWarnCount: 1,
    b2bZeroWarnCount: 1,
  };

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "sourcetype",
  "pfcWarnCount",
  "ecnWarnCount",
  "b2bZeroWarnCount",
]);

const ALLOWED_SOURCE_KINDS = new Set<FabricCongestionSourceKind>([
  "auto",
  "nd_congestion",
  "nd_anomalies",
  "mso",
  "hyperfabric",
  "mds",
  "arista_lanz",
]);

const SOURCETYPE_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$/;

function validateWarnCount(value: unknown, fieldName: string): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > 1_000_000
  ) {
    throw new Error(
      `fabric_congestion extra.${fieldName} must be an integer between 1 and 1000000.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `fabric_congestion`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls in the lens adapter or React view into `protocols-core`.
 */
export function validateFabricCongestionExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported fabric_congestion profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as FabricCongestionSourceKind)
    ) {
      throw new Error(
        'fabric_congestion extra.sourceKind must be "auto", "nd_congestion", "nd_anomalies", "mso", "hyperfabric", "mds", or "arista_lanz".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.sourcetype !== undefined) {
    if (
      typeof extra.sourcetype !== "string" ||
      !SOURCETYPE_RE.test(extra.sourcetype)
    ) {
      throw new Error(
        "fabric_congestion extra.sourcetype must be a valid sourcetype string (1-80 characters).",
      );
    }
    if (out.sourceKind === undefined || out.sourceKind === "auto") {
      throw new Error(
        'fabric_congestion extra.sourcetype requires an explicit non-"auto" sourceKind.',
      );
    }
    out.sourcetype = extra.sourcetype;
  }
  if (extra.pfcWarnCount !== undefined) {
    out.pfcWarnCount = validateWarnCount(extra.pfcWarnCount, "pfcWarnCount");
  }
  if (extra.ecnWarnCount !== undefined) {
    out.ecnWarnCount = validateWarnCount(extra.ecnWarnCount, "ecnWarnCount");
  }
  if (extra.b2bZeroWarnCount !== undefined) {
    out.b2bZeroWarnCount = validateWarnCount(
      extra.b2bZeroWarnCount,
      "b2bZeroWarnCount",
    );
  }
  return Object.keys(out).length ? out : undefined;
}
