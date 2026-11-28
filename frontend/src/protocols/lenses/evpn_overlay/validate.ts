export type EvpnOverlaySourceKind = "auto" | "yang_grpc" | "openconfig_evpn";

export interface EvpnOverlayExtraConfig {
  sourceKind?: EvpnOverlaySourceKind;
  routeScaleWarnCount?: number;
  holdTimeMinSec?: number;
  holdTimeMaxSec?: number;
}

export interface ResolvedEvpnOverlayThresholds {
  sourceKind: EvpnOverlaySourceKind;
  routeScaleWarnCount: number;
  holdTimeMinSec: number;
  holdTimeMaxSec: number;
}

export const DEFAULT_EVPN_OVERLAY_THRESHOLDS: ResolvedEvpnOverlayThresholds = {
  sourceKind: "auto",
  routeScaleWarnCount: 10000,
  holdTimeMinSec: 30,
  holdTimeMaxSec: 300,
};

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "routeScaleWarnCount",
  "holdTimeMinSec",
  "holdTimeMaxSec",
]);

const ALLOWED_SOURCE_KINDS = new Set<EvpnOverlaySourceKind>([
  "auto",
  "yang_grpc",
  "openconfig_evpn",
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
      `evpn_overlay extra.${fieldName} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `evpn_overlay`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls the lens adapter or React view into `protocols-core`.
 */
export function validateEvpnOverlayExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    throw new Error("evpn_overlay profile extra must be a plain object.");
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported evpn_overlay profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as EvpnOverlaySourceKind)
    ) {
      throw new Error(
        'evpn_overlay extra.sourceKind must be "auto", "yang_grpc", or "openconfig_evpn".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.routeScaleWarnCount !== undefined) {
    out.routeScaleWarnCount = validateIntThreshold(
      extra.routeScaleWarnCount,
      "routeScaleWarnCount",
      1,
      10_000_000,
    );
  }
  if (extra.holdTimeMinSec !== undefined) {
    out.holdTimeMinSec = validateIntThreshold(
      extra.holdTimeMinSec,
      "holdTimeMinSec",
      1,
      3600,
    );
  }
  if (extra.holdTimeMaxSec !== undefined) {
    out.holdTimeMaxSec = validateIntThreshold(
      extra.holdTimeMaxSec,
      "holdTimeMaxSec",
      1,
      3600,
    );
  }
  const resolvedMin =
    (out.holdTimeMinSec as number | undefined) ??
    DEFAULT_EVPN_OVERLAY_THRESHOLDS.holdTimeMinSec;
  const resolvedMax =
    (out.holdTimeMaxSec as number | undefined) ??
    DEFAULT_EVPN_OVERLAY_THRESHOLDS.holdTimeMaxSec;
  if (resolvedMin >= resolvedMax) {
    throw new Error(
      "evpn_overlay extra.holdTimeMinSec must be strictly less than holdTimeMaxSec.",
    );
  }
  return Object.keys(out).length ? out : undefined;
}
