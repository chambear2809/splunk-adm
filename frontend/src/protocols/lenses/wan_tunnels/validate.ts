export type WanTunnelsSourceKind =
  | "auto"
  | "catalyst_sdwan"
  | "meraki"
  | "pan_vpn"
  | "fortigate_sdwan"
  | "aruba_edgeconnect"
  | "aruba_wan";

export interface WanTunnelsExtraConfig {
  sourceKind?: WanTunnelsSourceKind;
  lossWarnPct?: number;
  latencyWarnMs?: number;
  jitterWarnMs?: number;
  flapWarnCount?: number;
}

export interface ResolvedWanTunnelsThresholds {
  sourceKind: WanTunnelsSourceKind;
  lossWarnPct: number;
  latencyWarnMs: number;
  jitterWarnMs: number;
  flapWarnCount: number;
}

export const DEFAULT_WAN_TUNNELS_THRESHOLDS: ResolvedWanTunnelsThresholds = {
  sourceKind: "auto",
  lossWarnPct: 2,
  latencyWarnMs: 100,
  jitterWarnMs: 30,
  flapWarnCount: 1,
};

const ALLOWED_SOURCE_KINDS = new Set<WanTunnelsSourceKind>([
  "auto",
  "catalyst_sdwan",
  "meraki",
  "pan_vpn",
  "fortigate_sdwan",
  "aruba_edgeconnect",
  "aruba_wan",
]);

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "lossWarnPct",
  "latencyWarnMs",
  "jitterWarnMs",
  "flapWarnCount",
]);

function assertFiniteInRange(
  value: unknown,
  keyName: string,
  min: number,
  max: number,
  options?: { minExclusive?: boolean; integer?: boolean },
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`wan_tunnels extra.${keyName} must be a finite number.`);
  }
  if (options?.integer && !Number.isInteger(value)) {
    throw new Error(`wan_tunnels extra.${keyName} must be an integer.`);
  }
  const tooLow = options?.minExclusive ? value <= min : value < min;
  if (tooLow || value > max) {
    const lower = options?.minExclusive ? `> ${min}` : `>= ${min}`;
    throw new Error(
      `wan_tunnels extra.${keyName} must be ${lower} and <= ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on `wan_tunnels`.
 * Kept in its own dependency-free module so `registry.ts` never eagerly pulls in
 * the lens adapter or React view into `protocols-core`.
 */
export function validateWanTunnelsExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported wan_tunnels profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as WanTunnelsSourceKind)
    ) {
      throw new Error(
        'wan_tunnels extra.sourceKind must be "auto", "catalyst_sdwan", "meraki", "pan_vpn", "fortigate_sdwan", "aruba_edgeconnect", or "aruba_wan".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.lossWarnPct !== undefined) {
    out.lossWarnPct = assertFiniteInRange(
      extra.lossWarnPct,
      "lossWarnPct",
      0,
      100,
      { minExclusive: true },
    );
  }
  if (extra.latencyWarnMs !== undefined) {
    out.latencyWarnMs = assertFiniteInRange(
      extra.latencyWarnMs,
      "latencyWarnMs",
      0,
      60_000,
      { minExclusive: true },
    );
  }
  if (extra.jitterWarnMs !== undefined) {
    out.jitterWarnMs = assertFiniteInRange(
      extra.jitterWarnMs,
      "jitterWarnMs",
      0,
      10_000,
      { minExclusive: true },
    );
  }
  if (extra.flapWarnCount !== undefined) {
    out.flapWarnCount = assertFiniteInRange(
      extra.flapWarnCount,
      "flapWarnCount",
      1,
      1_000_000,
      { integer: true },
    );
  }
  return Object.keys(out).length ? out : undefined;
}
