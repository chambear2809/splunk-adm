export type RemoteSaseSourceKind =
  "auto" | "umbrella" | "zscaler" | "asa_vpn" | "globalprotect" | "nvm";

/** Official SASE/VPN TAs remain UNQUALIFIED until live readback. */
export const REMOTE_SASE_SCHEMA_QUALIFIED = false as const;

export interface RemoteSaseExtraConfig {
  sourceKind?: RemoteSaseSourceKind;
  blockWarnCount?: number;
  flapWarnCount?: number;
  latencyWarnMs?: number;
  lossWarnPct?: number;
}

export interface ResolvedRemoteSaseThresholds {
  sourceKind: RemoteSaseSourceKind;
  blockWarnCount: number;
  flapWarnCount: number;
  latencyWarnMs: number;
  lossWarnPct: number;
}

export const DEFAULT_REMOTE_SASE_THRESHOLDS: ResolvedRemoteSaseThresholds = {
  sourceKind: "auto",
  blockWarnCount: 1,
  flapWarnCount: 1,
  latencyWarnMs: 250,
  lossWarnPct: 2,
};

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "blockWarnCount",
  "flapWarnCount",
  "latencyWarnMs",
  "lossWarnPct",
]);

const ALLOWED_SOURCE_KINDS = new Set<RemoteSaseSourceKind>([
  "auto",
  "umbrella",
  "zscaler",
  "asa_vpn",
  "globalprotect",
  "nvm",
]);

function validatePositiveInt(
  value: unknown,
  keyName: string,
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
      `remote_sase extra.${keyName} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `remote_sase`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls in the lens adapter or React view into `protocols-core`.
 */
export function validateRemoteSaseExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported remote_sase profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as RemoteSaseSourceKind)
    ) {
      throw new Error(
        'remote_sase extra.sourceKind must be "auto", "umbrella", "zscaler", "asa_vpn", "globalprotect", or "nvm".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.blockWarnCount !== undefined) {
    out.blockWarnCount = validatePositiveInt(
      extra.blockWarnCount,
      "blockWarnCount",
      1,
      100_000,
    );
  }
  if (extra.flapWarnCount !== undefined) {
    out.flapWarnCount = validatePositiveInt(
      extra.flapWarnCount,
      "flapWarnCount",
      1,
      100_000,
    );
  }
  if (extra.latencyWarnMs !== undefined) {
    out.latencyWarnMs = validatePositiveInt(
      extra.latencyWarnMs,
      "latencyWarnMs",
      1,
      60_000,
    );
  }
  if (extra.lossWarnPct !== undefined) {
    out.lossWarnPct = validatePositiveInt(
      extra.lossWarnPct,
      "lossWarnPct",
      1,
      100,
    );
  }
  return Object.keys(out).length ? out : undefined;
}
