export type NetworkAccessSourceKind = "auto" | "ise_syslog" | "ise_monitoring";

export interface NetworkAccessExtraConfig {
  sourceKind?: NetworkAccessSourceKind;
  failWarnCount?: number;
}

export interface ResolvedNetworkAccessThresholds {
  sourceKind: NetworkAccessSourceKind;
  failWarnCount: number;
}

export const DEFAULT_NETWORK_ACCESS_THRESHOLDS: ResolvedNetworkAccessThresholds =
  {
    sourceKind: "auto",
    failWarnCount: 1,
  };

const ALLOWED_EXTRA_KEYS = new Set<string>(["sourceKind", "failWarnCount"]);

const ALLOWED_SOURCE_KINDS = new Set<NetworkAccessSourceKind>([
  "auto",
  "ise_syslog",
  "ise_monitoring",
]);

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `network_access`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls in the lens adapter or React view into `protocols-core`.
 */
export function validateNetworkAccessExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported network_access profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as NetworkAccessSourceKind)
    ) {
      throw new Error(
        'network_access extra.sourceKind must be "auto", "ise_syslog", or "ise_monitoring".',
      );
    }
    out.sourceKind = extra.sourceKind;
  }
  if (extra.failWarnCount !== undefined) {
    if (
      typeof extra.failWarnCount !== "number" ||
      !Number.isInteger(extra.failWarnCount) ||
      extra.failWarnCount < 1 ||
      extra.failWarnCount > 100_000
    ) {
      throw new Error(
        "network_access extra.failWarnCount must be an integer between 1 and 100000.",
      );
    }
    out.failWarnCount = extra.failWarnCount;
  }
  return Object.keys(out).length ? out : undefined;
}
