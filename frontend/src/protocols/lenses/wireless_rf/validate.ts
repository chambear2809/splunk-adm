export type WirelessRfSourceKind =
  "auto" | "meraki_wireless" | "dnac_client" | "wlc_syslog" | "aruba_rf";

export interface WirelessRfExtraConfig {
  sourceKind?: WirelessRfSourceKind;
  sourcetype?: string;
  rssiWarnDbm?: number;
  lossWarnPct?: number;
  retryWarnPct?: number;
}

export interface ResolvedWirelessRfThresholds {
  sourceKind: WirelessRfSourceKind;
  sourcetype?: string;
  rssiWarnDbm: number;
  lossWarnPct: number;
  retryWarnPct: number;
}

export const DEFAULT_WIRELESS_RF_THRESHOLDS: ResolvedWirelessRfThresholds = {
  sourceKind: "auto",
  rssiWarnDbm: -75,
  lossWarnPct: 5,
  retryWarnPct: 20,
};

const ALLOWED_EXTRA_KEYS = new Set<string>([
  "sourceKind",
  "sourcetype",
  "rssiWarnDbm",
  "lossWarnPct",
  "retryWarnPct",
]);

const ALLOWED_SOURCE_KINDS = new Set<WirelessRfSourceKind>([
  "auto",
  "meraki_wireless",
  "dnac_client",
  "wlc_syslog",
  "aruba_rf",
]);

const SOURCETYPE_RE = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,79}$/;

function matchesAutoSourcetypePrefix(sourcetype: string): boolean {
  const st = sourcetype.toLowerCase();
  return (
    st.startsWith("meraki:") ||
    st.startsWith("cisco:dnac:") ||
    st.startsWith("cisco:catalyst:") ||
    st === "cisco:ios"
  );
}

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
      `wireless_rf extra.${fieldName} must be an integer between ${min} and ${max}.`,
    );
  }
  return value;
}

/**
 * Fail-closed validator for `adm_protocol_profiles` `extra` configuration on
 * `wireless_rf`. Kept in its own dependency-free module so `registry.ts`
 * never eagerly pulls in the lens adapter or React view into `protocols-core`.
 */
export function validateWirelessRfExtra(
  extra: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (extra === undefined) return undefined;
  if (typeof extra !== "object" || extra === null || Array.isArray(extra)) {
    throw new Error("wireless_rf profile extra must be a plain object.");
  }
  for (const key of Object.keys(extra)) {
    if (!ALLOWED_EXTRA_KEYS.has(key)) {
      throw new Error(
        `Unsupported wireless_rf profile extra configuration key "${key}".`,
      );
    }
  }
  const out: Record<string, unknown> = {};
  if (extra.sourceKind !== undefined) {
    if (
      typeof extra.sourceKind !== "string" ||
      !ALLOWED_SOURCE_KINDS.has(extra.sourceKind as WirelessRfSourceKind)
    ) {
      throw new Error(
        'wireless_rf extra.sourceKind must be "auto", "meraki_wireless", "dnac_client", "wlc_syslog", or "aruba_rf".',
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
        "wireless_rf extra.sourcetype must be a valid sourcetype string (1-80 characters).",
      );
    }
    out.sourcetype = extra.sourcetype;
  }
  if (
    out.sourcetype !== undefined &&
    (out.sourceKind === undefined || out.sourceKind === "auto") &&
    !matchesAutoSourcetypePrefix(out.sourcetype as string)
  ) {
    throw new Error(
      `wireless_rf extra.sourcetype "${out.sourcetype}" requires an explicit concrete extra.sourceKind ("meraki_wireless", "dnac_client", "wlc_syslog", or "aruba_rf") instead of "auto".`,
    );
  }
  if (extra.rssiWarnDbm !== undefined) {
    out.rssiWarnDbm = validateIntThreshold(
      extra.rssiWarnDbm,
      "rssiWarnDbm",
      -110,
      -20,
    );
  }
  if (extra.lossWarnPct !== undefined) {
    out.lossWarnPct = validateIntThreshold(
      extra.lossWarnPct,
      "lossWarnPct",
      1,
      100,
    );
  }
  if (extra.retryWarnPct !== undefined) {
    out.retryWarnPct = validateIntThreshold(
      extra.retryWarnPct,
      "retryWarnPct",
      1,
      100,
    );
  }
  return Object.keys(out).length ? out : undefined;
}
