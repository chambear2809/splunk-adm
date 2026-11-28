import { EVIDENCE_LIMITS, isObject, literal } from "../evidence";
import { FORBIDDEN_SENSITIVE_FIELDS } from "../../protocols/shared/fields";

export const OTEL_NETWORK_DEFAULT_MAX_ROWS = 256;
export const OTEL_NETWORK_MAX_METRICS_WINDOW_SECONDS = 7 * 86400;
export const OTEL_NETWORK_MAX_EVENTS_WINDOW_SECONDS = 86400;

export type OtelAdapterMaturity = "alpha_unqualified" | "unqualified";
export type OtelNormalizedStatus =
  "ok" | "attention" | "not_covered" | "none_observed" | "unknown";

export interface OtelCoverageMetadata {
  capped: boolean;
  maxRows?: number;
  inputCount: number;
  outputCount: number;
  crossSensorSummed: false;
  maturity: OtelAdapterMaturity;
  liveVerified: false;
  note: string;
}

const EXTRA_SENSITIVE_FIELD_RE =
  /^(?:_raw|.*_url|url\.(?:full|query|fragment)|uri_query|.*_user|user(?:_name|_id)?|enduser\..*|cookie|http\.request\.header\.(?:cookie|authorization)|password|passwd|key_passphrase|private_key|ssh_key|secret|token|access_token|bearer_token|api_key|authorization|db\.statement|sql_statement|payload|raw_packet|varbind_list|community|credentials)$/i;

export const OTEL_METRIC_NAME_RE = /^[A-Za-z][A-Za-z0-9._:-]{0,127}$/;
export const OTEL_DIMENSION_NAME_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,127}$/;
export const OTEL_ALIAS_RE = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

export function isSensitiveOtelField(field: string): boolean {
  const normalized = field.trim().toLowerCase();
  if (!normalized) return true;
  if (FORBIDDEN_SENSITIVE_FIELDS.has(normalized)) return true;
  if (EXTRA_SENSITIVE_FIELD_RE.test(normalized)) return true;
  return false;
}

export function validateOtelIndex(rawIndex: string): string {
  const idx = literal(rawIndex, 80);
  if (idx === "unconfigured_optional" || idx === "unconfigured_dns") {
    throw new Error(
      `Index selector "${idx}" is fail-closed until configured by an administrator.`,
    );
  }
  if (!/^[a-z][a-z0-9_-]{0,79}$/.test(idx)) {
    throw new Error(
      "Use a lowercase literal index name beginning with a letter.",
    );
  }
  return idx;
}

export function validatePositiveMaxRows(
  maxRows: number | undefined,
  defaultRows = OTEL_NETWORK_DEFAULT_MAX_ROWS,
): number {
  const requested = maxRows === undefined ? defaultRows : Math.trunc(maxRows);
  if (
    !Number.isFinite(requested) ||
    !Number.isInteger(requested) ||
    requested < 1 ||
    requested > EVIDENCE_LIMITS.input
  ) {
    throw new Error(
      `maxRows must be an integer between 1 and ${EVIDENCE_LIMITS.input}.`,
    );
  }
  return requested;
}

export function validateTimeBounds(
  earliest: number,
  latest: number,
  maxWindowSeconds: number,
): { earliest: number; latest: number } {
  const e = Math.trunc(earliest);
  const l = Math.trunc(latest);
  if (
    !Number.isFinite(e) ||
    !Number.isFinite(l) ||
    e <= 0 ||
    l <= e ||
    l > 253402300799 ||
    l - e > maxWindowSeconds
  ) {
    throw new Error(
      `Time window must have positive epoch bounds with duration <= ${maxWindowSeconds} seconds.`,
    );
  }
  return { earliest: e, latest: l };
}

export function quoteMetricName(name: string): string {
  if (!OTEL_METRIC_NAME_RE.test(name)) {
    throw new Error(`Invalid OTel metric name "${name}".`);
  }
  if (isSensitiveOtelField(name)) {
    throw new Error(`Metric name "${name}" is excluded for privacy.`);
  }
  return /[:-]/.test(name) ? `"${name}"` : name;
}

export function quoteDimensionName(name: string): string {
  if (!OTEL_DIMENSION_NAME_RE.test(name)) {
    throw new Error(`Invalid OTel dimension identifier "${name}".`);
  }
  if (isSensitiveOtelField(name)) {
    throw new Error(
      `Dimension "${name}" is strictly excluded for privacy/security.`,
    );
  }
  return /[.-]/.test(name) ? `"${name}"` : name;
}

export function assertSafeOtelSpl(
  spl: string,
  mode: "events" | "mstats",
): void {
  if (
    /\|\s*(?:fields|table|rename|foreach|stats|mstats)\s+[^|]*\*/i.test(spl)
  ) {
    throw new Error("OTel SPL must not use wildcard projections or metrics.");
  }
  if (mode === "events") {
    const headIdx = spl.search(/\|\s*head\b/i);
    const tableIdx = spl.search(/\|\s*table\b/i);
    if (headIdx < 0 || tableIdx < 0 || headIdx > tableIdx) {
      throw new Error("OTel event SPL must place | head before | table.");
    }
  } else {
    if (!spl.trimStart().startsWith("| mstats")) {
      throw new Error("OTel metrics SPL must start with | mstats.");
    }
    const headIdx = spl.search(/\|\s*head\b/i);
    if (headIdx < 0) {
      throw new Error("OTel metrics SPL must include a bounded | head.");
    }
  }
  const withoutRhsLiterals = spl
    .replace(/=\s*"(?:\\.|[^"\\])*"/g, "=")
    .replace(
      /\bIN\s*\(\s*"(?:\\.|[^"\\])*"(?:\s*,\s*"(?:\\.|[^"\\])*")*\s*\)/gi,
      "IN ()",
    );
  const tokens = withoutRhsLiterals.match(/[A-Za-z_][A-Za-z0-9_.]*/g) ?? [];
  for (const token of tokens) {
    if (isSensitiveOtelField(token)) {
      throw new Error(
        `OTel SPL references strictly excluded sensitive field "${token}".`,
      );
    }
  }
}

export function stripSensitiveKeys(
  row: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (!isSensitiveOtelField(key)) {
      out[key] = value;
    }
  }
  return out;
}

export function scalarString(value: unknown, maxLen = 512): string | undefined {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "Null") return undefined;
    return trimmed.slice(0, maxLen);
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return undefined;
}

export function finiteNumber(value: unknown): number | undefined {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : undefined;
  }
  return undefined;
}

export function nonNegativeNumber(value: unknown): number | undefined {
  const n = finiteNumber(value);
  return n !== undefined && n >= 0 ? n : undefined;
}

/** Guards Counter64 rates against negative wrap/reboot spikes. */
export function clampNonNegativeRate(value: unknown): number | undefined {
  const n = finiteNumber(value);
  if (n === undefined || n < 0) return undefined;
  return n;
}

export function parseEpochSeconds(value: unknown): number | undefined {
  const n = finiteNumber(value);
  if (n !== undefined && n >= 0) return n;
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  const ms = Date.parse(trimmed);
  return Number.isFinite(ms) && ms >= 0 ? ms / 1000 : undefined;
}

export function pickFirst(
  row: Record<string, unknown>,
  ...keys: string[]
): unknown {
  for (const key of keys) {
    if (
      Object.hasOwn(row, key) &&
      row[key] !== undefined &&
      row[key] !== null
    ) {
      return row[key];
    }
  }
  return undefined;
}

export function ensureObjectRow(
  value: unknown,
): Record<string, unknown> | null {
  return isObject(value) ? value : null;
}
