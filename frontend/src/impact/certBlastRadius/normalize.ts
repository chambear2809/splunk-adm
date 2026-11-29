import { isObject, normalizeIp } from "../../data/evidence";
import {
  CISCO_ISE_CERT_MESSAGE_CODES,
  describeUnqualifiedCertSource,
  projectCertOverviewRow,
} from "./search";
import type {
  CertSourceKind,
  IseRowExpansionIdentity,
  NormalizedCertRecord,
} from "./types";

const CISCO_ISE_CERT_CODE_SET = new Set<string>(CISCO_ISE_CERT_MESSAGE_CODES);
const ISE_EXPIRED_CERT_CODES = new Set<string>([
  "12516",
  "34101",
  "91053",
  "91060",
]);
const ISE_CERT_WARNING_CODES = new Set<string>([
  "12153",
  "12321",
  "12508",
  "12514",
  "12515",
  "12517",
  "12518",
  "12519",
  "12520",
  "24045",
  "24046",
  "24047",
  "24051",
  "34100",
  "60467",
  "91050",
  "91051",
  "91054",
  "91057",
  "91058",
  "91061",
  "91064",
  "91065",
  "91066",
  "91067",
  "91068",
  "91069",
  "91076",
  "91101",
]);

function asString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function asOptionalString(value: unknown): string | undefined {
  const s = asString(value);
  return s || undefined;
}

function tryNormalizeIp(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  try {
    return normalizeIp(trimmed);
  } catch {
    return undefined;
  }
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

const ZONELESS_DATE_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?)?$/;

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) {
    // Handle millisecond epochs safely.
    return num > 100_000_000_000 ? Math.floor(num / 1000) : Math.floor(num);
  }
  if (typeof value === "string" && value.trim()) {
    const trimmed = value.trim();
    const match = ZONELESS_DATE_RE.exec(trimmed);
    if (match) {
      const year = Number(match[1]);
      const month = Number(match[2]);
      const day = Number(match[3]);
      const hour = match[4] ? Number(match[4]) : 0;
      const minute = match[5] ? Number(match[5]) : 0;
      const second = match[6] ? Number(match[6]) : 0;
      const ms = match[7] ? Number(match[7].slice(0, 3).padEnd(3, "0")) : 0;
      const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, ms);
      const check = new Date(utcMs);
      if (
        check.getUTCFullYear() === year &&
        check.getUTCMonth() === month - 1 &&
        check.getUTCDate() === day &&
        check.getUTCHours() === hour &&
        check.getUTCMinutes() === minute &&
        check.getUTCSeconds() === second &&
        utcMs > 0
      ) {
        return Math.floor(utcMs / 1000);
      }
      return undefined;
    }
    const parsedMs = Date.parse(trimmed);
    if (Number.isFinite(parsedMs) && parsedMs > 0) {
      return Math.floor(parsedMs / 1000);
    }
  }
  return undefined;
}

function asTruthyFlag(value: unknown): boolean {
  if (value === true || value === 1) return true;
  const s = asString(value).toLowerCase();
  return s === "true" || s === "1" || s === "yes";
}

function asPort(value: unknown): number | undefined {
  const n = asFiniteNumber(value);
  if (n === undefined) return undefined;
  const truncated = Math.trunc(n);
  return truncated >= 1 && truncated <= 65535 ? truncated : undefined;
}

export function parseCertCommonName(subject?: string): string | undefined {
  if (!subject) return undefined;
  const match = /(?:^|[,/;\s])CN\s*=\s*([^,/;]+)/i.exec(subject);
  if (match?.[1]) {
    const cn = match[1].trim();
    return cn || undefined;
  }
  return undefined;
}

function formatNotAfterIso(
  rawValue: unknown,
  parsedEpoch: number | undefined,
): string | undefined {
  const raw = asOptionalString(rawValue);
  if (parsedEpoch !== undefined) {
    return new Date(parsedEpoch * 1000).toISOString();
  }
  return raw;
}

function parseDaysRemaining(
  row: Record<string, unknown>,
  referenceEpoch: number,
  eventTime?: number,
): { daysRemaining?: number; notAfter?: string } {
  const admExpiryEpoch = asEpochSeconds(row.adm_expiry_epoch);
  const rawNotAfter =
    row.ssl_validity_end ?? row.ssl_cert_not_after ?? row.ssl_end_time;
  const notAfterEpoch = asEpochSeconds(rawNotAfter);
  const effectiveExpiryEpoch = admExpiryEpoch ?? notAfterEpoch;
  const notAfter = formatNotAfterIso(rawNotAfter, effectiveExpiryEpoch);

  if (effectiveExpiryEpoch !== undefined) {
    return {
      daysRemaining: Math.floor(
        (effectiveExpiryEpoch - referenceEpoch) / 86400,
      ),
      notAfter,
    };
  }

  const explicitDays = asFiniteNumber(row.ssl_cert_days_remaining);
  if (explicitDays !== undefined) {
    const adjusted =
      eventTime !== undefined
        ? Math.floor(
            explicitDays - Math.max(0, (referenceEpoch - eventTime) / 86400),
          )
        : Math.floor(explicitDays);
    return { daysRemaining: Math.max(0, adjusted), notAfter };
  }
  return { daysRemaining: undefined, notAfter };
}

function stableCertRecordId(parts: Array<string | number | undefined>): string {
  return parts
    .map((p) => (p === undefined ? "" : String(p).trim()))
    .filter(Boolean)
    .join("|")
    .slice(0, 180);
}

export interface NormalizeCertRowOptions {
  source?: CertSourceKind;
  indexName?: string;
  referenceEpoch?: number;
  schemaQualified?: boolean;
}

export function normalizeUnqualifiedCertRecord(
  source: "otel_tls_check" | "f5_icontrol",
  reason?: string,
): NormalizedCertRecord {
  const info = describeUnqualifiedCertSource(source);
  return {
    id: `${source}|unqualified`,
    source,
    sourcetype: source === "otel_tls_check" ? "otel:tls_check" : "f5:icontrol",
    qualified: false,
    coverage: "not_covered",
    expired: false,
    selfSigned: false,
    failureReason: reason ?? info?.reason,
  };
}

/**
 * Normalizes a `stream:tcp` event into a `NormalizedCertRecord`.
 * Mirrors `tcp_tls/adapter.ts` cert field resolution (`ssl_validity_end`,
 * `ssl_cert_not_after`, `ssl_end_time`, `ssl_cert_days_remaining`, `ssl_subject`,
 * `ssl_issuer`, `sni`, `dest_ip`, `dest_port`).
 */
export function normalizeStreamTcpCertRow(
  rawRow: Record<string, unknown>,
  options: NormalizeCertRowOptions = {},
): NormalizedCertRecord | undefined {
  const row = projectCertOverviewRow(rawRow);
  const referenceEpoch =
    options.referenceEpoch ?? Math.floor(Date.now() / 1000);

  if (options.schemaQualified === false) {
    return {
      id: "stream_tcp|unqualified",
      source: "stream_tcp",
      sourcetype: asOptionalString(row.sourcetype) ?? "stream:tcp",
      qualified: false,
      coverage: "not_covered",
      expired: false,
      selfSigned: false,
      indexName: options.indexName,
    };
  }

  const destIp = tryNormalizeIp(row.dest_ip ?? row.server);
  const destPort = asPort(row.dest_port);
  const sni = asOptionalString(row.sni);
  const certSubject = asOptionalString(
    row.ssl_subject ?? row.ssl_cert_subject ?? row.ssl_subject_common_name,
  );
  const certCommonName =
    asOptionalString(row.ssl_subject_common_name) ??
    parseCertCommonName(certSubject);
  const certIssuer = asOptionalString(row.ssl_issuer);
  const tlsVersion = asOptionalString(row.tls_version ?? row.ssl_version);
  const sslError = asOptionalString(row.ssl_error);
  const host = asOptionalString(row.host);
  const lastSeen = asEpochSeconds(row._time);
  const { daysRemaining, notAfter } = parseDaysRemaining(
    row,
    referenceEpoch,
    lastSeen,
  );

  if (
    daysRemaining === undefined &&
    !notAfter &&
    !certSubject &&
    !certCommonName &&
    !certIssuer &&
    !sni
  ) {
    return undefined;
  }

  const coverage = daysRemaining !== undefined ? "covered" : "not_covered";
  const expired = daysRemaining !== undefined && daysRemaining <= 0;

  return {
    id:
      stableCertRecordId([
        "stream_tcp",
        destIp ?? host,
        destPort,
        sni,
        certCommonName ?? certSubject,
      ]) || "stream_tcp|unknown",
    source: "stream_tcp",
    sourcetype: asOptionalString(row.sourcetype) ?? "stream:tcp",
    qualified: true,
    coverage,
    certSubject,
    certCommonName,
    certIssuer,
    certNotAfter: notAfter,
    daysRemaining,
    expired,
    selfSigned: asTruthyFlag(row.ssl_cert_self_signed),
    sni,
    destIp,
    destPort,
    openSslError: sslError,
    tlsVersion,
    host,
    indexName: options.indexName,
    lastSeen,
  };
}

/**
 * Normalizes a `cisco:ise:syslog` 802.1X / certificate lifecycle event.
 * Strictly strips all user/endpoint identity fields (`user`, `username`,
 * `UserName`, `OriginalUserName`, `Calling-Station-ID`, `src_mac`, etc.)
 * so identity values can never enter overview correlation output.
 */
export function normalizeCiscoIseCertRow(
  rawRow: Record<string, unknown>,
  options: NormalizeCertRowOptions = {},
): NormalizedCertRecord | undefined {
  const row = projectCertOverviewRow(rawRow);
  const referenceEpoch =
    options.referenceEpoch ?? Math.floor(Date.now() / 1000);

  if (options.schemaQualified === false) {
    return {
      id: "cisco_ise|unqualified",
      source: "cisco_ise",
      sourcetype: asOptionalString(row.sourcetype) ?? "cisco:ise:syslog",
      qualified: false,
      coverage: "not_covered",
      expired: false,
      selfSigned: false,
      indexName: options.indexName,
    };
  }

  const messageCode = asOptionalString(row.MESSAGE_CODE);
  const failureReason = asOptionalString(row.FailureReason ?? row.reason);
  const openSslError = asOptionalString(row.OpenSSLErrorMessage);
  const eapAuth = asOptionalString(
    row.EapAuthentication ?? row.AuthenticationMethod,
  );
  const nasIp = tryNormalizeIp(
    row.Device_IP_Address ?? row.DestinationIPAddress ?? row.host,
  );
  const host = asOptionalString(row.host);
  const nasPortId = asOptionalString(row.NAS_Port_Id ?? row.src_int);
  const certSubject = asOptionalString(
    row.ssl_subject ?? row.ssl_cert_subject ?? row.ssl_subject_common_name,
  );
  const certCommonName =
    asOptionalString(row.ssl_subject_common_name) ??
    parseCertCommonName(certSubject);
  const certIssuer = asOptionalString(row.ssl_issuer);
  const lastSeen = asEpochSeconds(row._time);

  const { daysRemaining: initialDaysRemaining, notAfter } = parseDaysRemaining(
    row,
    referenceEpoch,
    lastSeen,
  );
  let daysRemaining = initialDaysRemaining;
  if (
    daysRemaining === undefined &&
    failureReason &&
    /\b(?:expires?|expiring)\s+in\s+(\d{1,4})\s+days?\b/i.test(failureReason)
  ) {
    const match = /\b(?:expires?|expiring)\s+in\s+(\d{1,4})\s+days?\b/i.exec(
      failureReason,
    );
    if (match?.[1]) {
      const rawDays = Number(match[1]);
      daysRemaining =
        lastSeen !== undefined
          ? Math.max(
              0,
              Math.floor(
                rawDays - Math.max(0, (referenceEpoch - lastSeen) / 86400),
              ),
            )
          : rawDays;
    }
  }

  const hasCertCode =
    messageCode !== undefined && CISCO_ISE_CERT_CODE_SET.has(messageCode);
  const hasCertSignal =
    daysRemaining !== undefined ||
    notAfter !== undefined ||
    certSubject !== undefined ||
    openSslError !== undefined ||
    hasCertCode ||
    Boolean(
      failureReason &&
      /\b(?:cert(?:ificate)?|eap-?tls|expired|ocsp|crl)\b/i.test(failureReason),
    );

  if (!hasCertSignal) return undefined;

  const expired =
    (daysRemaining !== undefined && daysRemaining <= 0) ||
    (messageCode !== undefined && ISE_EXPIRED_CERT_CODES.has(messageCode)) ||
    Boolean(
      failureReason &&
      /\bcertificate\b.*\bexpired\b|\bexpired\b.*\bcertificate\b/i.test(
        failureReason,
      ),
    );

  const coverage =
    daysRemaining !== undefined ||
    expired ||
    hasCertCode ||
    openSslError !== undefined
      ? "covered"
      : "not_covered";

  return {
    id:
      stableCertRecordId([
        "cisco_ise",
        nasIp ?? host,
        nasPortId,
        messageCode,
        certCommonName ?? certSubject,
      ]) || "cisco_ise|unknown",
    source: "cisco_ise",
    sourcetype: asOptionalString(row.sourcetype) ?? "cisco:ise:syslog",
    qualified: true,
    coverage,
    certSubject,
    certCommonName,
    certIssuer,
    certNotAfter: notAfter,
    daysRemaining,
    expired,
    selfSigned: asTruthyFlag(row.ssl_cert_self_signed),
    nasIp,
    nasPortId,
    failureReason,
    messageCode,
    openSslError,
    eapAuth,
    host,
    indexName: options.indexName,
    lastSeen,
  };
}

function inferSourceKind(
  row: Record<string, unknown>,
  explicitSource?: CertSourceKind,
): CertSourceKind {
  if (explicitSource) return explicitSource;
  const explicitRowSource = asString(row.source).toLowerCase();
  if (explicitRowSource === "otel_tls_check") return "otel_tls_check";
  if (explicitRowSource === "f5_icontrol") return "f5_icontrol";
  if (explicitRowSource === "cisco_ise") return "cisco_ise";
  if (explicitRowSource === "stream_tcp") return "stream_tcp";

  const st = asString(row.sourcetype).toLowerCase();
  if (st.includes("cisco:ise")) return "cisco_ise";
  if (st.includes("f5") && st.includes("icontrol")) return "f5_icontrol";
  if (st.includes("otel") && st.includes("tls")) return "otel_tls_check";
  if (
    row.MESSAGE_CODE !== undefined ||
    row.FailureReason !== undefined ||
    row.OpenSSLErrorMessage !== undefined ||
    row.NAS_Port_Id !== undefined
  ) {
    return "cisco_ise";
  }
  return "stream_tcp";
}

export function normalizeCertRow(
  rawRow: unknown,
  options: NormalizeCertRowOptions = {},
): NormalizedCertRecord | undefined {
  if (!isObject(rawRow)) return undefined;
  const source = inferSourceKind(rawRow, options.source);
  if (source === "otel_tls_check" || source === "f5_icontrol") {
    return normalizeUnqualifiedCertRecord(source);
  }
  if (source === "cisco_ise") {
    return normalizeCiscoIseCertRow(rawRow, options);
  }
  return normalizeStreamTcpCertRow(rawRow, options);
}

function preferWorstCaseRecord(
  existing: NormalizedCertRecord,
  candidate: NormalizedCertRecord,
): NormalizedCertRecord {
  if (existing.coverage !== "covered" && candidate.coverage === "covered") {
    return candidate;
  }
  if (candidate.expired && !existing.expired) return candidate;
  if (existing.expired && !candidate.expired) return existing;

  if (
    candidate.daysRemaining !== undefined &&
    (existing.daysRemaining === undefined ||
      candidate.daysRemaining < existing.daysRemaining)
  ) {
    return candidate;
  }
  if (
    existing.daysRemaining === candidate.daysRemaining &&
    (candidate.lastSeen ?? 0) > (existing.lastSeen ?? 0)
  ) {
    return candidate;
  }
  return existing;
}

export function normalizeCertRows(
  rows: readonly unknown[],
  options: NormalizeCertRowOptions = {},
): NormalizedCertRecord[] {
  const byKey = new Map<string, NormalizedCertRecord>();
  for (const row of rows) {
    const normalized = normalizeCertRow(row, options);
    if (!normalized) continue;
    const dedupKey = [
      normalized.source,
      normalized.destIp ?? normalized.nasIp ?? normalized.host ?? "",
      normalized.destPort ?? normalized.nasPortId ?? "",
      (normalized.sni ?? "").toLowerCase(),
      (normalized.certSubject ?? normalized.certCommonName ?? "").toLowerCase(),
      (normalized.certIssuer ?? "").toLowerCase(),
      normalized.messageCode ?? "",
    ].join("|");
    const prev = byKey.get(dedupKey);
    byKey.set(
      dedupKey,
      prev ? preferWorstCaseRecord(prev, normalized) : normalized,
    );
  }
  return [...byKey.values()];
}

export function isIseCertWarningCode(code?: string): boolean {
  return code !== undefined && ISE_CERT_WARNING_CODES.has(code);
}

/**
 * Explicit single-row expansion extractor for Cisco ISE 802.1X identity fields.
 * MUST ONLY be called when an operator expands a single event row; NEVER call
 * this from blast-radius overview normalization or correlation.
 */
export function extractIseRowExpansionIdentity(
  rawRow: unknown,
): IseRowExpansionIdentity {
  if (!isObject(rawRow)) return {};
  return {
    user: asOptionalString(rawRow.user),
    userName: asOptionalString(
      rawRow.UserName ??
        rawRow.user_name ??
        rawRow.username ??
        rawRow["User-Name"],
    ),
    originalUserName: asOptionalString(rawRow.OriginalUserName),
    srcUser: asOptionalString(rawRow.src_user ?? rawRow.src_user_name),
    callingStationId: asOptionalString(
      rawRow["Calling-Station-ID"] ?? rawRow.calling_station_id,
    ),
    srcMac: asOptionalString(rawRow.src_mac),
  };
}
