import { literal, normalizeIp } from "../../data/evidence";
import type {
  CertExpirySearchOptions,
  CertSourceKind,
  IseRowExpansionSearchOptions,
  UnqualifiedCertSource,
} from "./types";

export const CERT_DEFAULT_MAX_ROWS = 256;
export const CERT_MAX_ROWS = 10000;
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;

/**
 * Grounded fields from Splunk App for Stream 8.1.6 (`streams/tcp`) plus
 * compatibility aliases used by `tcp_tls/adapter.ts`.
 */
export const STREAM_TCP_CERT_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "dest_port",
  "ssl_version",
  "tls_version",
  "ssl_subject",
  "ssl_cert_subject",
  "ssl_subject_common_name",
  "ssl_issuer",
  "ssl_validity_end",
  "ssl_cert_not_after",
  "ssl_end_time",
  "ssl_cert_days_remaining",
  "ssl_cert_self_signed",
  "ssl_error",
  "sni",
] as const;

/**
 * Grounded overview-safe fields from Cisco Enterprise Networking Add-on 4.0.60
 * (`props.conf` / `transforms.conf` for `cisco:ise:syslog`).
 * Identity fields (`user`, `username`, `UserName`, `Calling-Station-ID`, `src_mac`,
 * etc.) are intentionally excluded from overview SPL and overview normalization.
 */
export const CISCO_ISE_CERT_OVERVIEW_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "MESSAGE_CODE",
  "FailureReason",
  "OpenSSLErrorMessage",
  "EapAuthentication",
  "AuthenticationMethod",
  "Device_IP_Address",
  "DestinationIPAddress",
  "NAS_Port_Id",
  "ssl_subject",
  "ssl_issuer",
  "ssl_validity_end",
  "ssl_cert_not_after",
  "ssl_cert_days_remaining",
] as const;

/**
 * Row-expansion-only fields for single-row ISE troubleshooting when an operator
 * explicitly drills into an event. Never used in blast-radius overview queries.
 */
export const ISE_ROW_EXPANSION_FIELDS = [
  ...CISCO_ISE_CERT_OVERVIEW_FIELDS,
  "UserName",
  "OriginalUserName",
  "Calling-Station-ID",
  "calling_station_id",
  "src_mac",
] as const;

/**
 * EAP-TLS / RADIUS DTLS / ISE Certificate Lifecycle MESSAGE_CODE values verified
 * in `TA_cisco_catalyst/lookups/cisco_ise_message_catalog_420.csv` & `_2024.csv`.
 */
export const CISCO_ISE_CERT_MESSAGE_CODES = [
  "12153",
  "12321",
  "12508",
  "12514",
  "12515",
  "12516",
  "12517",
  "12518",
  "12519",
  "12520",
  "24045",
  "24046",
  "24047",
  "24051",
  "34100",
  "34101",
  "60467",
  "91050",
  "91051",
  "91053",
  "91054",
  "91057",
  "91058",
  "91060",
  "91061",
  "91064",
  "91065",
  "91066",
  "91067",
  "91068",
  "91069",
  "91076",
  "91101",
] as const;

/**
 * Forbidden fields for blast-radius overview SPL and overview records:
 * combines sensitive payload/credential fields and all user/endpoint identity fields.
 */
export const CERT_FORBIDDEN_OVERVIEW_FIELDS = new Set<string>([
  "_raw",
  "cookie",
  "password",
  "passwd",
  "authorization",
  "form_data",
  "uri_query",
  "sql_statement",
  "community",
  "varbind_list",
  "payload",
  "raw_packet",
  "src_content",
  "dest_content",
  "ssl_session_id",
  "http_url",
  "login",
  "user",
  "username",
  "user_name",
  "user-name",
  "user_id",
  "src_user",
  "src_user_name",
  "dest_user",
  "x_user",
  "originalusername",
  "admin",
  "adminname",
  "portaluser",
  "calling_station_id",
  "calling-station-id",
  "src_mac",
]);

export const CERT_ISE_IDENTITY_FIELD_NAMES = new Set<string>([
  "user",
  "username",
  "user_name",
  "user-name",
  "user_id",
  "src_user",
  "src_user_name",
  "dest_user",
  "x_user",
  "originalusername",
  "admin",
  "adminname",
  "portaluser",
  "calling_station_id",
  "calling-station-id",
  "src_mac",
]);

export class UnqualifiedCertSourceError extends Error {
  readonly source: CertSourceKind;

  constructor(source: CertSourceKind, reason: string) {
    super(reason);
    this.name = "UnqualifiedCertSourceError";
    this.source = source;
  }
}

export function describeUnqualifiedCertSource(
  source: CertSourceKind,
): UnqualifiedCertSource | undefined {
  if (source === "otel_tls_check") {
    return {
      source,
      status: "not_covered",
      reason:
        "OpenTelemetry tls_check is unqualified (not_covered): no tlscheck receiver extract exists in research/extracted/; metric/field names are not invented.",
    };
  }
  if (source === "f5_icontrol") {
    return {
      source,
      status: "not_covered",
      reason:
        "F5 iControl REST (Splunkbase 2680 v7.0.1) is unqualified (not_covered): archive is pending authenticated download and absent from research/extracted/.",
    };
  }
  return undefined;
}

export function validateCertIndex(rawIndex: string): string {
  const safe = literal(rawIndex, 80);
  if (
    !safe ||
    safe === "unconfigured_optional" ||
    safe === "unconfigured_dns" ||
    !INDEX_NAME_RE.test(safe)
  ) {
    throw new Error(
      `Certificate telemetry index "${safe || "<empty>"}" is unconfigured or invalid.`,
    );
  }
  return safe;
}

function validateMaxRows(maxRows: number | undefined): number {
  const value = maxRows ?? CERT_DEFAULT_MAX_ROWS;
  if (!Number.isInteger(value) || value < 1 || value > CERT_MAX_ROWS) {
    throw new Error(
      `maxRows must be an integer between 1 and ${CERT_MAX_ROWS}.`,
    );
  }
  return value;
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

function appendTimePredicates(
  predicates: string[],
  earliest?: number,
  latest?: number,
): void {
  if (earliest !== undefined) {
    if (
      !Number.isFinite(earliest) ||
      earliest < 0 ||
      earliest > MAX_EPOCH_SECONDS
    ) {
      throw new Error("Invalid earliest epoch bound.");
    }
    predicates.push(`earliest=${Math.floor(earliest)}`);
  }
  if (latest !== undefined) {
    if (!Number.isFinite(latest) || latest < 0 || latest > MAX_EPOCH_SECONDS) {
      throw new Error("Invalid latest epoch bound.");
    }
    if (earliest !== undefined && latest <= earliest) {
      throw new Error("latest must be greater than earliest.");
    }
    predicates.push(`latest=${Math.floor(latest)}`);
  }
}

function stripQuotedRhsLiterals(spl: string): string {
  return spl
    .replace(/=\s*"(?:\\.|[^"\\])*"/g, '=""')
    .replace(/\bIN\s*\([^)]*\)/gi, "IN ()");
}

/**
 * Verifies a generated certificate overview SPL query:
 * - rejects wildcard projections (`| table *` / `| fields *`)
 * - rejects any forbidden sensitive or user-identity field outside quoted RHS values
 * - requires `| head <N>` before `| table <fields>`
 */
export function assertSafeCertOverviewSpl(spl: string): void {
  if (/\|\s*(?:table|fields)\s+(?:[+-]\s+)?\*/i.test(spl)) {
    throw new Error(
      "Wildcard field projections (`| table *` or `| fields *`) are forbidden in certificate overview SPL.",
    );
  }
  const headMatch = /\|\s*head\s+\d+\b/i.exec(spl);
  const tableMatch = /\|\s*table\s+/i.exec(spl);
  if (!headMatch || !tableMatch || headMatch.index > tableMatch.index) {
    throw new Error(
      "Certificate overview SPL must execute `| head` before `| table`.",
    );
  }
  const tokens =
    stripQuotedRhsLiterals(spl).match(/[A-Za-z_][A-Za-z0-9_.-]*/g) ?? [];
  for (const token of tokens) {
    if (CERT_FORBIDDEN_OVERVIEW_FIELDS.has(token.toLowerCase())) {
      throw new Error(
        `Forbidden overview field "${token}" detected in certificate blast-radius SPL.`,
      );
    }
  }
}

/**
 * Strips any forbidden sensitive or ISE identity fields from a raw Splunk row
 * before it can enter overview normalization or correlation.
 */
export function projectCertOverviewRow<T extends Record<string, unknown>>(
  row: T,
): Record<string, unknown> {
  const projected: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (CERT_FORBIDDEN_OVERVIEW_FIELDS.has(key.trim().toLowerCase())) {
      continue;
    }
    projected[key] = value;
  }
  return projected;
}

/**
 * Builds a bounded, allowlisted SPL query for certificate expiration and
 * handshake-expiry failure telemetry. Fails closed for unconfigured indexes
 * and unqualified sources (`otel_tls_check`, `f5_icontrol`).
 */
export function buildCertExpirySearch(
  options: CertExpirySearchOptions,
): string {
  const unqualified = describeUnqualifiedCertSource(options.source);
  if (unqualified) {
    throw new UnqualifiedCertSourceError(options.source, unqualified.reason);
  }
  if (options.schemaQualified !== true) {
    throw new UnqualifiedCertSourceError(
      options.source,
      `Certificate source "${options.source}" is marked unqualified (not_covered).`,
    );
  }

  const index = validateCertIndex(options.index);
  const maxRows = validateMaxRows(options.maxRows);
  const headLimit = maxRows + 1;
  const predicates: string[] = [`index=${index}`];
  appendTimePredicates(predicates, options.earliest, options.latest);

  if (options.source === "stream_tcp") {
    predicates.push(`sourcetype="stream:tcp"`);
    predicates.push(
      `(ssl_validity_end=* OR ssl_cert_not_after=* OR ssl_end_time=* OR ssl_cert_days_remaining=* OR ssl_subject=* OR ssl_cert_subject=*)`,
    );
    if (options.destIp) {
      const ip = tryNormalizeIp(options.destIp);
      if (!ip) throw new Error(`Invalid destIp filter "${options.destIp}".`);
      predicates.push(`dest_ip="${literal(ip, 64)}"`);
    }
    if (options.destPort !== undefined) {
      if (
        !Number.isInteger(options.destPort) ||
        options.destPort < 1 ||
        options.destPort > 65535
      ) {
        throw new Error(`Invalid destPort "${options.destPort}".`);
      }
      predicates.push(`dest_port=${options.destPort}`);
    }
    if (options.sni) {
      predicates.push(`sni="${literal(options.sni, 128)}"`);
    }
    const dedupKeyEval =
      '| eval adm_k_ip=coalesce(dest_ip,src_ip,""), adm_k_port=coalesce(dest_port,""), adm_k_sni=coalesce(sni,""), adm_k_subj=coalesce(ssl_subject,ssl_cert_subject,ssl_subject_common_name,""), adm_not_after_raw=coalesce(ssl_validity_end,ssl_cert_not_after,ssl_end_time)';
    const expiryEval =
      '| eval adm_expiry_epoch=coalesce(if(match(tostring(adm_not_after_raw),"^\\\\d{10,13}(?:\\\\.\\\\d+)?$"),if(tonumber(adm_not_after_raw)>100000000000,floor(tonumber(adm_not_after_raw)/1000),floor(tonumber(adm_not_after_raw))),null()),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%SZ"),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%S.%fZ"),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%S%z"),strptime(adm_not_after_raw." +0000","%Y-%m-%d %H:%M:%S %z"),if(isnotnull(ssl_cert_days_remaining) AND isnum(tonumber(ssl_cert_days_remaining)),floor(tonumber(_time)+tonumber(ssl_cert_days_remaining)*86400),null()))';
    const statsAggs = [
      ...STREAM_TCP_CERT_PROJECTED_FIELDS.map(
        (field) => `latest(${field}) AS ${field}`,
      ),
      "min(adm_expiry_epoch) AS adm_expiry_epoch",
    ].join(" ");
    const tableFields = [
      ...STREAM_TCP_CERT_PROJECTED_FIELDS,
      "adm_expiry_epoch",
    ];
    const spl = `search ${predicates.join(" ")} ${dedupKeyEval} ${expiryEval} | stats ${statsAggs} by adm_k_ip adm_k_port adm_k_sni adm_k_subj | sort 0 - _time | head ${headLimit} | table ${tableFields.join(" ")}`;
    assertSafeCertOverviewSpl(spl);
    return spl;
  }

  if (options.source === "cisco_ise") {
    predicates.push(`sourcetype="cisco:ise:syslog"`);
    const codeList = CISCO_ISE_CERT_MESSAGE_CODES.map((c) => `"${c}"`).join(
      ", ",
    );
    predicates.push(
      `(MESSAGE_CODE IN (${codeList}) OR OpenSSLErrorMessage=* OR ssl_validity_end=* OR ssl_cert_not_after=* OR ssl_cert_days_remaining=*)`,
    );
    if (options.nasIp) {
      const nasIp = tryNormalizeIp(options.nasIp);
      if (!nasIp) throw new Error(`Invalid nasIp filter "${options.nasIp}".`);
      const safeIp = literal(nasIp, 64);
      predicates.push(
        `(Device_IP_Address="${safeIp}" OR DestinationIPAddress="${safeIp}" OR host="${safeIp}")`,
      );
    }
    const dedupKeyEval =
      '| eval adm_k_ip=coalesce(Device_IP_Address,DestinationIPAddress,host,""), adm_k_port=coalesce(NAS_Port_Id,""), adm_k_code=coalesce(MESSAGE_CODE,""), adm_k_subj=coalesce(ssl_subject,""), adm_not_after_raw=coalesce(ssl_validity_end,ssl_cert_not_after)';
    const expiryEval =
      '| eval adm_expiry_epoch=coalesce(if(match(tostring(adm_not_after_raw),"^\\\\d{10,13}(?:\\\\.\\\\d+)?$"),if(tonumber(adm_not_after_raw)>100000000000,floor(tonumber(adm_not_after_raw)/1000),floor(tonumber(adm_not_after_raw))),null()),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%SZ"),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%S.%fZ"),strptime(adm_not_after_raw,"%Y-%m-%dT%H:%M:%S%z"),strptime(adm_not_after_raw." +0000","%Y-%m-%d %H:%M:%S %z"),if(isnotnull(ssl_cert_days_remaining) AND isnum(tonumber(ssl_cert_days_remaining)),floor(tonumber(_time)+tonumber(ssl_cert_days_remaining)*86400),null()))';
    const statsAggs = [
      ...CISCO_ISE_CERT_OVERVIEW_FIELDS.map(
        (field) => `latest(${field}) AS ${field}`,
      ),
      "min(adm_expiry_epoch) AS adm_expiry_epoch",
    ].join(" ");
    const tableFields = [...CISCO_ISE_CERT_OVERVIEW_FIELDS, "adm_expiry_epoch"];
    const spl = `search ${predicates.join(" ")} ${dedupKeyEval} ${expiryEval} | stats ${statsAggs} by adm_k_ip adm_k_port adm_k_code adm_k_subj | sort 0 - _time | head ${headLimit} | table ${tableFields.join(" ")}`;
    assertSafeCertOverviewSpl(spl);
    return spl;
  }

  throw new UnqualifiedCertSourceError(
    options.source,
    `Unsupported certificate source "${String(options.source)}".`,
  );
}

/**
 * Builds an explicit single-row / bounded drill-down query for Cisco ISE 802.1X
 * identity fields. NEVER invoked by blast-radius overview correlation.
 */
export function buildIseCertRowExpansionSearch(
  options: IseRowExpansionSearchOptions,
): string {
  if (options.includeRowExpansion !== true) {
    throw new Error(
      "ISE identity fields require explicit single-row expansion opt-in.",
    );
  }
  const index = validateCertIndex(options.index);
  const maxRows = validateMaxRows(options.maxRows ?? 20);
  const predicates: string[] = [`index=${index}`];
  appendTimePredicates(predicates, options.earliest, options.latest);
  predicates.push(`sourcetype="cisco:ise:syslog"`);
  if (options.nasIp) {
    const nasIp = tryNormalizeIp(options.nasIp);
    if (!nasIp) throw new Error(`Invalid nasIp "${options.nasIp}".`);
    const safeIp = literal(nasIp, 64);
    predicates.push(
      `(Device_IP_Address="${safeIp}" OR DestinationIPAddress="${safeIp}" OR host="${safeIp}")`,
    );
  }
  if (options.nasPortId) {
    predicates.push(`NAS_Port_Id="${literal(options.nasPortId, 128)}"`);
  }
  if (options.messageCode) {
    predicates.push(`MESSAGE_CODE="${literal(options.messageCode, 16)}"`);
  }
  return `search ${predicates.join(" ")} | head ${maxRows + 1} | table ${ISE_ROW_EXPANSION_FIELDS.join(" ")}`;
}
