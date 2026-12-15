import { literal } from "../../../data/evidence";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
  ProtocolConfiguration,
  ProtocolDistributionMetric,
  ProtocolFilter,
  ProtocolKpi,
  ProtocolLensId,
  ProtocolLensSummary,
  ProtocolMatrixCell,
  ProtocolRequest,
  ProtocolSourceOutcome,
  ProtocolStatus,
} from "../../shared/contract";
import { buildAllowedFieldsClause } from "../../shared/fields";
import {
  buildFlowEndpointPredicates,
  buildProtocolSearchUrl,
  matchesFlowEndpoints,
} from "../../shared/filterSpl";
import {
  formatBytes,
  formatCount,
  formatDurationMs,
} from "../../shared/format";
import {
  buildMetricFlowEndpointFilters,
  runBoundedMetricsSummary,
  type BoundedMetricsSummaryOptions,
} from "../../shared/metricsRunner";
import {
  ProtocolConfigurationChangedError,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
  qualifyVerdictForDegradedSources,
} from "../../shared/runner";
import {
  checkStreamEstimateMode,
  type StreamReadinessEntry,
} from "../../shared/streamReadiness";
import {
  DEFAULT_TCP_TLS_THRESHOLDS,
  TCP_TLS_SOURCE_KINDS,
  validateTcpTlsExtra,
  type ResolvedTcpTlsThresholds,
  type TcpTlsExtraConfig,
  type TcpTlsSourceKind,
  type TcpTlsSourcetype,
} from "./validate";

export {
  DEFAULT_TCP_TLS_THRESHOLDS,
  TCP_TLS_SOURCE_KINDS,
  validateTcpTlsExtra,
  type ResolvedTcpTlsThresholds,
  type TcpTlsExtraConfig,
  type TcpTlsSourceKind,
  type TcpTlsSourcetype,
};

export type ResolvedTcpTlsKind =
  | "stream_tcp"
  | "stream_netflow"
  | "tcp_check"
  | "tls_check"
  | "happy_eyeballs";

const SOURCE_KIND_SET = new Set<string>(TCP_TLS_SOURCE_KINDS);

export function resolveTcpTlsThresholds(
  profile?: BaseProtocolProfile,
): ResolvedTcpTlsThresholds {
  const extra = profile?.extra as TcpTlsExtraConfig | undefined;
  const sourceKind =
    typeof extra?.sourceKind === "string" &&
    SOURCE_KIND_SET.has(extra.sourceKind)
      ? (extra.sourceKind as TcpTlsSourceKind)
      : undefined;
  return {
    rttWarnMs:
      typeof extra?.rttWarnMs === "number"
        ? extra.rttWarnMs
        : DEFAULT_TCP_TLS_THRESHOLDS.rttWarnMs,
    retransmitWarnPct:
      typeof extra?.retransmitWarnPct === "number"
        ? extra.retransmitWarnPct
        : DEFAULT_TCP_TLS_THRESHOLDS.retransmitWarnPct,
    certExpiryWarnDays:
      typeof extra?.certExpiryWarnDays === "number"
        ? extra.certExpiryWarnDays
        : DEFAULT_TCP_TLS_THRESHOLDS.certExpiryWarnDays,
    sourcetype:
      extra?.sourcetype === "stream:netflow"
        ? "stream:netflow"
        : DEFAULT_TCP_TLS_THRESHOLDS.sourcetype,
    ...(sourceKind !== undefined ? { sourceKind } : {}),
  };
}

/**
 * Resolves the effective execution path for one `tcp_tls` profile.
 * - Absent `sourceKind` or `"auto"` preserves existing `sourcetype`-driven
 *   `stream:tcp` / `stream:netflow` behavior without auto-running OTel checks.
 * - `"tcp_check"`, `"tls_check"`, and `"happy_eyeballs"` are strictly opt-in.
 */
export function resolveTcpTlsProfileKind(
  profile?: BaseProtocolProfile,
): ResolvedTcpTlsKind {
  const thresholds = resolveTcpTlsThresholds(profile);
  if (
    thresholds.sourceKind === "tcp_check" ||
    thresholds.sourceKind === "tls_check" ||
    thresholds.sourceKind === "happy_eyeballs" ||
    thresholds.sourceKind === "stream_tcp" ||
    thresholds.sourceKind === "stream_netflow"
  ) {
    return thresholds.sourceKind;
  }
  return thresholds.sourcetype === "stream:netflow"
    ? "stream_netflow"
    : "stream_tcp";
}

export const TCP_TLS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "client_rtt",
  "server_rtt",
  "client_rtt_packets",
  "server_rtt_packets",
  "bytes_in",
  "bytes_out",
  "packets_in",
  "packets_out",
  "duplicate_packets_in",
  "duplicate_packets_out",
  "missing_packets_in",
  "missing_packets_out",
  "canceled",
  "refused",
  "tcp_status",
  "tcp_flags",
  "time_taken",
  "tls_version",
  "ssl_version",
  "ssl_subject",
  "ssl_cert_subject",
  "ssl_validity_end",
  "ssl_cert_not_after",
  "ssl_cert_days_remaining",
  "ssl_cert_seconds_remaining",
  "ssl_cert_self_signed",
  "ssl_end_time",
  "ssl_issuer",
  "ssl_subject_common_name",
  "ssl_error",
  "ssl_cipher_name",
  "ssl_cipher",
  "cipher_suite",
  "sni",
  "vxlan_id",
  "ip_version",
  "ipv6",
  "aaaa_attempt",
  "happy_eyeballs",
  "total_bytes",
  "total_packets",
  "retransmits",
  "resets",
] as const;

export const NETFLOW_FALLBACK_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "exporter_ip",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "total_bytes",
  "total_packets",
] as const;

/**
 * Builds a bounded, allowlisted SPL query for `stream:tcp` or `stream:netflow`.
 * Emits `| head` before `| table` so Splunk bounds rows early and drops `_raw`
 * server-side without sorting the full index.
 */
export function buildTcpTlsSearch(options: {
  index: string;
  sourcetype: TcpTlsSourcetype;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="${options.sourcetype}"`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip"],
      dstFields: ["dest_ip"],
      portFields: ["dest_port", "src_port"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(host="${dev}" OR exporter_ip="${dev}")`);
  }
  if (options.filter?.vni && options.sourcetype === "stream:tcp") {
    predicates.push(`vxlan_id="${literal(options.filter.vni, 16)}"`);
  }
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;

  if (options.sourcetype === "stream:netflow") {
    const tableClause = buildAllowedFieldsClause(
      "tcp_tls",
      NETFLOW_FALLBACK_FIELDS,
    );
    return (
      `search ${predicates.join(" ")} ` +
      `| head ${headLimit} ` +
      `| eval total_bytes=coalesce(bytes_in + bytes_out, bytes_in, bytes_out, bytes, 0), total_packets=coalesce(packets_in + packets_out, packets_in, packets_out, packets, 0) ` +
      tableClause
    );
  }

  const tableClause = buildAllowedFieldsClause(
    "tcp_tls",
    TCP_TLS_PROJECTED_FIELDS,
  );
  return `search ${predicates.join(" ")} | head ${headLimit} ${tableClause}`;
}

/**
 * Builds bounded `| mstats` summary options for OpenTelemetry Contrib
 * `tcpcheck` (`tcp_check`) or `tlscheck` (`tls_check`) synthetic probes.
 * Uses explicit metric names (no wildcards) and strictly allowlisted aliases
 * and dimensions (`host`, `dest_ip`, `dest_port`).
 */
export function buildTcpTlsMetricsSummaryOptions(options: {
  profile: BaseProtocolProfile;
  sourceKind: "tcp_check" | "tls_check";
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const filters = buildMetricFlowEndpointFilters({
    filter: options.filter,
    srcField: "host",
    dstField: "dest_ip",
    portField: "dest_port",
    deviceField: "host",
  });

  const metrics =
    options.sourceKind === "tcp_check"
      ? ([
          { metric: "tcpcheck.duration", agg: "avg", alias: "client_rtt" },
          { metric: "tcpcheck.status", agg: "latest", alias: "probe_status" },
        ] as const)
      : ([
          {
            metric: "tlscheck.time_left",
            agg: "min",
            alias: "ssl_cert_seconds_remaining",
          },
        ] as const);

  return {
    lens: "tcp_tls",
    profile: options.profile,
    metrics,
    dimensions: ["host", "dest_ip", "dest_port"],
    ...(filters.length ? { filters } : {}),
    earliest: options.earliest,
    latest: options.latest,
    maxRows: options.maxRows ?? 256,
  };
}

/**
 * Builds a safe Splunk Search URL for raw events or `| mstats` inspection of a
 * selected pair or synthetic probe target.
 */
export function buildTcpTlsRawEventsUrl(options: {
  index: string;
  sourcetype?: TcpTlsSourcetype;
  sourceKind?: "stream_tcp" | "netflow_only" | "tcp_check" | "tls_check";
  client: string;
  server: string;
  destPort?: number;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const src = literal(options.client, 128);
  const dst = literal(options.server, 128);
  let q: string;
  if (options.sourceKind === "tcp_check") {
    const portPred =
      options.destPort && options.destPort > 0
        ? ` AND dest_port="${literal(String(options.destPort), 16)}"`
        : "";
    q = `| mstats avg("tcpcheck.duration") AS client_rtt latest("tcpcheck.status") AS probe_status WHERE index=${index} AND host="${src}" AND dest_ip="${dst}"${portPred} BY host dest_ip dest_port | head 257`;
  } else if (options.sourceKind === "tls_check") {
    const portPred =
      options.destPort && options.destPort > 0
        ? ` AND dest_port="${literal(String(options.destPort), 16)}"`
        : "";
    q = `| mstats min("tlscheck.time_left") AS ssl_cert_seconds_remaining WHERE index=${index} AND host="${src}" AND dest_ip="${dst}"${portPred} BY host dest_ip dest_port | head 257`;
  } else {
    const st: TcpTlsSourcetype =
      options.sourcetype === "stream:netflow" ||
      options.sourceKind === "netflow_only"
        ? "stream:netflow"
        : "stream:tcp";
    q = `search index=${index} sourcetype="${st}" src_ip="${src}" dest_ip="${dst}"`;
  }
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export type TcpTlsNormalizedSourceType =
  TcpTlsSourcetype | "tcp_check" | "tls_check";

export interface NormalizedTcpTlsEvent {
  sourceType: TcpTlsNormalizedSourceType;
  timestamp: number | undefined;
  host: string;
  exporterIp?: string;
  client: string;
  server: string;
  srcPort?: number;
  destPort?: number;
  clientRttMs?: number;
  serverRttMs?: number;
  totalBytes: number;
  totalPackets: number;
  retransmitCount: number;
  hasRetransmitFlag: boolean;
  resetCount: number;
  hasResetFlag: boolean;
  tlsVersion?: string;
  legacyTls: boolean;
  cipher?: string;
  certSubject?: string;
  certIssuer?: string;
  certNotAfter?: string;
  certDaysRemaining?: number;
  /** Raw seconds remaining from `tlscheck.time_left` so `0 < s < 86400` renders `<1d` rather than `Expired`. */
  certSecondsRemaining?: number;
  certSelfSigned: boolean;
  sslError?: string;
  sni?: string;
  hasTlsData: boolean;
  /** Synthetic probe fields (`tcp_check` / `tls_check` only). */
  isSyntheticProbe?: boolean;
  probeLatencyMs?: number;
  probeStatus?: "pass" | "fail" | "unknown";
  probeStatusRaw?: string;
  /** IPv6 / Happy Eyeballs telemetry (`stream:tcp` only). */
  ipVersion?: 4 | 6;
  hasIpv6Fields?: boolean;
  aaaaAttempt?: boolean;
  ipv6Failed?: boolean;
  ipv4Succeeded?: boolean;
  happyEyeballsFlag?: boolean;
}

export interface TcpTlsPairRow {
  /** URL-safe `ITEM_ID` matching `^[A-Za-z0-9:][A-Za-z0-9._:/@[\]-]{0,191}$`. */
  id: string;
  attention: boolean;
  isSyntheticProbe: boolean;
  client: string;
  server: string;
  destPorts: number[];
  sourceKind: "stream_tcp" | "netflow_only" | "tcp_check" | "tls_check";
  flowCount: number;
  serverRttP50Ms?: number;
  serverRttP95Ms?: number;
  clientRttP50Ms?: number;
  clientRttP95Ms?: number;
  probeLatencyMs?: number;
  probeStatusLabel?: string;
  retransmits: number;
  resets: number;
  retransmitPct?: number;
  retransmitBasis: "packets" | "flows" | "none";
  totalBytes: number;
  totalPackets: number;
  tlsVersion?: string;
  cipher?: string;
  certSubject?: string;
  certIssuer?: string;
  certNotAfter?: string;
  certDaysRemaining?: number;
  /** Raw seconds remaining from `tlscheck.time_left` so `0 < s < 86400` renders `<1d` rather than `Expired`. */
  certSecondsRemaining?: number;
  certSelfSigned: boolean;
  sni?: string;
  sslError?: string;
  hasTlsData: boolean;
  tlsStatus: ProtocolStatus;
  tlsPostureLabel: string;
  happy_eyeballs: boolean;
  happyEyeballsStatus?: ProtocolStatus;
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface TcpTlsInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: TcpTlsPairRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  distribution: ProtocolDistributionMetric[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  sourceMode:
    "stream_tcp" | "netflow_only" | "synthetic_probe" | "mixed" | "none";
  streamReadiness?: StreamReadinessEntry;
  bannerState?:
    | "empty"
    | "partial"
    | "blocked"
    | "unavailable"
    | "stale_config"
    | "estimate_only";
  bannerReason?: string;
  checkedAt: number;
}

function asString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value);
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) return num;
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed / 1000);
    }
  }
  return undefined;
}

function parseTcpStatusFlags(tcpStatus: unknown): {
  retransmit: boolean;
  reset: boolean;
  failed: boolean;
} {
  const raw = asString(tcpStatus);
  if (!raw) return { retransmit: false, reset: false, failed: false };
  if (/^\d+$/.test(raw)) {
    const code = Number(raw);
    // Splunk Stream 8.1.6 streams/tcp: tcp_status 0=OK, 1=RESET, 2=IGNORED.
    return {
      reset: code === 1,
      retransmit: false,
      failed: code === 1,
    };
  }
  const upper = raw.toUpperCase();
  const reset = /\bRST\b|RESET/.test(upper);
  const retransmit = /RETRANS/.test(upper);
  const failed = reset || /FAIL|REFUSED|CANCEL|TIMEOUT|ERR/.test(upper);
  return {
    reset,
    retransmit,
    failed,
  };
}

function asTruthyFlag(value: unknown): boolean {
  if (value === true || value === 1) return true;
  const s = asString(value).toLowerCase();
  return s === "true" || s === "1" || s === "yes";
}

function asFalseyFlag(value: unknown): boolean {
  if (value === false || value === 0) return true;
  const s = asString(value).toLowerCase();
  return s === "false" || s === "0" || s === "no";
}

function cleanIdPart(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._:/@[\]-]+/g, "_")
    .replace(/^[^A-Za-z0-9:]+/, "");
  return cleaned || "unknown";
}

export function makeTcpTlsProbeRowId(
  sourceKind: "tcp_check" | "tls_check",
  host: string,
  destIp: string,
  destPort?: number,
): string {
  const portPart = destPort && destPort > 0 ? `__${Math.trunc(destPort)}` : "";
  const full = `probe__${sourceKind}__${cleanIdPart(host)}__${cleanIdPart(destIp)}${portPart}`;
  return full.slice(0, 192);
}

// Matches SSLv2/SSLv3/SSL 3.0, OpenSSL "TLSv1", TLS 1.0, TLS 1.1, 1.0, 1.1;
// never flags TLS 1.2 or TLS 1.3.
const LEGACY_TLS_RE =
  /^(?:SSL\s*v?[23](?:\.0)?|TLS\s*v?1(?:[._][01])?(?![._0-9])|1\.[01])$/i;

export function isLegacyTlsVersion(version: string | undefined): boolean {
  if (!version) return false;
  return LEGACY_TLS_RE.test(version.trim());
}

function parseCertDaysRemaining(
  row: ProtocolRow,
  referenceEpoch: number,
): number | undefined {
  const explicitDays = asFiniteNumber(row.ssl_cert_days_remaining);
  if (explicitDays !== undefined) return Math.floor(explicitDays);
  const notAfterEpoch = asEpochSeconds(
    row.ssl_validity_end ?? row.ssl_cert_not_after ?? row.ssl_end_time,
  );
  if (notAfterEpoch === undefined) return undefined;
  return Math.floor((notAfterEpoch - referenceEpoch) / 86400);
}

function parseProbeStatus(rawValue: unknown): {
  status: "pass" | "fail" | "unknown";
  label: string;
} {
  if (rawValue === undefined || rawValue === null) {
    return { status: "unknown", label: "Not covered" };
  }
  const num = asFiniteNumber(rawValue);
  if (num !== undefined) {
    if (num === 1) return { status: "pass", label: "Pass" };
    if (num === 0) return { status: "fail", label: "Fail" };
  }
  const s = asString(rawValue).toLowerCase();
  if (!s) return { status: "unknown", label: "Not covered" };
  if (
    s === "1" ||
    s === "pass" ||
    s === "ok" ||
    s === "success" ||
    s === "up" ||
    s === "true" ||
    s === "healthy"
  ) {
    return { status: "pass", label: "Pass" };
  }
  if (
    s === "0" ||
    s === "fail" ||
    s === "failed" ||
    s === "error" ||
    s === "down" ||
    s === "false" ||
    s === "timeout" ||
    s === "refused" ||
    s === "unhealthy"
  ) {
    return {
      status: "fail",
      label: s === "0" || s === "false" ? "Fail" : asString(rawValue),
    };
  }
  return { status: "unknown", label: asString(rawValue) };
}

function parseIpVersionFromRow(
  row: ProtocolRow,
  client: string,
  server: string,
): {
  ipVersion?: 4 | 6;
  hasIpv6Fields: boolean;
  aaaaAttempt?: boolean;
  aaaaFailed: boolean;
} {
  const rawVer = asString(row.ip_version).toLowerCase();
  let ipVersion: 4 | 6 | undefined;
  if (rawVer === "6" || rawVer === "ipv6" || rawVer === "v6") {
    ipVersion = 6;
  } else if (rawVer === "4" || rawVer === "ipv4" || rawVer === "v4") {
    ipVersion = 4;
  }

  const ipv6Truthy = asTruthyFlag(row.ipv6);
  const ipv6Falsey = asFalseyFlag(row.ipv6);
  if (ipVersion === undefined) {
    if (ipv6Truthy) ipVersion = 6;
    else if (ipv6Falsey) ipVersion = 4;
    else if (client.includes(":") || server.includes(":")) ipVersion = 6;
  }

  const rawAaaa = asString(row.aaaa_attempt).toLowerCase();
  let aaaaAttempt: boolean | undefined;
  let aaaaFailed = false;
  if (row.aaaa_attempt !== undefined) {
    if (asTruthyFlag(row.aaaa_attempt)) {
      aaaaAttempt = true;
    } else if (asFalseyFlag(row.aaaa_attempt)) {
      aaaaAttempt = false;
    } else if (/FAIL|REFUSED|CANCEL|TIMEOUT|ERR|RST/i.test(rawAaaa)) {
      aaaaAttempt = true;
      aaaaFailed = true;
    } else if (/OK|SUCCESS|PASS/i.test(rawAaaa)) {
      aaaaAttempt = true;
    }
  }

  const hasIpv6Fields = Boolean(
    row.ip_version !== undefined ||
    row.ipv6 !== undefined ||
    row.aaaa_attempt !== undefined ||
    row.happy_eyeballs !== undefined ||
    client.includes(":") ||
    server.includes(":"),
  );

  return { ipVersion, hasIpv6Fields, aaaaAttempt, aaaaFailed };
}

function normalizeDestMatchAddress(dest: string): string {
  const trimmed = dest.trim().toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(trimmed);
  if (mapped) return mapped[1];
  const fullMapped = /^(?:0+:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(
    trimmed,
  );
  if (fullMapped) {
    const hi = Number.parseInt(fullMapped[1], 16);
    const lo = Number.parseInt(fullMapped[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return trimmed;
}

/**
 * Normalizes a single allowlist-projected `stream:tcp` or `stream:netflow` row.
 */
export function normalizeTcpTlsRow(
  row: ProtocolRow,
  defaultSourcetype: TcpTlsSourcetype,
  referenceEpoch: number,
): NormalizedTcpTlsEvent | undefined {
  const client = asString(row.src_ip);
  const server = asString(row.dest_ip);
  if (!client || !server) return undefined;

  const stRaw = asString(row.sourcetype).toLowerCase();
  const sourceType: TcpTlsSourcetype =
    stRaw === "stream:netflow" ||
    (defaultSourcetype === "stream:netflow" && stRaw !== "stream:tcp")
      ? "stream:netflow"
      : "stream:tcp";

  const timestamp = asEpochSeconds(row._time);
  const host = asString(row.host) || asString(row.exporter_ip) || "unknown";
  const exporterIp = asString(row.exporter_ip) || undefined;
  const srcPort = asFiniteNumber(row.src_port);
  const destPort = asFiniteNumber(row.dest_port);

  const totalBytesDerived = asFiniteNumber(row.total_bytes);
  const bytesIn = asFiniteNumber(row.bytes_in);
  const bytesOut = asFiniteNumber(row.bytes_out);
  const legacyBytes = asFiniteNumber(row.bytes);
  const totalBytes =
    totalBytesDerived ?? ((bytesIn ?? 0) + (bytesOut ?? 0) || legacyBytes || 0);

  const totalPacketsDerived = asFiniteNumber(row.total_packets);
  const packetsIn = asFiniteNumber(row.packets_in);
  const packetsOut = asFiniteNumber(row.packets_out);
  const legacyPackets = asFiniteNumber(row.packets);
  const totalPackets =
    totalPacketsDerived ??
    ((packetsIn ?? 0) + (packetsOut ?? 0) || legacyPackets || 0);

  if (sourceType === "stream:netflow") {
    return {
      sourceType,
      timestamp,
      host,
      exporterIp,
      client,
      server,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      totalBytes: Math.max(0, totalBytes),
      totalPackets: Math.max(0, totalPackets),
      retransmitCount: 0,
      hasRetransmitFlag: false,
      resetCount: 0,
      hasResetFlag: false,
      legacyTls: false,
      certSelfSigned: false,
      hasTlsData: false,
    };
  }

  // Splunk Stream reports client_rtt and server_rtt in microseconds.
  const rawClientRtt = asFiniteNumber(row.client_rtt);
  const clientRttPkts = asFiniteNumber(row.client_rtt_packets);
  const clientRttMs =
    rawClientRtt !== undefined &&
    rawClientRtt >= 0 &&
    !(rawClientRtt === 0 && clientRttPkts === 0)
      ? rawClientRtt / 1000
      : undefined;

  const rawServerRtt = asFiniteNumber(row.server_rtt);
  const serverRttPkts = asFiniteNumber(row.server_rtt_packets);
  const serverRttMs =
    rawServerRtt !== undefined &&
    rawServerRtt >= 0 &&
    !(rawServerRtt === 0 && serverRttPkts === 0)
      ? rawServerRtt / 1000
      : undefined;

  const statusFlags = parseTcpStatusFlags(row.tcp_status);
  const explicitRetrans = asFiniteNumber(row.retransmits);
  const dupPkts =
    (asFiniteNumber(row.duplicate_packets_in) ?? 0) +
    (asFiniteNumber(row.duplicate_packets_out) ?? 0);
  const missingPkts =
    (asFiniteNumber(row.missing_packets_in) ?? 0) +
    (asFiniteNumber(row.missing_packets_out) ?? 0);
  const streamRetrans = dupPkts + missingPkts;
  const explicitResets = asFiniteNumber(row.resets);
  const canceledOrRefused =
    asTruthyFlag(row.canceled) || asTruthyFlag(row.refused);
  const retransmitCount =
    explicitRetrans !== undefined
      ? Math.max(0, explicitRetrans)
      : streamRetrans > 0
        ? streamRetrans
        : statusFlags.retransmit
          ? 1
          : 0;
  const resetCount =
    explicitResets !== undefined
      ? Math.max(0, explicitResets)
      : statusFlags.reset || canceledOrRefused
        ? 1
        : 0;

  const parseOneTls = (raw: unknown): string | undefined => {
    const items = Array.isArray(raw) ? raw : [raw];
    for (const item of items) {
      const s = asString(item);
      if (!s || /^(?:0|0\.0|none|unknown|-)$/i.test(s)) continue;
      if (s === "3.0") return "SSL 3.0";
      if (s === "3.1") return "TLS 1.0";
      if (s === "3.2") return "TLS 1.1";
      if (s === "3.3") return "TLS 1.2";
      if (s === "3.4") return "TLS 1.3";
      return s;
    }
    return undefined;
  };
  const tlsVersion =
    parseOneTls(row.tls_version) ?? parseOneTls(row.ssl_version);
  const cipher =
    asString(row.ssl_cipher_name ?? row.ssl_cipher ?? row.cipher_suite) ||
    undefined;
  const certSubject =
    asString(
      row.ssl_subject ?? row.ssl_cert_subject ?? row.ssl_subject_common_name,
    ) || undefined;
  const certIssuer = asString(row.ssl_issuer) || undefined;
  const certNotAfter =
    asString(
      row.ssl_validity_end ?? row.ssl_cert_not_after ?? row.ssl_end_time,
    ) || undefined;
  const certDaysRemaining = parseCertDaysRemaining(row, referenceEpoch);
  const certSelfSigned = asTruthyFlag(row.ssl_cert_self_signed);
  const sni = asString(row.sni) || undefined;
  const rawSslError = asString(row.ssl_error);
  const sslError =
    rawSslError && !/^(?:none|ok|0|false|-)$/i.test(rawSslError)
      ? rawSslError
      : undefined;

  const hasTlsData = Boolean(
    tlsVersion ||
    cipher ||
    certSubject ||
    certIssuer ||
    certNotAfter ||
    certDaysRemaining !== undefined ||
    sni ||
    sslError,
  );

  const { ipVersion, hasIpv6Fields, aaaaAttempt, aaaaFailed } =
    parseIpVersionFromRow(row, client, server);
  const synFailed = canceledOrRefused || statusFlags.failed || aaaaFailed;
  const ipv6Failed =
    (ipVersion === 6 || (aaaaAttempt === true && ipVersion !== 4)) && synFailed;
  const ipv4Succeeded = ipVersion === 4 && !synFailed;
  const happyEyeballsFlag = asTruthyFlag(row.happy_eyeballs);

  return {
    sourceType,
    timestamp,
    host,
    exporterIp,
    client,
    server,
    ...(srcPort !== undefined ? { srcPort } : {}),
    ...(destPort !== undefined ? { destPort } : {}),
    ...(clientRttMs !== undefined ? { clientRttMs } : {}),
    ...(serverRttMs !== undefined ? { serverRttMs } : {}),
    totalBytes: Math.max(0, totalBytes),
    totalPackets: Math.max(0, totalPackets),
    retransmitCount,
    hasRetransmitFlag: statusFlags.retransmit || retransmitCount > 0,
    resetCount,
    hasResetFlag: statusFlags.reset || resetCount > 0,
    ...(tlsVersion ? { tlsVersion } : {}),
    legacyTls: isLegacyTlsVersion(tlsVersion),
    ...(cipher ? { cipher } : {}),
    ...(certSubject ? { certSubject } : {}),
    ...(certIssuer ? { certIssuer } : {}),
    ...(certNotAfter ? { certNotAfter } : {}),
    ...(certDaysRemaining !== undefined ? { certDaysRemaining } : {}),
    certSelfSigned,
    ...(sslError ? { sslError } : {}),
    ...(sni ? { sni } : {}),
    hasTlsData,
    ...(ipVersion !== undefined ? { ipVersion } : {}),
    hasIpv6Fields,
    ...(aaaaAttempt !== undefined ? { aaaaAttempt } : {}),
    ipv6Failed,
    ipv4Succeeded,
    happyEyeballsFlag,
  };
}

/**
 * Normalizes an OTel `tcpcheckreceiver` (`tcp_check`) `| mstats` summary row.
 * Per upstream `receiver/tcpcheckreceiver/metadata.yaml`, `tcpcheck.duration`
 * (aliased to `client_rtt`) is reported in milliseconds (`unit: ms`) and
 * `tcpcheck.status` (`probe_status`) is `1` (connected) or `0`.
 */
export function normalizeTcpCheckRow(
  row: ProtocolRow,
): NormalizedTcpTlsEvent | undefined {
  const target = asString(row.dest_ip);
  if (!target) return undefined;
  const host = asString(row.host) || "otel-probe";
  const destPort = asFiniteNumber(row.dest_port);
  const rawDuration = asFiniteNumber(row.client_rtt ?? row.time_taken);
  const probeLatencyMs =
    rawDuration !== undefined && rawDuration >= 0 ? rawDuration : undefined;
  const parsedStatus = parseProbeStatus(row.probe_status ?? row.check_status);

  return {
    sourceType: "tcp_check",
    timestamp: asEpochSeconds(row._time),
    host,
    client: host,
    server: target,
    ...(destPort !== undefined && destPort > 0 ? { destPort } : {}),
    totalBytes: 0,
    totalPackets: 0,
    retransmitCount: 0,
    hasRetransmitFlag: false,
    resetCount: 0,
    hasResetFlag: false,
    legacyTls: false,
    certSelfSigned: false,
    hasTlsData: false,
    isSyntheticProbe: true,
    ...(probeLatencyMs !== undefined ? { probeLatencyMs } : {}),
    probeStatus: parsedStatus.status,
    probeStatusRaw: parsedStatus.label,
  };
}

/**
 * Normalizes an OTel `tlscheckreceiver` (`tls_check`) `| mstats` summary row.
 * Per upstream `receiver/tlscheckreceiver/metadata.yaml`, `tlscheckreceiver`
 * emits `tlscheck.time_left` (`ssl_cert_seconds_remaining`) in seconds
 * (`unit: s`; negative values indicate seconds since expiration).
 */
export function normalizeTlsCheckRow(
  row: ProtocolRow,
): NormalizedTcpTlsEvent | undefined {
  const target = asString(row.dest_ip);
  if (!target) return undefined;
  const host = asString(row.host) || "otel-probe";
  const destPort = asFiniteNumber(row.dest_port);
  const rawDuration = asFiniteNumber(row.time_taken ?? row.client_rtt);
  const probeLatencyMs =
    rawDuration !== undefined && rawDuration >= 0 ? rawDuration : undefined;
  const parsedStatus = parseProbeStatus(row.check_status ?? row.probe_status);
  const secondsLeft = asFiniteNumber(row.ssl_cert_seconds_remaining);
  const explicitDaysLeft = asFiniteNumber(row.ssl_cert_days_remaining);
  const certDaysRemaining =
    secondsLeft !== undefined
      ? Math.floor(secondsLeft / 86400)
      : explicitDaysLeft !== undefined
        ? Math.floor(explicitDaysLeft)
        : undefined;

  return {
    sourceType: "tls_check",
    timestamp: asEpochSeconds(row._time),
    host,
    client: host,
    server: target,
    ...(destPort !== undefined && destPort > 0 ? { destPort } : {}),
    totalBytes: 0,
    totalPackets: 0,
    retransmitCount: 0,
    hasRetransmitFlag: false,
    resetCount: 0,
    hasResetFlag: false,
    legacyTls: false,
    certSelfSigned: false,
    ...(certDaysRemaining !== undefined ? { certDaysRemaining } : {}),
    ...(secondsLeft !== undefined ? { certSecondsRemaining: secondsLeft } : {}),
    hasTlsData: certDaysRemaining !== undefined,
    isSyntheticProbe: true,
    ...(probeLatencyMs !== undefined ? { probeLatencyMs } : {}),
    probeStatus: parsedStatus.status,
    probeStatusRaw: parsedStatus.label,
  };
}

export function percentile(
  values: readonly number[],
  pct: number,
): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1),
  );
  return sorted[idx];
}

function roundMetric(val: number): number {
  return val < 10 ? Math.round(val * 10) / 10 : Math.round(val);
}

function buildSparklineBuckets(
  events: readonly NormalizedTcpTlsEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedTcpTlsEvent) => number | undefined,
  mode: "p95" | "sum",
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const grouped: number[][] = Array.from({ length: buckets }, () => []);
  for (const ev of events) {
    const val = extract(ev);
    if (val === undefined) continue;
    const ts = ev.timestamp ?? earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    grouped[idx].push(val);
  }
  const points = grouped.map((bucket) => {
    if (!bucket.length) return undefined;
    if (mode === "sum") return bucket.reduce((a, b) => a + b, 0);
    return percentile(bucket, 95);
  });
  const present = points.filter((p): p is number => p !== undefined);
  return present.length >= 4 ? present : [];
}

function buildMatrixCellLabel(
  row: TcpTlsPairRow,
  thresholds: ResolvedTcpTlsThresholds,
): string {
  if (row.isSyntheticProbe) {
    if (row.status === "not_covered") return "Synthetic Probe · Not covered";
    if (row.attention) {
      if (
        row.probeStatusLabel &&
        row.probeStatusLabel !== "Pass" &&
        row.probeStatusLabel !== "Not covered"
      ) {
        return `Synthetic Probe · ${row.probeStatusLabel}`;
      }
      if (
        row.certDaysRemaining !== undefined &&
        (row.certSecondsRemaining !== undefined
          ? row.certSecondsRemaining <= 0
          : row.certDaysRemaining <= 0)
      ) {
        return "Synthetic Probe · Expired";
      }
      if (
        row.certSecondsRemaining !== undefined &&
        row.certSecondsRemaining > 0 &&
        row.certSecondsRemaining < 86400
      ) {
        return "Synthetic Probe · <1d";
      }
      if (
        row.certDaysRemaining !== undefined &&
        row.certDaysRemaining <= thresholds.certExpiryWarnDays
      ) {
        return `Synthetic Probe · ${row.certDaysRemaining}d`;
      }
      if (
        row.probeLatencyMs !== undefined &&
        row.probeLatencyMs >= thresholds.rttWarnMs
      ) {
        return `Synthetic Probe · ${formatDurationMs(row.probeLatencyMs)}`;
      }
      return "Synthetic Probe · Attention";
    }
    if (row.probeLatencyMs !== undefined) {
      return `Synthetic Probe · ${formatDurationMs(row.probeLatencyMs)}`;
    }
    return "Synthetic Probe · OK";
  }
  if (row.sourceKind === "netflow_only") return "Not covered";
  if (row.attention) {
    if (
      row.serverRttP95Ms !== undefined &&
      row.serverRttP95Ms >= thresholds.rttWarnMs
    ) {
      return formatDurationMs(row.serverRttP95Ms);
    }
    if (
      row.retransmitPct !== undefined &&
      row.retransmitPct >= thresholds.retransmitWarnPct
    ) {
      return `${row.retransmitPct.toFixed(1)}% loss`;
    }
    if (row.resets > 0) {
      return `${row.resets} ${row.resets === 1 ? "reset" : "resets"}`;
    }
    if (row.happy_eyeballs) {
      return "IPv4 fallback";
    }
    if (row.tlsStatus === "attention") {
      if (row.sslError) return "TLS error";
      if (isLegacyTlsVersion(row.tlsVersion)) {
        return row.tlsVersion ?? "Legacy TLS";
      }
      if (row.certDaysRemaining !== undefined && row.certDaysRemaining <= 0) {
        return "Cert expired";
      }
      if (row.certDaysRemaining !== undefined) {
        return `Cert ${row.certDaysRemaining}d`;
      }
    }
  }
  return row.serverRttP95Ms !== undefined
    ? formatDurationMs(row.serverRttP95Ms)
    : row.retransmitPct !== undefined
      ? `${row.retransmitPct.toFixed(1)}%`
      : "OK";
}

function eventsMatchSameDest(
  v6: NormalizedTcpTlsEvent,
  v4: NormalizedTcpTlsEvent,
): boolean {
  if (v6.sni && v4.sni) {
    if (v6.sni.toLowerCase() !== v4.sni.toLowerCase()) return false;
    if (
      v6.destPort !== undefined &&
      v4.destPort !== undefined &&
      v6.destPort !== v4.destPort
    ) {
      return false;
    }
    return true;
  }
  if (v6.certSubject && v4.certSubject) {
    if (v6.certSubject.toLowerCase() === v4.certSubject.toLowerCase()) {
      return true;
    }
  }
  return (
    normalizeDestMatchAddress(v6.server) ===
    normalizeDestMatchAddress(v4.server)
  );
}

/**
 * Detects Happy Eyeballs IPv4 fallback strictly from observed passive `stream:tcp`
 * events: an AAAA/IPv6 SYN failure followed within `[earliest, latest]` by a
 * successful IPv4 SYN to the same destination. Never invents fallback when
 * AAAA/IPv6 fields are absent, and never claims IPv6 is broken without an
 * observed failed IPv6 attempt.
 */
function detectHappyEyeballsPairs(
  entries: readonly { pairId: string; event: NormalizedTcpTlsEvent }[],
  earliest: number,
  latest: number,
): {
  fallbackPairIds: Set<string>;
  fallbackEpisodes: number;
  anyIpv6Coverage: boolean;
} {
  const anyIpv6Coverage = entries.some((e) => Boolean(e.event.hasIpv6Fields));
  if (!anyIpv6Coverage) {
    return {
      fallbackPairIds: new Set(),
      fallbackEpisodes: 0,
      anyIpv6Coverage: false,
    };
  }

  const failedV6 = entries.filter((e) => e.event.ipv6Failed);
  const succeededV4 = entries.filter((e) => e.event.ipv4Succeeded);
  const fallbackPairIds = new Set<string>();
  let fallbackEpisodes = 0;

  for (const v6Entry of failedV6) {
    const v6Ts = v6Entry.event.timestamp ?? earliest;
    if (v6Ts < earliest || v6Ts > latest) continue;
    const matchV4 = succeededV4.find((v4Entry) => {
      const v4Ts = v4Entry.event.timestamp ?? earliest;
      if (v4Ts < v6Ts || v4Ts > latest) return false;
      return eventsMatchSameDest(v6Entry.event, v4Entry.event);
    });
    if (matchV4) {
      fallbackPairIds.add(v6Entry.pairId);
      fallbackPairIds.add(matchV4.pairId);
      fallbackEpisodes += 1;
    }
  }

  return { fallbackPairIds, fallbackEpisodes, anyIpv6Coverage };
}

export function matrixRowLabelForTcpTls(row: TcpTlsPairRow): string {
  return row.isSyntheticProbe ? `${row.client} [Synthetic Probe]` : row.client;
}

/**
 * Pure aggregation of normalized passive TCP/TLS, NetFlow, and OTel Synthetic Probe
 * events into Overview rows, KPI tiles, Matrix cells, RTT distribution bars, and
 * a single-sentence verdict. Passive wire events and Synthetic Probe results stay
 * strictly separated.
 */
export function buildTcpTlsAnalysis(options: {
  events: readonly { event: NormalizedTcpTlsEvent; indexName: string }[];
  thresholds: ResolvedTcpTlsThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  streamReadiness?: StreamReadinessEntry;
  happyEyeballsRequested?: boolean;
}): TcpTlsInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    streamReadiness,
    happyEyeballsRequested = false,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial =
    outcomes.some((o) => o.state === "partial") || capped || anyDegraded;

  if (!events.length) {
    if (streamReadiness?.state === "estimate_only") {
      return {
        verdict:
          "Stream tcp is in Estimate mode (statsOnly=true); no event rows are indexed.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Estimate mode",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        outcomes,
        capped,
        sourceMode: "none",
        streamReadiness,
        bannerState: "estimate_only",
        bannerReason: streamReadiness.detail,
        checkedAt: nowSec,
      };
    }
    if (anyBlocked) {
      return {
        verdict: "Source evidence could not be read for this role.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Blocked",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        outcomes,
        capped,
        sourceMode: "none",
        streamReadiness,
        bannerState: "blocked",
        bannerReason:
          outcomes.find((o) => o.state === "blocked")?.detail ??
          "Access denied for one or more source indexes.",
        checkedAt: nowSec,
      };
    }
    if (anyUnavailable) {
      return {
        verdict: "One or more configured sources failed in this UTC window.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unavailable",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        outcomes,
        capped,
        sourceMode: "none",
        streamReadiness,
        bannerState: "unavailable",
        bannerReason:
          outcomes.find((o) => o.state === "unavailable")?.detail ??
          "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "No matching TCP, NetFlow, or probe events observed in this UTC window.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel: "None observed",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      distribution: [],
      outcomes,
      capped,
      sourceMode: "none",
      streamReadiness,
      bannerState: "empty",
      bannerReason:
        streamReadiness?.state === "enabled"
          ? "Stream tcp is Enabled (statsOnly=false), but no matching TCP events were observed in this UTC window."
          : "No matching events in this UTC window.",
      checkedAt: nowSec,
    };
  }

  // Strictly partition passive wire events from OTel Synthetic Probe events.
  const passiveEntries = events.filter(
    (e) =>
      e.event.sourceType === "stream:tcp" ||
      e.event.sourceType === "stream:netflow",
  );
  const probeEntries = events.filter(
    (e) =>
      e.event.sourceType === "tcp_check" || e.event.sourceType === "tls_check",
  );

  const pairMap = new Map<
    string,
    {
      client: string;
      server: string;
      events: NormalizedTcpTlsEvent[];
      indexName: string;
    }
  >();

  for (const entry of passiveEntries) {
    const key = `${entry.event.client}__${entry.event.server}`;
    const existing = pairMap.get(key);
    if (existing) {
      existing.events.push(entry.event);
      if (entry.event.sourceType === "stream:tcp") {
        existing.indexName = entry.indexName;
      }
    } else {
      pairMap.set(key, {
        client: entry.event.client,
        server: entry.event.server,
        events: [entry.event],
        indexName: entry.indexName,
      });
    }
  }

  const allTcpEvents = passiveEntries
    .map((e) => e.event)
    .filter((e) => e.sourceType === "stream:tcp");
  const allNetflowEvents = passiveEntries
    .map((e) => e.event)
    .filter((e) => e.sourceType === "stream:netflow");

  const happyEyeballsEntries: {
    pairId: string;
    event: NormalizedTcpTlsEvent;
  }[] = [];
  for (const [id, group] of pairMap.entries()) {
    for (const ev of group.events) {
      if (ev.sourceType === "stream:tcp") {
        happyEyeballsEntries.push({ pairId: id, event: ev });
      }
    }
  }
  const { fallbackPairIds, fallbackEpisodes, anyIpv6Coverage } =
    detectHappyEyeballsPairs(happyEyeballsEntries, earliest, latest);

  const passiveRows: TcpTlsPairRow[] = [];
  for (const [id, group] of pairMap.entries()) {
    const tcpEvents = group.events.filter((e) => e.sourceType === "stream:tcp");
    const isNetflowOnly = tcpEvents.length === 0;
    const activeEvents = isNetflowOnly ? group.events : tcpEvents;

    const destPorts = [
      ...new Set(
        group.events
          .map((e) => e.destPort)
          .filter((p): p is number => p !== undefined && p > 0),
      ),
    ].sort((a, b) => a - b);

    const serverRtts = tcpEvents
      .map((e) => e.serverRttMs)
      .filter((v): v is number => v !== undefined);
    const clientRtts = tcpEvents
      .map((e) => e.clientRttMs)
      .filter((v): v is number => v !== undefined);

    const serverRttP50Ms = percentile(serverRtts, 50);
    const serverRttP95Ms = percentile(serverRtts, 95);
    const clientRttP50Ms = percentile(clientRtts, 50);
    const clientRttP95Ms = percentile(clientRtts, 95);

    const totalBytes = activeEvents.reduce((sum, e) => sum + e.totalBytes, 0);
    const totalPackets = activeEvents.reduce(
      (sum, e) => sum + e.totalPackets,
      0,
    );

    const retransmits = tcpEvents.reduce(
      (sum, e) => sum + e.retransmitCount,
      0,
    );
    const resets = tcpEvents.reduce((sum, e) => sum + e.resetCount, 0);
    const retransmitFlows = tcpEvents.filter((e) => e.hasRetransmitFlag).length;

    let retransmitPct: number | undefined;
    let retransmitBasis: TcpTlsPairRow["retransmitBasis"] = "none";
    if (!isNetflowOnly) {
      if (totalPackets > 0 && retransmits > 0) {
        retransmitPct = (retransmits / totalPackets) * 100;
        retransmitBasis = "packets";
      } else if (tcpEvents.length > 0) {
        retransmitPct = (retransmitFlows / tcpEvents.length) * 100;
        retransmitBasis = "flows";
      }
    }

    const tlsEvents = tcpEvents.filter((e) => e.hasTlsData);
    const hasTlsData = tlsEvents.length > 0;
    const legacyEvent = tlsEvents.find((e) => e.legacyTls);
    const errorEvent = tlsEvents.find((e) => e.sslError);
    const daysList = tlsEvents
      .map((e) => e.certDaysRemaining)
      .filter((d): d is number => d !== undefined);
    const minDaysRemaining = daysList.length
      ? Math.min(...daysList)
      : undefined;
    const representativeTls =
      errorEvent ??
      legacyEvent ??
      tlsEvents.find(
        (e) =>
          e.certDaysRemaining !== undefined &&
          e.certDaysRemaining === minDaysRemaining,
      ) ??
      tlsEvents[0];
    const certSelfSigned = tlsEvents.some((e) => e.certSelfSigned);

    const reasons: string[] = [];
    if (
      serverRttP95Ms !== undefined &&
      serverRttP95Ms >= thresholds.rttWarnMs
    ) {
      reasons.push(
        `Server RTT p95 ${formatDurationMs(serverRttP95Ms)} (≥ ${thresholds.rttWarnMs} ms)`,
      );
    }
    if (
      clientRttP95Ms !== undefined &&
      clientRttP95Ms >= thresholds.rttWarnMs
    ) {
      reasons.push(
        `Client RTT p95 ${formatDurationMs(clientRttP95Ms)} (≥ ${thresholds.rttWarnMs} ms)`,
      );
    }
    if (
      retransmitPct !== undefined &&
      retransmitPct >= thresholds.retransmitWarnPct
    ) {
      reasons.push(
        `${retransmitPct.toFixed(1)}% retransmits (≥ ${thresholds.retransmitWarnPct}%)`,
      );
    }
    if (resets > 0) {
      reasons.push(`${resets} TCP ${resets === 1 ? "reset" : "resets"}`);
    }

    const isHappyEyeballsFallback = !isNetflowOnly && fallbackPairIds.has(id);
    const hasActiveIpv6Telemetry = tcpEvents.some(
      (e) => e.ipVersion === 6 || e.aaaaAttempt === true,
    );
    const happyEyeballsStatus: ProtocolStatus = isNetflowOnly
      ? "not_covered"
      : isHappyEyeballsFallback
        ? "attention"
        : hasActiveIpv6Telemetry
          ? "ok"
          : "not_covered";
    if (isHappyEyeballsFallback) {
      reasons.push("Happy Eyeballs IPv4 fallback");
    }

    let tlsStatus: ProtocolStatus =
      isNetflowOnly || !hasTlsData ? "not_covered" : "ok";
    let tlsPostureLabel = isNetflowOnly || !hasTlsData ? "Not covered" : "";

    if (hasTlsData && representativeTls) {
      if (errorEvent?.sslError) {
        tlsStatus = "attention";
        reasons.push(`SSL error: ${errorEvent.sslError}`);
      }
      if (legacyEvent?.tlsVersion) {
        tlsStatus = "attention";
        reasons.push(`Legacy ${legacyEvent.tlsVersion}`);
      }
      if (minDaysRemaining !== undefined && minDaysRemaining <= 0) {
        tlsStatus = "attention";
        reasons.push("Certificate expired");
      } else if (
        minDaysRemaining !== undefined &&
        minDaysRemaining <= thresholds.certExpiryWarnDays
      ) {
        tlsStatus = "attention";
        reasons.push(`Cert expires in ${minDaysRemaining}d`);
      }

      const ver = representativeTls.tlsVersion ?? "TLS";
      if (errorEvent?.sslError) {
        tlsPostureLabel = `${ver} · error`;
      } else if (minDaysRemaining !== undefined && minDaysRemaining <= 0) {
        tlsPostureLabel = `${ver} · expired`;
      } else if (minDaysRemaining !== undefined) {
        tlsPostureLabel = `${ver} · ${minDaysRemaining}d`;
      } else {
        tlsPostureLabel = ver;
      }
    }

    const attention = !isNetflowOnly && reasons.length > 0;
    const happyEyeballsUncoveredOnly =
      happyEyeballsRequested &&
      !isNetflowOnly &&
      !anyIpv6Coverage &&
      !attention;
    // Never mark a NetFlow-only pair green `ok` — RTT & TLS health were not collected.
    const status: ProtocolStatus =
      isNetflowOnly || happyEyeballsUncoveredOnly
        ? "not_covered"
        : attention
          ? "attention"
          : "ok";
    const rowReasons = isNetflowOnly
      ? ["NetFlow fallback only — TCP RTT and TLS posture are not covered."]
      : happyEyeballsUncoveredOnly
        ? ["Missing AAAA/IPv6 fields — Happy Eyeballs status is not covered."]
        : reasons;
    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t): t is number => t !== undefined);

    passiveRows.push({
      id,
      attention,
      isSyntheticProbe: false,
      client: group.client,
      server: group.server,
      destPorts,
      sourceKind: isNetflowOnly ? "netflow_only" : "stream_tcp",
      flowCount: activeEvents.length,
      ...(serverRttP50Ms !== undefined ? { serverRttP50Ms } : {}),
      ...(serverRttP95Ms !== undefined ? { serverRttP95Ms } : {}),
      ...(clientRttP50Ms !== undefined ? { clientRttP50Ms } : {}),
      ...(clientRttP95Ms !== undefined ? { clientRttP95Ms } : {}),
      retransmits,
      resets,
      ...(retransmitPct !== undefined ? { retransmitPct } : {}),
      retransmitBasis,
      totalBytes,
      totalPackets,
      ...(representativeTls?.tlsVersion
        ? { tlsVersion: representativeTls.tlsVersion }
        : {}),
      ...(representativeTls?.cipher
        ? { cipher: representativeTls.cipher }
        : {}),
      ...(representativeTls?.certSubject
        ? { certSubject: representativeTls.certSubject }
        : {}),
      ...(representativeTls?.certIssuer
        ? { certIssuer: representativeTls.certIssuer }
        : {}),
      ...(representativeTls?.certNotAfter
        ? { certNotAfter: representativeTls.certNotAfter }
        : {}),
      ...(minDaysRemaining !== undefined
        ? { certDaysRemaining: minDaysRemaining }
        : {}),
      certSelfSigned,
      ...(representativeTls?.sni ? { sni: representativeTls.sni } : {}),
      ...(errorEvent?.sslError ? { sslError: errorEvent.sslError } : {}),
      hasTlsData,
      tlsStatus,
      tlsPostureLabel,
      happy_eyeballs: isHappyEyeballsFallback,
      happyEyeballsStatus,
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  // Build Synthetic Probe rows strictly separated from passive pairs.
  const probeMap = new Map<
    string,
    {
      sourceKind: "tcp_check" | "tls_check";
      host: string;
      server: string;
      destPort?: number;
      events: NormalizedTcpTlsEvent[];
      indexName: string;
    }
  >();

  for (const entry of probeEntries) {
    const sk = entry.event.sourceType as "tcp_check" | "tls_check";
    const id = makeTcpTlsProbeRowId(
      sk,
      entry.event.host,
      entry.event.server,
      entry.event.destPort,
    );
    const existing = probeMap.get(id);
    if (existing) {
      existing.events.push(entry.event);
    } else {
      probeMap.set(id, {
        sourceKind: sk,
        host: entry.event.host,
        server: entry.event.server,
        destPort: entry.event.destPort,
        events: [entry.event],
        indexName: entry.indexName,
      });
    }
  }

  const probeRows: TcpTlsPairRow[] = [];
  for (const [id, group] of probeMap.entries()) {
    const latencies = group.events
      .map((e) => e.probeLatencyMs)
      .filter((v): v is number => v !== undefined);
    const probeLatencyMs = latencies.length
      ? percentile(latencies, 95)
      : undefined;
    const failedProbe = group.events.find((e) => e.probeStatus === "fail");
    const passedProbe = group.events.find((e) => e.probeStatus === "pass");
    const probeStatusLabel = failedProbe
      ? (failedProbe.probeStatusRaw ?? "Fail")
      : passedProbe
        ? (passedProbe.probeStatusRaw ?? "Pass")
        : "Not covered";

    const daysList = group.events
      .map((e) => e.certDaysRemaining)
      .filter((d): d is number => d !== undefined);
    const minDaysRemaining = daysList.length
      ? Math.min(...daysList)
      : undefined;
    const secondsList = group.events
      .map((e) => e.certSecondsRemaining)
      .filter((s): s is number => s !== undefined);
    const minSecondsRemaining = secondsList.length
      ? Math.min(...secondsList)
      : undefined;
    const hasTlsData =
      group.sourceKind === "tls_check" && minDaysRemaining !== undefined;

    const reasons: string[] = [];
    if (failedProbe) {
      reasons.push(
        group.sourceKind === "tls_check"
          ? `TLS probe failed (${probeStatusLabel})`
          : `TCP probe failed (${probeStatusLabel})`,
      );
    }
    if (
      probeLatencyMs !== undefined &&
      probeLatencyMs >= thresholds.rttWarnMs
    ) {
      reasons.push(
        `Probe latency ${formatDurationMs(probeLatencyMs)} (≥ ${thresholds.rttWarnMs} ms)`,
      );
    }

    let tlsStatus: ProtocolStatus = "not_covered";
    let tlsPostureLabel = "Not covered";
    if (group.sourceKind === "tls_check" && minDaysRemaining !== undefined) {
      const isExpired =
        minSecondsRemaining !== undefined
          ? minSecondsRemaining <= 0
          : minDaysRemaining <= 0;
      if (isExpired) {
        tlsStatus = "attention";
        tlsPostureLabel = "Probe · expired";
        reasons.push("Proactive certificate expired");
      } else if (
        minSecondsRemaining !== undefined &&
        minSecondsRemaining < 86400
      ) {
        tlsStatus = "attention";
        tlsPostureLabel = "Probe · <1d";
        reasons.push("Proactive cert expires in <1d");
      } else if (minDaysRemaining <= thresholds.certExpiryWarnDays) {
        tlsStatus = "attention";
        tlsPostureLabel = `Probe · ${minDaysRemaining}d`;
        reasons.push(`Proactive cert expires in ${minDaysRemaining}d`);
      } else {
        tlsStatus = "ok";
        tlsPostureLabel = `Probe · ${minDaysRemaining}d`;
      }
    }

    const hasObservedProbeSignal =
      Boolean(failedProbe) ||
      Boolean(passedProbe) ||
      minDaysRemaining !== undefined;
    const attention = reasons.length > 0;
    const status: ProtocolStatus = !hasObservedProbeSignal
      ? "not_covered"
      : attention
        ? "attention"
        : "ok";
    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t): t is number => t !== undefined);

    probeRows.push({
      id,
      attention,
      isSyntheticProbe: true,
      client: group.host,
      server: group.server,
      destPorts:
        group.destPort !== undefined && group.destPort > 0
          ? [group.destPort]
          : [],
      sourceKind: group.sourceKind,
      flowCount: group.events.length,
      ...(probeLatencyMs !== undefined ? { probeLatencyMs } : {}),
      probeStatusLabel,
      retransmits: 0,
      resets: 0,
      retransmitBasis: "none",
      totalBytes: 0,
      totalPackets: 0,
      ...(minDaysRemaining !== undefined
        ? { certDaysRemaining: minDaysRemaining }
        : {}),
      ...(minSecondsRemaining !== undefined
        ? { certSecondsRemaining: minSecondsRemaining }
        : {}),
      certSelfSigned: false,
      hasTlsData,
      tlsStatus,
      tlsPostureLabel,
      happy_eyeballs: false,
      status,
      reasons:
        status === "not_covered"
          ? ["Probe status and cert expiry not covered in metrics feed."]
          : reasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  const rows: TcpTlsPairRow[] = [...passiveRows, ...probeRows].sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    if (a.isSyntheticProbe !== b.isSyntheticProbe) {
      return a.isSyntheticProbe ? 1 : -1;
    }
    if (a.sourceKind !== b.sourceKind) {
      return a.sourceKind === "stream_tcp" ? -1 : 1;
    }
    const aRetrans = a.retransmitPct ?? -1;
    const bRetrans = b.retransmitPct ?? -1;
    if (aRetrans !== bRetrans) return bRetrans - aRetrans;
    if ((b.serverRttP95Ms ?? -1) !== (a.serverRttP95Ms ?? -1)) {
      return (b.serverRttP95Ms ?? -1) - (a.serverRttP95Ms ?? -1);
    }
    if ((b.probeLatencyMs ?? -1) !== (a.probeLatencyMs ?? -1)) {
      return (b.probeLatencyMs ?? -1) - (a.probeLatencyMs ?? -1);
    }
    return b.totalBytes - a.totalBytes;
  });

  const sourceMode: TcpTlsInvestigationResult["sourceMode"] =
    passiveRows.length > 0 && probeRows.length > 0
      ? "mixed"
      : probeRows.length > 0
        ? "synthetic_probe"
        : allTcpEvents.length > 0 && allNetflowEvents.length > 0
          ? "mixed"
          : allTcpEvents.length > 0
            ? "stream_tcp"
            : "netflow_only";

  // KPIs: passive wire metrics and synthetic probe metrics NEVER mix.
  let kpis: ProtocolKpi[];
  if (sourceMode === "synthetic_probe") {
    const failingProbes = probeRows.filter((r) => r.attention).length;
    const probeLatencies = probeRows
      .map((r) => r.probeLatencyMs)
      .filter((v): v is number => v !== undefined);
    const probeLatencyP95 = percentile(probeLatencies, 95);
    const hasTlsCheck = probeRows.some((r) => r.sourceKind === "tls_check");
    const certExpiringCount = probeRows.filter(
      (r) => r.sourceKind === "tls_check" && r.tlsStatus === "attention",
    ).length;
    const anyCertCoverage = probeRows.some(
      (r) => r.sourceKind === "tls_check" && r.hasTlsData,
    );
    const capPrefix = capped ? "≥ " : "";

    kpis = [
      {
        id: "synthetic-probes",
        label: "Synthetic Probes",
        value: `${capPrefix}${formatCount(probeRows.length)}`,
        unit: probeRows.length === 1 ? "target" : "targets",
      },
      {
        id: "failing-probes",
        label: "Failing Probes",
        value: formatCount(failingProbes),
        unit: failingProbes === 1 ? "target" : "targets",
        status: failingProbes > 0 ? "attention" : "ok",
      },
      {
        id: "probe-latency-p95",
        label: "Probe Latency p95",
        value:
          probeLatencyP95 !== undefined
            ? probeLatencyP95 < 10
              ? probeLatencyP95.toFixed(1)
              : String(Math.round(probeLatencyP95))
            : "Not covered",
        ...(probeLatencyP95 !== undefined ? { unit: "ms" } : {}),
        status:
          probeLatencyP95 === undefined
            ? "not_covered"
            : probeLatencyP95 >= thresholds.rttWarnMs
              ? "attention"
              : "ok",
      },
      {
        id: "proactive-certs",
        label: "Proactive Certs",
        value:
          !hasTlsCheck || !anyCertCoverage
            ? "Not covered"
            : String(certExpiringCount),
        ...(hasTlsCheck && anyCertCoverage
          ? { unit: certExpiringCount === 1 ? "issue" : "issues" }
          : {}),
        status:
          !hasTlsCheck || !anyCertCoverage
            ? "not_covered"
            : certExpiringCount > 0
              ? "attention"
              : "ok",
      },
    ];
  } else if (
    sourceMode === "netflow_only" ||
    (allTcpEvents.length === 0 && allNetflowEvents.length > 0)
  ) {
    const totalBytesAll = passiveRows.reduce((sum, r) => sum + r.totalBytes, 0);
    const totalFlowsAll = passiveRows.reduce((sum, r) => sum + r.flowCount, 0);
    const capPrefix = capped ? "≥ " : "";
    kpis = [
      {
        id: "netflow-pairs",
        label: "Observed pairs",
        value: `${capPrefix}${formatCount(passiveRows.length)}`,
        unit: passiveRows.length === 1 ? "pair" : "pairs",
      },
      {
        id: "netflow-bytes",
        label: "NetFlow volume",
        value: `${capPrefix}${formatBytes(totalBytesAll)}`,
      },
      {
        id: "netflow-flows",
        label: "Flow records",
        value: `${capPrefix}${formatCount(totalFlowsAll)}`,
        unit: totalFlowsAll === 1 ? "flow" : "flows",
      },
      {
        id: "rtt-tls-coverage",
        label: "RTT & TLS",
        value: "Not covered",
        status: "not_covered",
      },
    ];
  } else {
    const allServerRtts = allTcpEvents
      .map((e) => e.serverRttMs)
      .filter((v): v is number => v !== undefined);
    const overallServerRttP95 = percentile(allServerRtts, 95);
    const maxPairRetransPct = passiveRows.reduce(
      (max, r) =>
        r.retransmitPct !== undefined && r.retransmitPct > max
          ? r.retransmitPct
          : max,
      0,
    );
    const totalResets = passiveRows.reduce((sum, r) => sum + r.resets, 0);
    const tlsIssueCount = passiveRows.filter(
      (r) => r.tlsStatus === "attention",
    ).length;
    const anyTlsObserved = passiveRows.some((r) => r.hasTlsData);

    const serverRttSpark = buildSparklineBuckets(
      allTcpEvents,
      earliest,
      latest,
      (e) => e.serverRttMs,
      "p95",
    );
    const retransSpark = buildSparklineBuckets(
      allTcpEvents,
      earliest,
      latest,
      (e) => e.retransmitCount,
      "sum",
    );
    const resetSpark = buildSparklineBuckets(
      allTcpEvents,
      earliest,
      latest,
      (e) => e.resetCount,
      "sum",
    );
    const tlsIssueSpark = buildSparklineBuckets(
      allTcpEvents,
      earliest,
      latest,
      (e) =>
        e.legacyTls ||
        Boolean(e.sslError) ||
        (e.certDaysRemaining !== undefined &&
          e.certDaysRemaining <= thresholds.certExpiryWarnDays)
          ? 1
          : 0,
      "sum",
    );

    const secondKpi: ProtocolKpi = happyEyeballsRequested
      ? {
          id: "happy-eyeballs",
          label: "Happy Eyeballs",
          value: !anyIpv6Coverage
            ? "Not covered"
            : formatCount(fallbackEpisodes),
          ...(anyIpv6Coverage
            ? { unit: fallbackEpisodes === 1 ? "fallback" : "fallbacks" }
            : {}),
          status: !anyIpv6Coverage
            ? "not_covered"
            : fallbackEpisodes > 0
              ? "attention"
              : "ok",
        }
      : {
          id: "max-retransmit",
          label: "Max Retransmit",
          value: `${maxPairRetransPct.toFixed(1)}%`,
          status:
            maxPairRetransPct >= thresholds.retransmitWarnPct
              ? "attention"
              : "ok",
          ...(retransSpark.length ? { sparkline: retransSpark } : {}),
        };

    kpis = [
      {
        id: "server-rtt-p95",
        label: "Server RTT p95",
        value:
          overallServerRttP95 !== undefined
            ? overallServerRttP95 < 10
              ? overallServerRttP95.toFixed(1)
              : String(Math.round(overallServerRttP95))
            : "Not covered",
        ...(overallServerRttP95 !== undefined ? { unit: "ms" } : {}),
        status:
          overallServerRttP95 === undefined
            ? "not_covered"
            : overallServerRttP95 >= thresholds.rttWarnMs
              ? "attention"
              : "ok",
        ...(serverRttSpark.length ? { sparkline: serverRttSpark } : {}),
      },
      secondKpi,
      {
        id: "tcp-resets",
        label: "TCP Resets",
        value: formatCount(totalResets),
        unit: totalResets === 1 ? "reset" : "resets",
        status: totalResets > 0 ? "attention" : "ok",
        ...(resetSpark.length ? { sparkline: resetSpark } : {}),
      },
      {
        id: "tls-posture",
        label: "TLS Issues",
        value: !anyTlsObserved ? "Not covered" : String(tlsIssueCount),
        ...(anyTlsObserved
          ? { unit: tlsIssueCount === 1 ? "pair" : "pairs" }
          : {}),
        status: !anyTlsObserved
          ? "not_covered"
          : tlsIssueCount > 0
            ? "attention"
            : "ok",
        ...(tlsIssueSpark.length ? { sparkline: tlsIssueSpark } : {}),
      },
    ];
  }

  // Matrix dimensions and cells (probe rows keep distinct row labels so they
  // never collide with passive client IPs in HeatMatrix).
  const matrixRows = [
    ...new Set(rows.map((r) => matrixRowLabelForTcpTls(r))),
  ].sort((a, b) => a.localeCompare(b));
  const matrixCols = [...new Set(rows.map((r) => r.server))].sort((a, b) =>
    a.localeCompare(b),
  );
  const matrixCells: ProtocolMatrixCell[] = rows.map((row) => ({
    row: matrixRowLabelForTcpTls(row),
    col: row.server,
    status: row.status,
    value: buildMatrixCellLabel(row, thresholds),
    count: row.flowCount,
    detail: row.isSyntheticProbe
      ? `Synthetic Probe (${row.sourceKind}): ${
          row.reasons.length
            ? row.reasons.join("; ")
            : "probe within latency and cert bounds"
        }`
      : row.reasons.length
        ? row.reasons.join("; ")
        : "RTT, retransmits, and TLS within bounds",
    itemId: row.id,
  }));

  // Top servers RTT p50/p95 distribution bars — passive stream:tcp ONLY.
  const serverGroups = new Map<string, number[]>();
  for (const ev of allTcpEvents) {
    if (ev.serverRttMs === undefined) continue;
    const list = serverGroups.get(ev.server) ?? [];
    list.push(ev.serverRttMs);
    serverGroups.set(ev.server, list);
  }
  const distribution: ProtocolDistributionMetric[] = [...serverGroups.entries()]
    .map(([server, rtts]) => {
      const p50 = roundMetric(percentile(rtts, 50) ?? 0);
      const p95 = roundMetric(percentile(rtts, 95) ?? 0);
      return {
        id: server,
        label: server,
        p50,
        p95,
        unit: "ms",
        status: (p95 >= thresholds.rttWarnMs
          ? "attention"
          : "ok") as ProtocolStatus,
      };
    })
    .sort((a, b) => b.p95 - a.p95)
    .slice(0, 6);

  // Single-sentence plain-language verdict (passive pairs & synthetic probes counted separately).
  const flaggedPassive = passiveRows.filter((r) => r.attention);
  const flaggedProbes = probeRows.filter((r) => r.attention);
  const netflowOnlyPassive =
    allTcpEvents.length === 0 && allNetflowEvents.length > 0;
  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (sourceMode === "synthetic_probe") {
    if (flaggedProbes.length > 0) {
      const lead = flaggedProbes[0];
      verdict = `${flaggedProbes.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe needs" : "probes need"} attention: ${lead.reasons[0] ?? "exception"} on ${lead.client} → ${lead.server}.`;
      verdictStatus = "attention";
    } else if (probeRows.every((r) => r.status === "not_covered")) {
      verdict = `${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} returned without probe status or cert expiry coverage.`;
      verdictStatus = "not_covered";
    } else {
      verdict = `${probeRows.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} within latency and cert bounds.`;
      verdictStatus = "ok";
    }
  } else if (sourceMode === "netflow_only") {
    verdict = `NetFlow fallback only (${capped ? "≥ " : ""}${passiveRows.length} ${passiveRows.length === 1 ? "pair" : "pairs"} observed) — TCP RTT and TLS posture are not covered.`;
    verdictStatus = "not_covered";
  } else if (
    happyEyeballsRequested &&
    !anyIpv6Coverage &&
    probeRows.length === 0 &&
    flaggedPassive.length === 0
  ) {
    verdict =
      "Happy Eyeballs telemetry (ip_version / ipv6 / aaaa_attempt) is not covered in observed stream:tcp pairs.";
    verdictStatus = "not_covered";
  } else if (flaggedPassive.length > 0 || flaggedProbes.length > 0) {
    const leadPassive = flaggedPassive[0];
    const leadProbe = flaggedProbes[0];
    const passiveLeadSummary = leadPassive
      ? leadPassive.serverRttP95Ms !== undefined &&
        leadPassive.serverRttP95Ms >= thresholds.rttWarnMs
        ? `high RTT (${formatDurationMs(leadPassive.serverRttP95Ms)})`
        : leadPassive.retransmitPct !== undefined &&
            leadPassive.retransmitPct >= thresholds.retransmitWarnPct
          ? `${leadPassive.retransmitPct.toFixed(1)}% retransmits`
          : leadPassive.resets > 0
            ? `${leadPassive.resets} TCP ${leadPassive.resets === 1 ? "reset" : "resets"}`
            : (leadPassive.reasons[0] ?? "exception")
      : undefined;

    if (probeRows.length === 0 && leadPassive) {
      const tlsIssues = passiveRows.filter(
        (r) => r.tlsStatus === "attention",
      ).length;
      const extras: string[] = [
        `${passiveLeadSummary} on ${leadPassive.client} → ${leadPassive.server}`,
      ];
      if (tlsIssues > 0) {
        extras.push(`${tlsIssues} TLS ${tlsIssues === 1 ? "issue" : "issues"}`);
      }
      verdict = `${flaggedPassive.length} of ${passiveRows.length} ${passiveRows.length === 1 ? "pair needs" : "pairs need"} attention: ${extras.join("; ")}.`;
    } else if (leadPassive && leadProbe) {
      verdict = `${flaggedPassive.length} of ${passiveRows.length} wire ${passiveRows.length === 1 ? "pair" : "pairs"} and ${flaggedProbes.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} need attention: ${passiveLeadSummary} on ${leadPassive.client} → ${leadPassive.server}.`;
    } else if (leadPassive) {
      verdict = `${flaggedPassive.length} of ${passiveRows.length} wire ${passiveRows.length === 1 ? "pair needs" : "pairs need"} attention (${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} OK): ${passiveLeadSummary} on ${leadPassive.client} → ${leadPassive.server}.`;
    } else {
      verdict = `${flaggedProbes.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe needs" : "probes need"} attention${netflowOnlyPassive ? " (NetFlow fallback only for wire pairs)" : ` (${passiveRows.length} wire ${passiveRows.length === 1 ? "pair" : "pairs"} OK)`}: ${leadProbe!.reasons[0] ?? "exception"} on ${leadProbe!.client} → ${leadProbe!.server}.`;
    }
    verdictStatus = "attention";
  } else if (probeRows.length > 0) {
    verdict = netflowOnlyPassive
      ? `${probeRows.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} OK; NetFlow fallback only for ${passiveRows.length} wire ${passiveRows.length === 1 ? "pair" : "pairs"}.`
      : `${passiveRows.length} of ${passiveRows.length} wire ${passiveRows.length === 1 ? "pair" : "pairs"} and ${probeRows.length} of ${probeRows.length} synthetic ${probeRows.length === 1 ? "probe" : "probes"} within bounds.`;
    verdictStatus = "ok";
  } else {
    verdict = `${passiveRows.length} of ${passiveRows.length} ${passiveRows.length === 1 ? "pair" : "pairs"} within RTT, retransmit, and TLS bounds.`;
    verdictStatus = "ok";
  }
  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const anySourceFailed = anyBlocked || anyUnavailable;
  const coverageStatus: ProtocolStatus =
    sourceMode === "netflow_only" || verdictStatus === "not_covered"
      ? "not_covered"
      : anySourceFailed
        ? "attention"
        : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    sourceMode === "netflow_only"
      ? "NetFlow only"
      : verdictStatus === "not_covered"
        ? "Not covered"
        : sourceMode === "synthetic_probe"
          ? `${activeCount} probe ${activeCount === 1 ? "source" : "sources"}`
          : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason =
    anyBlocked && sourceMode === "netflow_only"
      ? `Primary source blocked (${blockedDetail ?? "access denied"}); showing NetFlow fallback only.`
      : anyBlocked
        ? `One or more sources denied access (${blockedDetail ?? "access denied"}); results are incomplete.`
        : anyUnavailable
          ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); results are incomplete.`
          : "Sample capped at row limit — narrow the UTC window or filter.";

  return {
    verdict,
    verdictStatus,
    coverageStatus,
    coverageLabel,
    kpis,
    rows,
    matrixRows,
    matrixCols,
    matrixCells,
    distribution,
    outcomes,
    capped,
    sourceMode,
    streamReadiness,
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateTcpTlsOptions {
  skipEstimateCheck?: boolean;
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

/**
 * Executes the on-demand TCP/TLS investigation across configured `tcp_tls`
 * profiles:
 * - Passive `stream:tcp` primary (and opt-in `happy_eyeballs`), with
 *   `stream:netflow` fallback only when `stream:tcp` yields zero rows
 * - Opt-in OTel Synthetic Probes (`tcp_check`, `tls_check`) via `metricsRunner.ts`
 * Rechecks the `adm_protocol_profiles` fingerprint to discard stale results.
 */
export async function investigateTcpTls(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateTcpTlsOptions = {},
): Promise<TcpTlsInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "tcp_tls",
    request.scope,
    request.earliest,
    request.latest,
    request.windowMode,
  );
  if (!scoped.length) {
    return {
      verdict: "No active source profile covers this scope.",
      verdictStatus: "not_covered",
      coverageStatus: "not_covered",
      coverageLabel: "Not covered",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      distribution: [],
      outcomes: [],
      capped: false,
      sourceMode: "none",
      bannerState: "unavailable",
      bannerReason: `No tcp_tls profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const tcpProfiles = scoped.filter((p) => {
    const kind = resolveTcpTlsProfileKind(p);
    return kind === "stream_tcp" || kind === "happy_eyeballs";
  });
  const happyEyeballsRequested = scoped.some(
    (p) => resolveTcpTlsProfileKind(p) === "happy_eyeballs",
  );
  const netflowProfiles = scoped.filter(
    (p) => resolveTcpTlsProfileKind(p) === "stream_netflow",
  );
  const tcpCheckProfiles = scoped.filter(
    (p) => resolveTcpTlsProfileKind(p) === "tcp_check",
  );
  const tlsCheckProfiles = scoped.filter(
    (p) => resolveTcpTlsProfileKind(p) === "tls_check",
  );

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: { event: NormalizedTcpTlsEvent; indexName: string }[] = [];
    let capped = false;
    let chosenThresholds = resolveTcpTlsThresholds(
      tcpProfiles[0] ??
        tcpCheckProfiles[0] ??
        tlsCheckProfiles[0] ??
        netflowProfiles[0],
    );

    for (const profile of tcpProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveTcpTlsThresholds(profile);
      chosenThresholds = thresholds;
      const spl = buildTcpTlsSearch({
        index: profile.index,
        sourcetype: "stream:tcp",
        filter: request.filter,
        maxRows: 256,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        signal,
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      for (const row of res.rows) {
        const norm = normalizeTcpTlsRow(
          row,
          "stream:tcp",
          profileRequest.latest,
        );
        if (norm) collected.push({ event: norm, indexName: profile.index });
      }
    }

    // Fallback to stream:netflow only when no stream:tcp events were found, no
    // VNI filter is active (NetFlow records do not carry vxlan_id), and either
    // no endpoint/port filter was applied or primary stream:tcp could not run.
    const hasEndpointFilter = Boolean(
      request.filter?.src ||
      request.filter?.dst ||
      request.filter?.port ||
      request.filter?.device,
    );
    const primarySucceeded = outcomes.some(
      (o) =>
        tcpProfiles.some((tp) => tp.id === o.profile) &&
        (o.state === "complete" || o.state === "partial"),
    );
    const allowNetflowFallback =
      !tcpProfiles.length || !hasEndpointFilter || !primarySucceeded;
    const passiveTcpCount = collected.filter(
      (c) => c.event.sourceType === "stream:tcp",
    ).length;
    if (
      passiveTcpCount === 0 &&
      netflowProfiles.length > 0 &&
      !request.filter?.vni &&
      allowNetflowFallback
    ) {
      for (const profile of netflowProfiles) {
        const profileRequest = { ...request, ...profile.selectionWindow };
        signal.throwIfAborted();
        if (!tcpProfiles.length) {
          chosenThresholds = resolveTcpTlsThresholds(profile);
        }
        const spl = buildTcpTlsSearch({
          index: profile.index,
          sourcetype: "stream:netflow",
          filter: request.filter,
          maxRows: 256,
        });
        const res = await runBoundedProtocolSearch(client, {
          lens: "tcp_tls",
          profile,
          spl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          signal,
        });
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeTcpTlsRow(
            row,
            "stream:netflow",
            profileRequest.latest,
          );
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    // Opt-in OTel Synthetic Probes (never auto-run on tap profiles).
    if (!request.filter?.vni) {
      for (const profile of tcpCheckProfiles) {
        const profileRequest = { ...request, ...profile.selectionWindow };
        signal.throwIfAborted();
        if (!tcpProfiles.length) {
          chosenThresholds = resolveTcpTlsThresholds(profile);
        }
        const summaryOpts = buildTcpTlsMetricsSummaryOptions({
          profile,
          sourceKind: "tcp_check",
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          filter: request.filter,
          maxRows: 256,
        });
        const res = await runBoundedMetricsSummary(client, {
          ...summaryOpts,
          signal,
          keySuffix: "tcp_check",
        });
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeTcpCheckRow(row);
          if (
            norm &&
            matchesFlowEndpoints(request.filter, norm.client, norm.server, [
              norm.destPort,
            ])
          ) {
            collected.push({ event: norm, indexName: profile.index });
          }
        }
      }

      for (const profile of tlsCheckProfiles) {
        const profileRequest = { ...request, ...profile.selectionWindow };
        signal.throwIfAborted();
        if (!tcpProfiles.length && !tcpCheckProfiles.length) {
          chosenThresholds = resolveTcpTlsThresholds(profile);
        }
        const summaryOpts = buildTcpTlsMetricsSummaryOptions({
          profile,
          sourceKind: "tls_check",
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          filter: request.filter,
          maxRows: 256,
        });
        const res = await runBoundedMetricsSummary(client, {
          ...summaryOpts,
          signal,
          keySuffix: "tls_check",
        });
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeTlsCheckRow(row);
          if (
            norm &&
            matchesFlowEndpoints(request.filter, norm.client, norm.server, [
              norm.destPort,
            ])
          ) {
            collected.push({ event: norm, indexName: profile.index });
          }
        }
      }
    }

    // Check Stream Estimate mode ONLY when stream:tcp returned 0 rows and
    // an explicit investigation was requested.
    let streamReadiness: StreamReadinessEntry | undefined;
    const tcpCompletedEmpty =
      tcpProfiles.length > 0 &&
      collected.every((c) => c.event.sourceType !== "stream:tcp") &&
      outcomes.some(
        (o) =>
          tcpProfiles.some((tp) => tp.id === o.profile) &&
          o.state === "complete",
      );
    if (tcpCompletedEmpty && !options.skipEstimateCheck) {
      const entries = await checkStreamEstimateMode(client, ["tcp"], signal, {
        earliest: request.earliest,
        latest: request.latest,
      });
      streamReadiness = entries[0];
      if (streamReadiness?.state === "estimate_only") {
        outcomes.push({
          source: "protocol_stream_readiness",
          state: "estimate_only",
          detail: streamReadiness.detail,
        });
      }
    }

    return buildTcpTlsAnalysis({
      events: collected,
      thresholds: chosenThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      streamReadiness,
      happyEyeballsRequested,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    tcp_tls: validateTcpTlsExtra,
  };

  try {
    return await withProtocolConfigRecheck(
      configuration.fingerprint,
      validators,
      runProfiles,
      signal,
    );
  } catch (error) {
    if (error instanceof ProtocolConfigurationChangedError) {
      return {
        verdict: error.message,
        verdictStatus: "attention",
        coverageStatus: "unknown",
        coverageLabel: "Stale config",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        outcomes: [],
        capped: false,
        sourceMode: "none",
        bannerState: "stale_config",
        bannerReason: error.message,
        checkedAt: Math.floor(Date.now() / 1000),
      };
    }
    throw error;
  }
}

/**
 * Hub "Check all" summary runner for `tcp_tls`.
 */
export async function summarizeTcpTls(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateTcpTlsOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateTcpTls(
    client,
    request,
    configuration,
    signal,
    options,
  );
  const degraded =
    result.capped ||
    result.outcomes.some(
      (o) =>
        o.state === "blocked" ||
        o.state === "unavailable" ||
        o.state === "partial",
    );
  const status: ProtocolStatus =
    degraded && result.verdictStatus === "ok"
      ? "attention"
      : degraded && result.verdictStatus === "none_observed"
        ? "unknown"
        : result.verdictStatus;
  return {
    lens: "tcp_tls",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
