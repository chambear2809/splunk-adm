import {
  EVIDENCE_LIMITS,
  normalizeIp,
  validateSelection,
  type EvidenceSelection,
} from "../../data/evidence";
import type { SupplementalSourceConfiguration } from "../../data/evidenceConfig";
import type { Row } from "../../rows";
import {
  assertActiveSource,
  baseSearch,
  cidrPredicate,
  first,
  indexSelector,
  lateWindow,
  matchedFields,
  recordOrigin,
  slashNaiveSeconds,
  supplementalTail,
  verifiedAuthorities,
  type SourceIdentity,
} from "../shared";
import {
  MULTI_VENDOR_COLUMNS,
  MULTI_VENDOR_LATE_LOG_SECONDS,
  MULTI_VENDOR_MAX_SESSION_SECONDS,
  type MultiVendorColumn,
} from "./contracts";
import {
  normalizeEndpoint,
  normalizeProtocol,
  rowInteger,
  rowText,
} from "./normalize";
import type {
  MultiVendorPolicyDecision,
  MultiVendorTrafficObservation,
} from "./types";

const INPUT_LIMIT = EVIDENCE_LIMITS.input;
const MAX_ZONE_OFFSET = 14 * 3600;

const ADDRESS_COLUMNS: readonly MultiVendorColumn[] = [
  "fw_src_ip",
  "fw_dest_ip",
  "fw_nat_src_ip",
  "fw_nat_dest_ip",
];

/**
 * PAN-OS Splunk_TA_paloalto v4.0 (Splunkbase 7523, UNQUALIFIED / pending
 * download) compatibility identity alongside legacy 2757 `pan_traffic`.
 */
export const PAN_V4_IDENTITY: SourceIdentity = {
  source: "pan_traffic",
  label: "Palo Alto Networks traffic (TA 7523 v4.0 compat)",
  observerKind: "pan_firewall",
  sourcetypes: ["pan:traffic"],
};

export const PAN_V4_TRAFFIC_FIELDS: Readonly<
  Partial<Record<MultiVendorColumn, readonly string[]>>
> = {
  fw_type: ["type"],
  fw_subtype: ["log_subtype", "subtype"],
  fw_log_time: ["generated_time"],
  fw_session_start: ["start_time"],
  fw_duration: ["duration"],
  fw_serial: ["serial_number"],
  fw_device_name: ["dvc", "dvc_name"],
  fw_virtual_system: ["vsys"],
  fw_session_id: ["session_id"],
  fw_rule: ["rule"],
  fw_application: ["app"],
  fw_src_ip: ["src_ip", "src"],
  fw_src_port: ["src_port"],
  fw_dest_ip: ["dest_ip", "dest"],
  fw_dest_port: ["dest_port"],
  fw_nat_src_ip: ["src_translated_ip"],
  fw_nat_src_port: ["src_translated_port"],
  fw_nat_dest_ip: ["dest_translated_ip"],
  fw_nat_dest_port: ["dest_translated_port"],
  fw_protocol: ["transport", "protocol"],
  fw_action: ["vendor_action", "action"],
  fw_session_end_reason: ["session_end_reason"],
  fw_session_flags: ["session_flags"],
  fw_ingress_interface: ["src_interface"],
  fw_egress_interface: ["dest_interface"],
  fw_src_zone: ["src_zone"],
  fw_dest_zone: ["dest_zone"],
  fw_repeat_count: ["repeat_count"],
  fw_bytes: ["bytes"],
  fw_bytes_sent: ["bytes_out"],
  fw_bytes_received: ["bytes_in"],
  fw_packets: ["packets"],
  fw_packets_sent: ["packets_out"],
  fw_packets_received: ["packets_in"],
};

const PAN_V4_ACTIONS: Readonly<
  Record<string, readonly [MultiVendorPolicyDecision, string]>
> = {
  allow: ["allow", "Allowed by PAN-OS security policy."],
  allowed: ["allow", "Allowed by PAN-OS security policy (CIM)."],
  deny: ["deny", "Denied by PAN-OS security policy."],
  drop: ["deny", "Dropped silently by PAN-OS firewall."],
  dropped: ["deny", "Dropped by PAN-OS firewall (CIM)."],
  blocked: ["deny", "Blocked by PAN-OS security policy (CIM)."],
  "reset-both": [
    "deny",
    "Terminated by PAN-OS firewall with a TCP reset to both sides.",
  ],
  "reset-client": [
    "deny",
    "Terminated by PAN-OS firewall with a TCP reset to the client.",
  ],
  "reset-server": [
    "deny",
    "Terminated by PAN-OS firewall with a TCP reset to the server.",
  ],
};

const PAN_SUBTYPES = new Set(["start", "end", "drop", "deny", "traffic"]);

function coalesceRowField(
  row: Row,
  column: MultiVendorColumn,
  candidates: readonly string[],
): Row[string] | undefined {
  if (row[column] !== undefined && row[column] !== null && row[column] !== "")
    return row[column];
  for (const name of candidates) {
    const val = row[name];
    if (val !== undefined && val !== null && val !== "") return val;
  }
  return undefined;
}

/**
 * Map a PAN-OS 7523 v4.0 CIM row (or pre-projected `fw_*` row) onto the exact
 * `fw_*` projected columns used by `pan_traffic`. Never reads `_raw` or
 * user-identity fields (`src_user`, `dest_user`).
 */
export function projectPanV4ToFirewallColumns(row: Row): Row {
  const projected: Row = {};
  for (const column of MULTI_VENDOR_COLUMNS) {
    const candidates = PAN_V4_TRAFFIC_FIELDS[column];
    if (!candidates) continue;
    const value = coalesceRowField(row, column, candidates);
    if (value !== undefined) projected[column] = value;
  }
  for (const meta of [
    "host",
    "index",
    "sourcetype",
    "event_fingerprint",
    "event_time_epoch",
    "_time",
    "_indextime",
    "oversized",
    "fw_parse_ok",
    "kind",
  ] as const) {
    if (row[meta] !== undefined) projected[meta] = row[meta];
  }
  if (projected.fw_parse_ok === undefined) {
    const ok =
      projected.fw_src_ip !== undefined &&
      projected.fw_dest_ip !== undefined &&
      projected.fw_protocol !== undefined &&
      projected.fw_action !== undefined;
    projected.fw_parse_ok = ok ? "1" : "0";
  }
  return projected;
}

export function buildPanV4CompatSearch(
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
): string {
  const selection = validateSelection(input);
  indexSelector(config.indexes, true);
  const authorities = assertActiveSource(PAN_V4_IDENTITY, config, selection);
  const evalParts: string[] = [];
  const columns: string[] = [];
  for (const column of MULTI_VENDOR_COLUMNS) {
    const candidates = PAN_V4_TRAFFIC_FIELDS[column];
    if (!candidates) continue;
    columns.push(column);
    evalParts.push(
      candidates.length === 1
        ? `${column}=${candidates[0]}`
        : `${column}=coalesce(${candidates.join(",")})`,
    );
  }
  return [
    baseSearch(PAN_V4_IDENTITY, config, authorities),
    "| eval " + evalParts.join(", "),
    "| eval fw_parse_ok=if(isnotnull(fw_src_ip) AND isnotnull(fw_dest_ip) AND isnotnull(fw_protocol) AND isnotnull(fw_action),1,0)",
    "| where fw_parse_ok=0 OR (" +
      cidrPredicate(selection.addresses, ADDRESS_COLUMNS) +
      ")",
    ...supplementalTail([...columns, "fw_parse_ok"]),
  ].join("\n");
}

function panV4Times(
  row: Row,
  rowTime: number,
  duration?: number,
): {
  eventTime: number;
  interval: { start: number; end: number };
  intervalBasis: MultiVendorTrafficObservation["intervalBasis"];
  inferredZoneOffsetSeconds?: number;
} {
  const logTimeText = rowText(row, "fw_log_time");
  if (logTimeText !== undefined) {
    const generated = slashNaiveSeconds(logTimeText);
    const offset = Math.round(rowTime) - generated;
    if (
      !Number.isInteger(rowTime) ||
      Math.abs(offset) > MAX_ZONE_OFFSET ||
      offset % 900 !== 0
    )
      throw new Error("Splunk event time does not derive from Generated Time.");
    const startText = rowText(row, "fw_session_start");
    if (startText !== undefined && duration !== undefined) {
      const start = slashNaiveSeconds(startText) + offset;
      if (start > rowTime || start + duration > rowTime + 1)
        throw new Error("PAN-OS session interval is inconsistent.");
      return {
        eventTime: rowTime,
        interval: { start, end: start + duration },
        intervalBasis: "reported_session_start_and_elapsed",
        inferredZoneOffsetSeconds: offset,
      };
    }
    return {
      eventTime: rowTime,
      interval:
        duration === undefined
          ? { start: rowTime, end: rowTime }
          : { start: rowTime - duration, end: rowTime },
      intervalBasis:
        duration === undefined ? "log_time_only" : "log_time_minus_duration",
      inferredZoneOffsetSeconds: offset,
    };
  }
  return {
    eventTime: rowTime,
    interval:
      duration === undefined
        ? { start: rowTime, end: rowTime }
        : { start: rowTime - duration, end: rowTime },
    intervalBasis:
      duration === undefined ? "log_time_only" : "log_time_minus_duration",
  };
}

/**
 * Normalize one PAN-OS 7523 v4.0 row (either raw v4 CIM aliases or projected
 * `fw_*` columns). Fails closed on inactive/unqualified configuration, bad
 * origin, unsupported action/type, time skew, or out-of-window timestamps.
 */
export function normalizePanV4TrafficRow(
  rawRow: Row,
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): MultiVendorTrafficObservation {
  const selection = validateSelection(input);
  if (config.source !== "pan_traffic" || config.schemaQualified !== true)
    throw new Error(
      "PAN-OS v4.0 compatibility helper requires active schema-qualified pan_traffic config.",
    );
  indexSelector(config.indexes, true);
  const authorities = verifiedAuthorities(
    PAN_V4_IDENTITY,
    config,
    selection.scope,
  );
  const row = projectPanV4ToFirewallColumns(rawRow);
  if (Number(row.fw_parse_ok) !== 1)
    throw new Error("Unparsed PAN-OS v4.0 traffic row.");
  const origin = recordOrigin(PAN_V4_IDENTITY, config, authorities, row);
  const logType = rowText(row, "fw_type");
  if (logType !== undefined && logType.toUpperCase() !== "TRAFFIC")
    throw new Error("Unsupported PAN-OS log type.");
  const logSubtype = rowText(row, "fw_subtype");
  if (logSubtype !== undefined && !PAN_SUBTYPES.has(logSubtype.toLowerCase()))
    throw new Error("Unsupported PAN-OS log subtype.");

  const vendorAction = rowText(row, "fw_action") ?? "";
  const actionKey = vendorAction.toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(PAN_V4_ACTIONS, actionKey))
    throw new Error("Unsupported PAN-OS v4.0 action.");
  const mapped = PAN_V4_ACTIONS[actionKey];
  const duration = rowInteger(
    row,
    "fw_duration",
    MULTI_VENDOR_MAX_SESSION_SECONDS,
  );
  const times = panV4Times(row, origin.rowTime, duration);
  const dispatch = lateWindow(selection, MULTI_VENDOR_LATE_LOG_SECONDS);
  if (
    times.eventTime < dispatch.start ||
    times.eventTime >= dispatch.end ||
    times.interval.start >= selection.window.end ||
    times.interval.end < selection.window.start
  )
    throw new Error("PAN-OS v4.0 session is outside the selection.");

  const original = {
    source: normalizeEndpoint(row, "fw_src_ip", "fw_src_port", true)!,
    destination: normalizeEndpoint(row, "fw_dest_ip", "fw_dest_port", true)!,
  };
  const translatedSource = normalizeEndpoint(
    row,
    "fw_nat_src_ip",
    "fw_nat_src_port",
    false,
  );
  const translatedDestination = normalizeEndpoint(
    row,
    "fw_nat_dest_ip",
    "fw_nat_dest_port",
    false,
  );
  const flags = rowText(row, "fw_session_flags");
  if (flags !== undefined && !/^0x[0-9a-fA-F]{1,8}$/.test(flags))
    throw new Error("Invalid PAN-OS session flags.");
  const natFlag =
    flags === undefined
      ? undefined
      : Math.floor(parseInt(flags, 16) / 2 ** 22) % 2 === 1;

  const selected = new Set(selection.addresses.map(normalizeIp));
  const matchedAddressFields = matchedFields(selected, [
    ["original_source", original.source],
    ["original_destination", original.destination],
    ["translated_source", translatedSource],
    ["translated_destination", translatedDestination],
  ] as const);
  if (!matchedAddressFields.length)
    throw new Error("Record does not match a selected address.");

  const repeatCount = rowInteger(row, "fw_repeat_count", 1_000_000);
  const big = Number.MAX_SAFE_INTEGER;
  const counters = {
    bytes: rowInteger(row, "fw_bytes", big),
    bytesSent: rowInteger(row, "fw_bytes_sent", big),
    bytesReceived: rowInteger(row, "fw_bytes_received", big),
    packets: rowInteger(row, "fw_packets", big),
    packetsSent: rowInteger(row, "fw_packets_sent", big),
    packetsReceived: rowInteger(row, "fw_packets_received", big),
  };
  const limitations = [
    "pan_ta_7523_v4_compat_unqualified",
    "policy_decision_is_this_observer_only",
    "nat_fields_are_translation_evidence_not_identity",
    "per_record_counters_not_aggregated",
    "host_mapping_does_not_prove_device_identity",
  ];
  if (times.inferredZoneOffsetSeconds !== undefined)
    limitations.push("pan_generated_time_zone_inferred_from_splunk");
  if (repeatCount !== undefined && repeatCount > 1)
    limitations.push("repeat_count_summarizes_multiple_sessions");
  if (matchedAddressFields.some((field) => field.startsWith("translated")))
    limitations.push("selected_address_matched_translated_field");

  const translated =
    translatedSource || translatedDestination || natFlag !== undefined
      ? {
          ...(translatedSource ? { source: translatedSource } : {}),
          ...(translatedDestination
            ? { destination: translatedDestination }
            : {}),
          ...(natFlag !== undefined ? { natFlag } : {}),
        }
      : undefined;

  return {
    schemaVersion: 1,
    source: "pan_traffic",
    compatProfile: "pan_traffic_v4",
    sourcetype: origin.sourcetype,
    authority: origin.authority,
    observerKind: "pan_firewall",
    scope: origin.scope,
    device: {
      ...(rowText(row, "fw_serial")
        ? { serial: rowText(row, "fw_serial") }
        : {}),
      ...(rowText(row, "fw_device_name")
        ? { name: rowText(row, "fw_device_name") }
        : {}),
      ...(rowText(row, "fw_virtual_system")
        ? { virtualSystem: rowText(row, "fw_virtual_system") }
        : {}),
    },
    logType: logType ?? "TRAFFIC",
    logSubtype: logSubtype ?? "traffic",
    ...(rowText(row, "fw_session_id")
      ? { sessionId: rowText(row, "fw_session_id") }
      : {}),
    ...(rowText(row, "fw_rule") ? { rule: rowText(row, "fw_rule") } : {}),
    ...(rowText(row, "fw_application")
      ? { application: rowText(row, "fw_application") }
      : {}),
    protocol: normalizeProtocol(rowText(row, "fw_protocol")!),
    original,
    ...(translated ? { translated } : {}),
    interfaces: {
      ...(rowText(row, "fw_ingress_interface")
        ? { ingress: rowText(row, "fw_ingress_interface") }
        : {}),
      ...(rowText(row, "fw_egress_interface")
        ? { egress: rowText(row, "fw_egress_interface") }
        : {}),
      ...(rowText(row, "fw_src_zone")
        ? { sourceZone: rowText(row, "fw_src_zone") }
        : {}),
      ...(rowText(row, "fw_dest_zone")
        ? { destinationZone: rowText(row, "fw_dest_zone") }
        : {}),
    },
    vendorAction,
    policyDecision: mapped[0],
    actionMeaning: mapped[1],
    ...(rowText(row, "fw_session_end_reason")
      ? { sessionEndReason: rowText(row, "fw_session_end_reason") }
      : {}),
    counters: Object.fromEntries(
      Object.entries(counters).filter(([, value]) => value !== undefined),
    ),
    ...(repeatCount !== undefined ? { repeatCount } : {}),
    interval: times.interval,
    intervalBasis: times.intervalBasis,
    eventTime: times.eventTime,
    rowTime: origin.rowTime,
    indexedTime: origin.indexedTime,
    ...(times.inferredZoneOffsetSeconds !== undefined
      ? { inferredZoneOffsetSeconds: times.inferredZoneOffsetSeconds }
      : {}),
    index: origin.index,
    eventFingerprint: origin.eventFingerprint,
    matchedAddressFields,
    attribution: "context_only",
    attributionReason:
      "Address match at one host-mapped PAN-OS v4.0 observer; context only, no dependency edges.",
    limitations,
  };
}

export function normalizePanV4TrafficEvidence(
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): { records: MultiVendorTrafficObservation[]; rejected: number } {
  validateSelection(input);
  if (rows.length > INPUT_LIMIT + 1)
    throw new Error("PAN-OS v4.0 row input exceeds limit.");
  const records: MultiVendorTrafficObservation[] = [];
  let rejected = 0;
  for (const row of rows) {
    try {
      records.push(normalizePanV4TrafficRow(row, input, config));
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}

/**
 * Fortinet FortiGate Add-on (Splunkbase 2846 v1.6.10, UNQUALIFIED / pending
 * download) compatibility identity accepting both `fortigate_traffic` (1.6+)
 * and legacy `fgt_traffic` (1.5.x).
 */
export const FORTIGATE_V16_SOURCETYPES = [
  "fortigate_traffic",
  "fgt_traffic",
] as const;

export const FORTIGATE_V16_IDENTITY: SourceIdentity = {
  source: "fortigate_traffic",
  label: "FortiGate traffic (TA 2846 v1.6.10 compat)",
  observerKind: "fortigate_firewall",
  sourcetypes: FORTIGATE_V16_SOURCETYPES,
};

export const FORTIGATE_V16_TRAFFIC_FIELDS: Readonly<
  Partial<Record<MultiVendorColumn, readonly string[]>>
> = {
  fw_type: ["type"],
  fw_subtype: ["subtype"],
  fw_log_time: ["eventtime"],
  fw_duration: ["duration"],
  fw_serial: ["devid"],
  fw_device_name: ["dvc", "devname"],
  fw_virtual_system: ["vd"],
  fw_session_id: ["session_id", "sessionid"],
  fw_rule: ["rule", "policyid"],
  fw_application: ["app", "service"],
  fw_src_ip: ["src_ip", "src", "srcip"],
  fw_src_port: ["src_port", "srcport"],
  fw_dest_ip: ["dest_ip", "dest", "dstip"],
  fw_dest_port: ["dest_port", "dstport"],
  fw_nat_disposition: ["trandisp"],
  fw_nat_src_ip: ["src_translated_ip", "transip"],
  fw_nat_src_port: ["src_translated_port"],
  fw_nat_dest_ip: ["dest_translated_ip", "tranip"],
  fw_nat_dest_port: ["dest_translated_port", "tranport"],
  fw_protocol: ["protocol", "proto"],
  fw_action: ["vendor_action", "action"],
  fw_ingress_interface: ["src_interface", "srcintf"],
  fw_egress_interface: ["dest_interface", "dstintf"],
  fw_bytes: ["bytes"],
  fw_bytes_sent: ["bytes_out", "sentbyte"],
  fw_bytes_received: ["bytes_in", "rcvdbyte"],
  fw_packets: ["packets"],
  fw_packets_sent: ["packets_out", "sentpkt"],
  fw_packets_received: ["packets_in", "rcvdpkt"],
};

const FORTIGATE_V16_ACTIONS: Readonly<
  Record<string, readonly [MultiVendorPolicyDecision, string]>
> = {
  accept: ["allow", "Allowed forward session."],
  allowed: ["allow", "Allowed forward session (CIM)."],
  close: ["allow", "Session ended normally."],
  timeout: ["allow", "Allowed session timed out."],
  deny: ["deny", "Session was denied."],
  blocked: ["deny", "Session was blocked (CIM)."],
  dropped: ["deny", "Session was dropped (CIM)."],
  start: [
    "not_reported",
    "Session start log; no policy decision is stated by this value.",
  ],
  "client-rst": [
    "not_reported",
    "Session reset by the client endpoint, not by firewall policy.",
  ],
  "server-rst": [
    "not_reported",
    "Session reset by the server endpoint, not by firewall policy.",
  ],
  "ip-conn": ["not_reported", "Failed connection attempt."],
  dns: ["not_reported", "DNS query returned an error."],
};

const FORTIGATE_SUBTYPES = new Set(["forward", "local"]);

function fortiEventSecondsCompat(value: string): number {
  if (/^\d{10}$/.test(value)) return Number(value);
  if (/^\d{19}$/.test(value))
    return Number(value.slice(0, 10)) + Number(value.slice(10)) / 1e9;
  throw new Error("Unsupported FortiOS eventtime precision.");
}

/**
 * Map a FortiGate 2846 v1.6.10 (`fortigate_traffic`) or 1.5 (`fgt_traffic`)
 * row onto `fw_*` columns. Disambiguates FortiOS raw `transport` (SNAT port)
 * vs CIM `transport` (L4 protocol name).
 */
export function projectFortigateV16ToFirewallColumns(row: Row): Row {
  const projected: Row = {};
  for (const column of MULTI_VENDOR_COLUMNS) {
    const candidates = FORTIGATE_V16_TRAFFIC_FIELDS[column];
    if (!candidates) continue;
    const value = coalesceRowField(row, column, candidates);
    if (value !== undefined) projected[column] = value;
  }
  // Disambiguate FortiOS `transport`: numeric port when transip/src_translated_ip
  // is present, vs CIM L4 protocol string (`tcp`, `udp`, `icmp`, ...).
  const transportVal = first(row, "transport");
  if (transportVal !== undefined) {
    if (
      projected.fw_nat_src_port === undefined &&
      /^\d{1,5}$/.test(transportVal) &&
      projected.fw_nat_src_ip !== undefined
    ) {
      projected.fw_nat_src_port = transportVal;
    } else if (
      projected.fw_protocol === undefined &&
      /^[a-zA-Z][a-zA-Z0-9-]{0,31}$/.test(transportVal)
    ) {
      projected.fw_protocol = transportVal.toLowerCase();
    }
  }
  for (const meta of [
    "host",
    "index",
    "sourcetype",
    "event_fingerprint",
    "event_time_epoch",
    "_time",
    "_indextime",
    "oversized",
    "fw_parse_ok",
    "kind",
  ] as const) {
    if (row[meta] !== undefined) projected[meta] = row[meta];
  }
  if (projected.fw_parse_ok === undefined) {
    const ok =
      projected.fw_src_ip !== undefined &&
      projected.fw_dest_ip !== undefined &&
      projected.fw_protocol !== undefined &&
      projected.fw_action !== undefined;
    projected.fw_parse_ok = ok ? "1" : "0";
  }
  return projected;
}

export function buildFortigateV16CompatSearch(
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
): string {
  const selection = validateSelection(input);
  indexSelector(config.indexes, true);
  const authorities = assertActiveSource(
    FORTIGATE_V16_IDENTITY,
    config,
    selection,
  );
  const evalParts: string[] = [];
  const columns: string[] = [];
  for (const column of MULTI_VENDOR_COLUMNS) {
    const candidates = FORTIGATE_V16_TRAFFIC_FIELDS[column];
    if (!candidates) continue;
    columns.push(column);
    if (column === "fw_nat_src_port") {
      evalParts.push(
        'fw_nat_src_port=coalesce(src_translated_port,if(isnotnull(coalesce(src_translated_ip,transip)) AND match(transport,"^\\d{1,5}$"),transport,null()))',
      );
    } else if (column === "fw_protocol") {
      evalParts.push(
        'fw_protocol=coalesce(protocol,proto,if(match(transport,"^[A-Za-z][A-Za-z0-9-]{0,31}$"),lower(transport),null()))',
      );
    } else {
      evalParts.push(
        candidates.length === 1
          ? `${column}=${candidates[0]}`
          : `${column}=coalesce(${candidates.join(",")})`,
      );
    }
  }
  return [
    baseSearch(FORTIGATE_V16_IDENTITY, config, authorities),
    "| eval " + evalParts.join(", "),
    "| eval fw_parse_ok=if(isnotnull(fw_src_ip) AND isnotnull(fw_dest_ip) AND isnotnull(fw_protocol) AND isnotnull(fw_action),1,0)",
    "| where fw_parse_ok=0 OR (" +
      cidrPredicate(selection.addresses, ADDRESS_COLUMNS) +
      ")",
    ...supplementalTail([...columns, "fw_parse_ok"]),
  ].join("\n");
}

export function normalizeFortigateV16TrafficRow(
  rawRow: Row,
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): MultiVendorTrafficObservation {
  const selection = validateSelection(input);
  if (config.source !== "fortigate_traffic" || config.schemaQualified !== true)
    throw new Error(
      "FortiGate v1.6.10 compatibility helper requires active schema-qualified fortigate_traffic config.",
    );
  indexSelector(config.indexes, true);
  const authorities = verifiedAuthorities(
    FORTIGATE_V16_IDENTITY,
    config,
    selection.scope,
  );
  const row = projectFortigateV16ToFirewallColumns(rawRow);
  if (Number(row.fw_parse_ok) !== 1)
    throw new Error("Unparsed FortiGate v1.6.10 traffic row.");
  const origin = recordOrigin(FORTIGATE_V16_IDENTITY, config, authorities, row);
  const logType = rowText(row, "fw_type");
  if (logType !== undefined && logType.toLowerCase() !== "traffic")
    throw new Error("Unsupported FortiGate log type.");
  const logSubtype = rowText(row, "fw_subtype");
  if (
    logSubtype !== undefined &&
    !FORTIGATE_SUBTYPES.has(logSubtype.toLowerCase())
  )
    throw new Error("Unsupported FortiGate log subtype.");

  const vendorAction = rowText(row, "fw_action") ?? "";
  const actionKey = vendorAction.toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(FORTIGATE_V16_ACTIONS, actionKey))
    throw new Error("Unsupported FortiGate v1.6.10 action.");
  const mapped = FORTIGATE_V16_ACTIONS[actionKey];
  const duration = rowInteger(
    row,
    "fw_duration",
    MULTI_VENDOR_MAX_SESSION_SECONDS,
  );

  const eventTimeText = rowText(row, "fw_log_time");
  let eventTime = origin.rowTime;
  if (eventTimeText !== undefined) {
    eventTime = fortiEventSecondsCompat(eventTimeText);
    if (Math.abs(eventTime - origin.rowTime) > 1)
      throw new Error("Splunk event time does not match FortiOS eventtime.");
  }
  const interval =
    duration === undefined
      ? { start: eventTime, end: eventTime }
      : { start: eventTime - duration, end: eventTime };
  const intervalBasis =
    duration === undefined
      ? ("log_time_only" as const)
      : ("log_time_minus_duration" as const);
  const dispatch = lateWindow(selection, MULTI_VENDOR_LATE_LOG_SECONDS);
  if (
    eventTime < dispatch.start ||
    eventTime >= dispatch.end ||
    interval.start >= selection.window.end ||
    interval.end < selection.window.start
  )
    throw new Error("FortiGate session is outside the selection.");

  const original = {
    source: normalizeEndpoint(row, "fw_src_ip", "fw_src_port", true)!,
    destination: normalizeEndpoint(row, "fw_dest_ip", "fw_dest_port", true)!,
  };
  const translatedSource = normalizeEndpoint(
    row,
    "fw_nat_src_ip",
    "fw_nat_src_port",
    false,
  );
  const translatedDestination = normalizeEndpoint(
    row,
    "fw_nat_dest_ip",
    "fw_nat_dest_port",
    false,
  );
  const disposition = rowText(row, "fw_nat_disposition");
  if (disposition !== undefined && !/^[a-z+-]{1,16}$/.test(disposition))
    throw new Error("Invalid FortiOS NAT disposition.");

  const selected = new Set(selection.addresses.map(normalizeIp));
  const matchedAddressFields = matchedFields(selected, [
    ["original_source", original.source],
    ["original_destination", original.destination],
    ["translated_source", translatedSource],
    ["translated_destination", translatedDestination],
  ] as const);
  if (!matchedAddressFields.length)
    throw new Error("Record does not match a selected address.");

  const big = Number.MAX_SAFE_INTEGER;
  const counters = {
    bytes: rowInteger(row, "fw_bytes", big),
    bytesSent: rowInteger(row, "fw_bytes_sent", big),
    bytesReceived: rowInteger(row, "fw_bytes_received", big),
    packets: rowInteger(row, "fw_packets", big),
    packetsSent: rowInteger(row, "fw_packets_sent", big),
    packetsReceived: rowInteger(row, "fw_packets_received", big),
  };

  const limitations = [
    "fortigate_2846_v1_6_10_compat_unqualified",
    "policy_decision_is_this_observer_only",
    "nat_fields_are_translation_evidence_not_identity",
    "per_record_counters_not_aggregated",
    "host_mapping_does_not_prove_device_identity",
  ];
  if (matchedAddressFields.some((field) => field.startsWith("translated")))
    limitations.push("selected_address_matched_translated_field");
  if (mapped[0] === "not_reported")
    limitations.push("vendor_action_states_no_policy_decision");

  const translated =
    translatedSource || translatedDestination || disposition !== undefined
      ? {
          ...(translatedSource ? { source: translatedSource } : {}),
          ...(translatedDestination
            ? { destination: translatedDestination }
            : {}),
          ...(disposition !== undefined ? { disposition } : {}),
        }
      : undefined;

  return {
    schemaVersion: 1,
    source: "fortigate_traffic",
    compatProfile: "fortigate_traffic_v16",
    sourcetype: origin.sourcetype,
    authority: origin.authority,
    observerKind: "fortigate_firewall",
    scope: origin.scope,
    device: {
      ...(rowText(row, "fw_serial")
        ? { serial: rowText(row, "fw_serial") }
        : {}),
      ...(rowText(row, "fw_device_name")
        ? { name: rowText(row, "fw_device_name") }
        : {}),
      ...(rowText(row, "fw_virtual_system")
        ? { virtualSystem: rowText(row, "fw_virtual_system") }
        : {}),
    },
    logType: logType ?? "traffic",
    logSubtype: logSubtype ?? "forward",
    ...(rowText(row, "fw_session_id")
      ? { sessionId: rowText(row, "fw_session_id") }
      : {}),
    ...(rowText(row, "fw_rule") ? { rule: rowText(row, "fw_rule") } : {}),
    ...(rowText(row, "fw_application")
      ? { application: rowText(row, "fw_application") }
      : {}),
    protocol: normalizeProtocol(rowText(row, "fw_protocol")!),
    original,
    ...(translated ? { translated } : {}),
    interfaces: {
      ...(rowText(row, "fw_ingress_interface")
        ? { ingress: rowText(row, "fw_ingress_interface") }
        : {}),
      ...(rowText(row, "fw_egress_interface")
        ? { egress: rowText(row, "fw_egress_interface") }
        : {}),
    },
    vendorAction,
    policyDecision: mapped[0],
    actionMeaning: mapped[1],
    counters: Object.fromEntries(
      Object.entries(counters).filter(([, value]) => value !== undefined),
    ),
    interval,
    intervalBasis,
    eventTime,
    rowTime: origin.rowTime,
    indexedTime: origin.indexedTime,
    index: origin.index,
    eventFingerprint: origin.eventFingerprint,
    matchedAddressFields,
    attribution: "context_only",
    attributionReason:
      "Address match at one host-mapped FortiGate v1.6.10/1.5 observer; context only, no dependency edges.",
    limitations,
  };
}

export function normalizeFortigateV16TrafficEvidence(
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): { records: MultiVendorTrafficObservation[]; rejected: number } {
  validateSelection(input);
  if (rows.length > INPUT_LIMIT + 1)
    throw new Error("FortiGate v1.6.10 row input exceeds limit.");
  const records: MultiVendorTrafficObservation[] = [];
  let rejected = 0;
  for (const row of rows) {
    try {
      records.push(normalizeFortigateV16TrafficRow(row, input, config));
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}
