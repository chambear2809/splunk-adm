import {
  EVIDENCE_LIMITS,
  fingerprint,
  literal,
  normalizeIp,
  validateSelection,
  type EvidenceSelection,
} from "../../data/evidence";
import {
  evidenceConfigClient,
  type EvidenceConfigClient,
  type SupplementalSourceConfiguration,
} from "../../data/evidenceConfig";
import { optionalJobs } from "../../data/optionalJobs";
import {
  requireNoSearchErrors,
  SearchAccessDeniedError,
  type SearchClient,
} from "../../data/searchClient";
import {
  loadSupplementalEvidence,
  type SupplementalResult,
} from "../../data/supplementalEvidence";
import type { Row } from "../../rows";
import {
  PROTOCOL_NAMES,
  first,
  indexSelector,
  isLowerBound,
  isoSeconds,
  matchedFields,
  parseInteger,
  recordOrigin,
  slashNaiveSeconds,
  verifiedAuthorities,
  type Endpoint,
} from "../shared";
import {
  NAT_SATURATION_CONTRACTS,
  NAT_SATURATION_COVERAGE,
  NAT_SATURATION_EVENT_CONTRACTS,
  NAT_SATURATION_LATE_SECONDS,
  NAT_SATURATION_SOURCES,
  SC4SNMP_SESSION_CONTRACT,
} from "./contracts";
import {
  buildNatMstatsSearch,
  buildNatSaturationSearch,
  natSaturationSearchWindow,
} from "./search";
import type {
  NatAddressField,
  NatGatewayObserverMapping,
  NatSaturationEventContract,
  NatSaturationInvestigation,
  NatSaturationObservation,
  NatSaturationSource,
  NatSaturationSourceSummary,
  NatSaturationStatus,
  NatSignalKind,
} from "./types";

const INPUT_LIMIT = EVIDENCE_LIMITS.input;
const MAX_ZONE_OFFSET = 14 * 3600;

const ASA_NAT_EXHAUSTION_IDS = new Set(["202010", "202011", "305006"]);
const ASA_SESSION_IDS = new Set([
  "201002",
  "201003",
  "201011",
  "201012",
  "321001",
]);

const PAN_NAT_EVENT_IDS = new Set([
  "nat-pool-exhausted",
  "nat-oversubscription",
  "nat-failure",
]);
const PAN_SESSION_EVENT_IDS = new Set([
  "dp-session-table-full",
  "session-table-full",
  "session-table-utilization",
  "dataplane-session-limit",
  "ctd-session-exhausted",
  "resources-unavailable",
]);

function text(row: Row, column: string, max = 255): string | undefined {
  const value = first(row, column, max);
  return value === undefined || value === "-" ? undefined : value;
}

function parseNumeric(
  value: string | undefined,
  max = Number.MAX_SAFE_INTEGER,
): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d+(?:\.\d+)?$/.test(value))
    throw new Error("Invalid NAT saturation numeric value.");
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > max)
    throw new Error("NAT saturation numeric value is out of bounds.");
  return parsed;
}

function parseEventTimestamp(value: string, rowTime: number): number {
  if (/^\d{19}$/.test(value))
    return Number(value.slice(0, 10)) + Number(value.slice(10)) / 1e9;
  if (/^\d{1,12}(?:\.\d{1,9})?$/.test(value)) {
    const parsed = Number(value);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 253402300799)
      throw new Error("NAT saturation epoch timestamp is out of bounds.");
    return parsed;
  }
  if (/^\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}$/.test(value)) {
    const naive = slashNaiveSeconds(value);
    const offset = Math.round(rowTime) - naive;
    if (
      !Number.isInteger(rowTime) ||
      Math.abs(offset) > MAX_ZONE_OFFSET ||
      offset % 900 !== 0
    )
      throw new Error("Splunk _time disagrees with naive vendor timestamp.");
    return rowTime;
  }
  return isoSeconds(value);
}

function optionalEndpoint(value: string | undefined): Endpoint | undefined {
  if (value === undefined) return undefined;
  const ip = normalizeIp(value);
  if (ip === "0.0.0.0" || ip === "::") return undefined;
  return { ip };
}

function normalizeProto(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (/^\d{1,3}$/.test(value)) {
    const n = Number(value);
    if (n > 255) throw new Error("Invalid protocol number.");
    return PROTOCOL_NAMES[n] ?? "ip-" + n;
  }
  const lower = value.toLowerCase();
  if (!/^[a-z0-9-]{1,32}$/.test(lower))
    throw new Error("Invalid protocol value.");
  return lower;
}

function classifyAsaRow(
  msgId: string,
  poolName: string | undefined,
  activeCount: number | undefined,
  limitCount: number | undefined,
  utilizationPct: number | undefined,
  errorCount: number | undefined,
): {
  signalKind: NatSignalKind;
  status: "ok" | "attention";
  metricName: string;
  metricUnit: string;
  honestMeaning: string;
} {
  if (ASA_NAT_EXHAUSTION_IDS.has(msgId)) {
    return {
      signalKind: "nat_port_exhaustion",
      status: "attention",
      metricName: `ASA-${msgId}`,
      metricUnit: errorCount !== undefined ? "Errors" : "Count",
      honestMeaning: `Cisco ASA/FTD ${msgId} reports NAT/PAT pool exhaustion${poolName ? ` on ${poolName}` : ""} on this device only; does not prove drops elsewhere.`,
    };
  }
  if (ASA_SESSION_IDS.has(msgId)) {
    const pctText = utilizationPct !== undefined ? ` (${utilizationPct}%)` : "";
    const ratioText =
      activeCount !== undefined && limitCount !== undefined
        ? ` (${activeCount}/${limitCount})`
        : "";
    return {
      signalKind: "session_table_saturation",
      status: "attention",
      metricName: `ASA-${msgId}`,
      metricUnit: "Connections",
      honestMeaning: `Cisco ASA/FTD ${msgId} reports connection-table saturation${ratioText}${pctText} on this device only.`,
    };
  }
  throw new Error("Unsupported Cisco ASA/FTD NAT/session message ID.");
}

function classifyPanRow(
  sourcetype: string,
  msgId: string,
  poolName: string | undefined,
  activeCount: number | undefined,
  limitCount: number | undefined,
  utilizationPct: number | undefined,
): {
  signalKind: NatSignalKind;
  status: "ok" | "attention";
  metricName: string;
  metricUnit: string;
  honestMeaning: string;
} {
  if (PAN_NAT_EVENT_IDS.has(msgId)) {
    return {
      signalKind: "nat_port_exhaustion",
      status: "attention",
      metricName: msgId,
      metricUnit: "Count",
      honestMeaning: `PAN-OS (${sourcetype}) reported ${msgId}${poolName ? ` (${poolName})` : ""} on this firewall only; does not prove drops elsewhere.`,
    };
  }
  if (PAN_SESSION_EVENT_IDS.has(msgId)) {
    const attention =
      msgId !== "session-table-utilization" ||
      utilizationPct === undefined ||
      utilizationPct >= 80;
    const detail =
      utilizationPct !== undefined
        ? `${utilizationPct}%`
        : activeCount !== undefined && limitCount !== undefined
          ? `${activeCount}/${limitCount}`
          : msgId;
    return {
      signalKind: "session_table_saturation",
      status: attention ? "attention" : "ok",
      metricName: msgId,
      metricUnit: utilizationPct !== undefined ? "Percent" : "Connections",
      honestMeaning: `PAN-OS (${sourcetype}) session-table telemetry (${detail}) on this firewall only.`,
    };
  }
  throw new Error("Unsupported PAN-OS NAT/session eventid.");
}

function classifyFortigateRow(
  msgId: string,
  logdesc: string | undefined,
  poolName: string | undefined,
  utilizationPct: number | undefined,
  errorCount: number | undefined,
): {
  signalKind: NatSignalKind;
  status: "ok" | "attention";
  metricName: string;
  metricUnit: string;
  honestMeaning: string;
} {
  const desc = (logdesc ?? "").toLowerCase();
  if (msgId === "0100022801") {
    return {
      signalKind: "conserve_mode",
      status: "ok",
      metricName: `FGT-${msgId}`,
      metricUnit: "State",
      honestMeaning:
        "FortiGate exited memory/session conserve mode on this device.",
    };
  }
  if (msgId === "0100022800" || desc.includes("conserve mode")) {
    return {
      signalKind: "conserve_mode",
      status: "attention",
      metricName: `FGT-${msgId}`,
      metricUnit: utilizationPct !== undefined ? "Percent" : "State",
      honestMeaning:
        "FortiGate entered conserve mode on this device due to resource/session pressure; does not prove drops elsewhere.",
    };
  }
  if (
    msgId === "0100040704" ||
    desc.includes("nat port") ||
    desc.includes("ip pool exhausted")
  ) {
    return {
      signalKind: "nat_port_exhaustion",
      status: "attention",
      metricName: `FGT-${msgId}`,
      metricUnit: errorCount !== undefined ? "Errors" : "Count",
      honestMeaning: `FortiGate ${msgId} reports NAT/IP pool exhaustion${poolName ? ` (${poolName})` : ""} on this device only.`,
    };
  }
  if (
    msgId === "0100022921" ||
    msgId === "0100022922" ||
    desc.includes("session table")
  ) {
    const attention =
      utilizationPct === undefined ||
      utilizationPct >= 80 ||
      (errorCount ?? 0) > 0;
    return {
      signalKind: "session_table_saturation",
      status: attention ? "attention" : "ok",
      metricName: `FGT-${msgId}`,
      metricUnit: utilizationPct !== undefined ? "Percent" : "Connections",
      honestMeaning: `FortiGate ${msgId} session-table saturation signal on this device only.`,
    };
  }
  throw new Error("Unsupported FortiGate NAT/session logid.");
}

function classifyF5Row(
  sourcetype: string,
  msgId: string | undefined,
  poolName: string | undefined,
  utilizationPct: number | undefined,
  errorCount: number | undefined,
): {
  signalKind: NatSignalKind;
  status: "ok" | "attention";
  metricName: string;
  metricUnit: string;
  honestMeaning: string;
} {
  if (sourcetype === "f5:bigip:syslog") {
    if (msgId !== "01010029")
      throw new Error("Unsupported F5 syslog NAT code.");
    return {
      signalKind: "nat_port_exhaustion",
      status: "attention",
      metricName: "01010029",
      metricUnit: "Count",
      honestMeaning: `F5 BIG-IP syslog 01010029 reports SNAT/ephemeral port exhaustion${poolName ? ` on pool ${poolName}` : ""} on this ADC only.`,
    };
  }
  const attention =
    (errorCount ?? 0) > 0 ||
    (utilizationPct !== undefined && utilizationPct >= 80);
  return {
    signalKind: "nat_port_exhaustion",
    status: attention ? "attention" : "ok",
    metricName: msgId ?? "snat_pool_utilization",
    metricUnit:
      utilizationPct !== undefined
        ? "Percent"
        : (errorCount ?? 0) > 0
          ? "Errors"
          : "Connections",
    honestMeaning: `F5 BIG-IP iControl SNAT pool telemetry${poolName ? ` for ${poolName}` : ""} on this ADC only; never summed across devices.`,
  };
}

function classifyAwsNatGwRow(
  metricName: string,
  metricValue: number,
  metricUnit: string,
  utilizationPct: number | undefined,
  statistic: string | undefined,
): {
  signalKind: NatSignalKind;
  status: "ok" | "attention" | "unknown";
  metricName: string;
  metricUnit: string;
  honestMeaning: string;
  statisticValid: boolean;
} {
  if (metricName === "ErrorPortAllocation") {
    if (statistic !== "Sum" && statistic !== "Maximum") {
      return {
        signalKind: "nat_port_exhaustion",
        status: "unknown",
        metricName,
        metricUnit,
        statisticValid: false,
        honestMeaning: `AWS NAT Gateway ErrorPortAllocation reported unsupported/missing statistic (${statistic ?? "none"}); port allocation errors cannot be verified.`,
      };
    }
    return {
      signalKind: "nat_port_exhaustion",
      status: metricValue > 0 ? "attention" : "ok",
      metricName,
      metricUnit,
      statisticValid: true,
      honestMeaning:
        metricValue > 0
          ? `AWS NAT Gateway ErrorPortAllocation = ${metricValue} ${metricUnit}; ephemeral SNAT port exhaustion occurred on this gateway (overlaps cloudTransit aws_natgw).`
          : `AWS NAT Gateway ErrorPortAllocation = 0 ${metricUnit} on this gateway for this interval (overlaps cloudTransit aws_natgw).`,
    };
  }
  if (metricName === "ActiveConnectionCount") {
    if (statistic !== "Maximum" && statistic !== "Average") {
      return {
        signalKind: "session_table_saturation",
        status: "unknown",
        metricName,
        metricUnit,
        statisticValid: false,
        honestMeaning: `AWS NAT Gateway ActiveConnectionCount reported unsupported/missing statistic (${statistic ?? "none"}); connection count cannot be verified.`,
      };
    }
    const status: "ok" | "attention" | "unknown" =
      utilizationPct === undefined
        ? "unknown"
        : utilizationPct >= 80
          ? "attention"
          : "ok";
    return {
      signalKind: "session_table_saturation",
      status,
      metricName,
      metricUnit,
      statisticValid: true,
      honestMeaning:
        utilizationPct !== undefined
          ? `AWS NAT Gateway ActiveConnectionCount = ${metricValue} (${utilizationPct}% of reported limit); overlaps cloudTransit aws_natgw.`
          : `AWS NAT Gateway ActiveConnectionCount = ${metricValue} ${metricUnit} (CloudWatch provides no NAT gateway connection limit; saturation % unknown; overlaps cloudTransit aws_natgw).`,
    };
  }
  throw new Error("Unsupported AWS NAT Gateway metric.");
}

function buildObserverContext(
  row: Row,
  mapping: NatGatewayObserverMapping,
  isAws: boolean,
): NatSaturationObservation["observerContext"] {
  const entries: NatSaturationObservation["observerContext"] = [];
  const push = (label: string, val: string | undefined) => {
    if (val !== undefined && val !== "") entries.push({ label, value: val });
  };
  const eventAccount = text(row, "nat_account_id", 64);
  const eventRegion = text(row, "nat_region", 64);
  if (isAws) {
    if (
      mapping.account_id &&
      eventAccount &&
      mapping.account_id !== eventAccount
    )
      throw new Error("Event account_id disagrees with observer mapping.");
    push("Account ID", eventAccount ?? mapping.account_id);
  }
  if (mapping.region && eventRegion && mapping.region !== eventRegion)
    throw new Error("Event region disagrees with observer mapping.");
  push("Region", eventRegion ?? mapping.region);
  return entries;
}

/** Fail-closed normalizer over projected `nat_*` columns; `_raw` is never read. */
export function normalizeNatSaturationEventEvidence(
  contract: NatSaturationEventContract,
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): { records: NatSaturationObservation[]; rejected: number } {
  const selection = validateSelection(input);
  if (
    config.source !== "nat_saturation" ||
    config.schemaQualified !== true ||
    rows.length > INPUT_LIMIT + 1
  )
    throw new Error("Invalid NAT saturation normalization input.");
  indexSelector(config.indexes, true);
  const authorities = verifiedAuthorities(contract, config, selection.scope);
  const dispatch = natSaturationSearchWindow(selection);
  const selected = new Set(selection.addresses.map(normalizeIp));
  const records: NatSaturationObservation[] = [];
  let rejected = 0;

  for (const row of rows) {
    try {
      if (Number(row.nat_parse_ok) !== 1 || Number(row.nat_source_match) !== 1)
        throw new Error("Unparsed or mismatched NAT saturation record.");
      const origin = recordOrigin(contract, config, authorities, row);
      const mapping = config.mappings.find(
        (m) =>
          m.observer_kind === contract.observerKind &&
          m.observer === origin.authority,
      ) as NatGatewayObserverMapping | undefined;
      if (!mapping) throw new Error("Missing nat_gateway observer mapping.");

      const timestampText = text(row, "nat_timestamp", 64);
      if (!timestampText) throw new Error("Missing NAT saturation timestamp.");
      const eventTime = parseEventTimestamp(timestampText, origin.rowTime);
      if (
        origin.rowTime < eventTime - 1 ||
        origin.rowTime > eventTime + NAT_SATURATION_LATE_SECONDS
      )
        throw new Error("Splunk _time disagrees with NAT event timestamp.");
      if (
        origin.rowTime < dispatch.start ||
        origin.rowTime >= dispatch.end ||
        eventTime < selection.window.start ||
        eventTime >= selection.window.end
      )
        throw new Error("NAT saturation event is outside the selected window.");

      const subtype = text(row, "nat_subtype", 64)?.toLowerCase();
      const msgId = text(row, "nat_msg_id", 128);
      if (
        contract.natSource === "pan_session" &&
        origin.sourcetype === "pan:system" &&
        subtype === "general"
      )
        throw new Error("PAN-OS general subtype is excluded.");
      if (
        contract.natSource === "fortigate_session" &&
        (subtype === "vpn" || msgId === "0100032001" || msgId === "0101039424")
      )
        throw new Error("FortiGate VPN/admin logid is excluded.");
      if (
        contract.natSource === "f5_snat" &&
        origin.sourcetype === "f5:bigip:syslog" &&
        msgId !== "01010029"
      )
        throw new Error("F5 syslog non-01010029 event is excluded.");

      const poolName = text(row, "nat_pool", 255);
      const device = text(row, "nat_device", 255);
      const virtualContext = text(row, "nat_virtual_context", 128);
      const activeCount = parseInteger(
        text(row, "nat_active_count", 32),
        Number.MAX_SAFE_INTEGER,
      );
      const peakCount = parseInteger(
        text(row, "nat_peak_count", 32),
        Number.MAX_SAFE_INTEGER,
      );
      const limitCount = parseInteger(
        text(row, "nat_limit", 32),
        Number.MAX_SAFE_INTEGER,
      );
      if (limitCount !== undefined && limitCount <= 0)
        throw new Error("NAT limit must be positive.");
      const rawUtil = parseNumeric(text(row, "nat_utilization_pct", 32), 100);
      const utilizationPct =
        rawUtil !== undefined
          ? rawUtil
          : activeCount !== undefined &&
              limitCount !== undefined &&
              limitCount > 0
            ? Math.min(100, Math.round((activeCount / limitCount) * 1000) / 10)
            : undefined;
      const errorCount = parseInteger(
        text(row, "nat_error_count", 32),
        Number.MAX_SAFE_INTEGER,
      );

      // Validate optional IP fields if present; never treat translated IP as identity.
      const srcEp = optionalEndpoint(text(row, "nat_src_ip", 64));
      const destEp = optionalEndpoint(text(row, "nat_dest_ip", 64));
      const xlateEp = optionalEndpoint(text(row, "nat_xlate_ip", 64));
      normalizeProto(text(row, "nat_protocol", 32));
      const matched = matchedFields<NatAddressField>(selected, [
        ["src_ip", srcEp],
        ["dest_ip", destEp],
        ["xlate_ip", xlateEp],
      ]);

      let classified: {
        signalKind: NatSignalKind;
        status: "ok" | "attention" | "unknown";
        metricName: string;
        metricUnit: string;
        honestMeaning: string;
        statisticValid?: boolean;
      };
      let statistic: string | undefined;
      let periodSeconds: number | undefined;
      let effectiveActiveCount = activeCount;
      let effectiveUtilizationPct = utilizationPct;
      let effectiveErrorCount = errorCount;

      if (contract.natSource === "asa_nat") {
        if (!msgId) throw new Error("Missing ASA message ID.");
        classified = classifyAsaRow(
          msgId,
          poolName,
          activeCount,
          limitCount,
          utilizationPct,
          errorCount,
        );
      } else if (contract.natSource === "pan_session") {
        if (!msgId) throw new Error("Missing PAN-OS eventid.");
        classified = classifyPanRow(
          origin.sourcetype,
          msgId,
          poolName,
          activeCount,
          limitCount,
          utilizationPct,
        );
      } else if (contract.natSource === "fortigate_session") {
        if (!msgId) throw new Error("Missing FortiGate logid.");
        classified = classifyFortigateRow(
          msgId,
          text(row, "nat_logdesc", 255),
          poolName,
          utilizationPct,
          errorCount,
        );
      } else if (contract.natSource === "f5_snat") {
        classified = classifyF5Row(
          origin.sourcetype,
          msgId,
          poolName,
          utilizationPct,
          errorCount,
        );
      } else {
        const namespace = text(row, "nat_namespace", 128);
        const metricName = text(row, "nat_metric_name", 128);
        const metricUnit = text(row, "nat_metric_unit", 64);
        if (
          namespace !== "AWS/NATGateway" ||
          !metricName ||
          !metricUnit ||
          !poolName
        )
          throw new Error("Missing AWS NAT Gateway CloudWatch fields.");
        literal(metricUnit, 64);
        const metricValue = parseNumeric(text(row, "nat_metric_value", 64));
        if (metricValue === undefined)
          throw new Error("Missing AWS NAT Gateway metric value.");
        statistic = text(row, "nat_statistic", 32);
        periodSeconds = parseInteger(
          text(row, "nat_period_seconds", 16),
          86400,
        );
        const awsClassified = classifyAwsNatGwRow(
          metricName,
          metricValue,
          metricUnit,
          utilizationPct,
          statistic,
        );
        classified = awsClassified;
        if (!awsClassified.statisticValid) {
          effectiveActiveCount = undefined;
          effectiveUtilizationPct = undefined;
          effectiveErrorCount = undefined;
        }
      }

      const observerContext = buildObserverContext(
        row,
        mapping,
        contract.natSource === "aws_natgw",
      );

      const limitations = [
        "unqualified_source_not_live_verified",
        "single_sensor_saturation_not_summed_across_devices",
        "no_dependency_edges_or_drop_proof_elsewhere",
        "nat_addresses_are_translation_context_not_identity",
      ];
      if (contract.natSource === "aws_natgw")
        limitations.push("overlaps_cloud_transit_aws_natgw_avoid_double_count");

      records.push({
        schemaVersion: 1,
        source: "nat_saturation",
        natSource: contract.natSource,
        vendor: contract.vendor,
        sourcetype: origin.sourcetype,
        authority: origin.authority,
        observerKind: "nat_gateway",
        scope: origin.scope,
        signalKind: classified.signalKind,
        status: classified.status,
        ...(device !== undefined ? { device } : {}),
        ...(virtualContext !== undefined ? { virtualContext } : {}),
        ...(poolName !== undefined ? { poolName } : {}),
        metricName: classified.metricName,
        metricUnit: classified.metricUnit,
        ...(effectiveActiveCount !== undefined
          ? { activeCount: effectiveActiveCount }
          : {}),
        ...(peakCount !== undefined ? { peakCount } : {}),
        ...(limitCount !== undefined ? { limitCount } : {}),
        ...(effectiveUtilizationPct !== undefined
          ? { utilizationPct: effectiveUtilizationPct }
          : {}),
        ...(effectiveErrorCount !== undefined
          ? { errorCount: effectiveErrorCount }
          : {}),
        ...(statistic !== undefined ? { statistic } : {}),
        ...(periodSeconds !== undefined ? { periodSeconds } : {}),
        honestMeaning: classified.honestMeaning,
        ...(matched.length ? { matchedAddressFields: matched } : {}),
        observerContext,
        eventTime,
        rowTime: origin.rowTime,
        indexedTime: origin.indexedTime,
        index: origin.index,
        eventFingerprint: origin.eventFingerprint,
        attribution: "context_only",
        attributionReason:
          "Device-level NAT/session saturation evidence via verified nat_gateway observer; context only, never endpoint identity or drop proof elsewhere.",
        limitations,
      });
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}

/** Fail-closed normalizer over bounded `| mstats` SC4SNMP session-table summary rows. */
export function normalizeSc4snmpSessionEvidence(
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
  options: { metricsIndex?: string; statType?: string } = {},
): { records: NatSaturationObservation[]; rejected: number } {
  const selection = validateSelection(input);
  if (
    config.source !== "nat_saturation" ||
    config.schemaQualified !== true ||
    rows.length > EVIDENCE_LIMITS.records + 1
  )
    throw new Error("Invalid SC4SNMP session normalization input.");
  const targetIndexes = options.metricsIndex
    ? [options.metricsIndex]
    : config.indexes;
  indexSelector(targetIndexes, true);
  const authorities = verifiedAuthorities(
    SC4SNMP_SESSION_CONTRACT,
    config,
    selection.scope,
  );
  const now = Date.now() / 1000;
  const records: NatSaturationObservation[] = [];
  let rejected = 0;

  for (const row of rows.slice(0, EVIDENCE_LIMITS.records)) {
    try {
      const authority = text(row, "host", 255);
      if (!authority || !authorities.includes(authority))
        throw new Error("SC4SNMP host is outside verified nat_gateway scope.");
      const mapping = config.mappings.find(
        (m) => m.observer_kind === "nat_gateway" && m.observer === authority,
      ) as NatGatewayObserverMapping | undefined;
      if (!mapping) throw new Error("Missing nat_gateway observer mapping.");

      const statService = text(row, "cfwConnectionStatService", 64);
      const statType = text(row, "cfwConnectionStatType", 64);
      if (options.statType !== undefined && statType !== options.statType)
        throw new Error(
          "SC4SNMP row does not match requested cfwConnectionStatType.",
        );

      const cfwConnections = parseNumeric(
        text(row, "cfw_connections", 32),
        Number.MAX_SAFE_INTEGER,
      );
      const cfwPeak = parseNumeric(
        text(row, "cfw_connections_peak", 32),
        Number.MAX_SAFE_INTEGER,
      );
      const cpuPct = parseNumeric(text(row, "cpu_pct", 32), 100);
      const storageUsed = parseNumeric(
        text(row, "storage_used", 32),
        Number.MAX_SAFE_INTEGER,
      );
      if (
        cfwConnections === undefined &&
        cfwPeak === undefined &&
        cpuPct === undefined &&
        storageUsed === undefined
      )
        throw new Error("SC4SNMP mstats row contains no recognized metrics.");

      const metricName =
        cfwConnections !== undefined || cfwPeak !== undefined
          ? "sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue"
          : "sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad";
      const metricUnit =
        cfwConnections !== undefined || cfwPeak !== undefined
          ? "Connections"
          : "Percent";
      const status: "ok" | "attention" | "unknown" =
        cpuPct !== undefined && cpuPct >= 90 ? "attention" : "unknown";

      const observerContext: { label: string; value: string }[] = [];
      if (mapping.region)
        observerContext.push({ label: "Region", value: mapping.region });
      if (statService)
        observerContext.push({ label: "Stat Service", value: statService });
      if (statType)
        observerContext.push({ label: "Stat Type", value: statType });

      const hasCfw = cfwConnections !== undefined || cfwPeak !== undefined;
      const splitByDimension = Boolean(statService || statType);
      const statScopeNote = splitByDimension
        ? ` (${[statService ? `service=${statService}` : undefined, statType ? `type=${statType}` : undefined].filter(Boolean).join(", ")})`
        : "";
      const limitations = [
        "unqualified_source_not_live_verified",
        "single_sensor_saturation_not_summed_across_devices",
        "no_session_table_limit_mib_no_fabricated_pct",
        "no_dependency_edges_or_drop_proof_elsewhere",
      ];
      if (hasCfw && !splitByDimension) {
        limitations.push("cfw_connection_stat_not_split_by_service_or_type");
      }

      records.push({
        schemaVersion: 1,
        source: "nat_saturation",
        natSource: "sc4snmp_session",
        vendor: SC4SNMP_SESSION_CONTRACT.vendor,
        sourcetype: "sc4snmp:event",
        authority,
        observerKind: "nat_gateway",
        scope: mapping.scope,
        signalKind: "snmp_session_gauge",
        status,
        device: authority,
        metricName,
        metricUnit,
        ...(cfwConnections !== undefined
          ? { activeCount: cfwConnections }
          : {}),
        ...(cfwPeak !== undefined ? { peakCount: cfwPeak } : {}),
        ...(cpuPct !== undefined ? { cpuPct } : {}),
        ...(storageUsed !== undefined ? { storageUsed } : {}),
        honestMeaning: hasCfw
          ? `SC4SNMP cfwConnectionStatValue${statScopeNote} reports firewall connection counter on this host only; no session-table limit MIB is present to compute saturation % (status unknown unless CPU >= 90%).`
          : `SC4SNMP HOST-RESOURCES-MIB hrProcessorLoad = ${cpuPct}% on this host only; no session-table limit MIB is present (status unknown unless CPU >= 90%).`,
        observerContext,
        eventTime: selection.window.end,
        rowTime: selection.window.end,
        indexedTime: now,
        index: targetIndexes[0],
        attribution: "context_only",
        attributionReason:
          "SC4SNMP metrics summary via verified nat_gateway host; context only, never summed across hosts.",
        limitations,
      });
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}

async function loadSc4snmpSessionEvidence(
  client: SearchClient,
  input: EvidenceSelection,
  signal: AbortSignal,
  configurationClient: EvidenceConfigClient = evidenceConfigClient,
  options: { metricsIndex?: string; statType?: string } = {},
): Promise<SupplementalResult<NatSaturationObservation>> {
  const selection = validateSelection(input);
  const config = await configurationClient.read(
    signal,
    selection.identityAddresses ?? selection.addresses,
    selection.scope,
  );
  if (config.fingerprint !== selection.configurationFingerprint)
    throw new Error("Evidence configuration changed. Refresh the selection.");
  const source = config.supplemental?.find(
    (entry) => entry.source === "nat_saturation",
  );
  if (!source) throw new Error("Optional source configuration is unavailable.");
  const base: SupplementalResult<NatSaturationObservation> = {
    schemaVersion: 1,
    source: "nat_saturation",
    selection,
    capturedAt: Date.now() / 1000,
    inspectedWindow: selection.window,
    configurationFingerprint: config.fingerprint,
    configurationChanged: false,
    state: source.state === "active" ? "unavailable" : source.state,
    schemaQualified: source.schemaQualified,
    inputCount: 0,
    inputCapped: false,
    outputCapped: false,
    rejected: 0,
    oversized: 0,
    records: [],
    coverage: [...NAT_SATURATION_COVERAGE],
  };
  if (source.state !== "active" || source.schemaQualified !== true) return base;
  const metricsIndex = (options.metricsIndex ?? source.metricsIndex)?.trim();
  if (!metricsIndex || metricsIndex === "unconfigured_optional") {
    base.state = "not_selected";
    base.errorCode = "configuration";
    base.error =
      "SC4SNMP session metrics require a configured metricsIndex (e.g. adm_index_netmetrics); skipped so | mstats does not query the nat_saturation event index.";
    base.coverage.push(
      "SC4SNMP | mstats skipped: metricsIndex is absent or unconfigured (adm_index_netmetrics).",
    );
    return base;
  }
  const effectiveOptions = { ...options, metricsIndex };
  let stage: NonNullable<
    SupplementalResult<NatSaturationObservation>["errorCode"]
  > = "configuration";
  try {
    const spl = buildNatMstatsSearch(source, selection, effectiveOptions);
    const key = await fingerprint([
      config.fingerprint,
      "nat_saturation",
      "sc4snmp_session",
      selection,
      spl,
    ]);
    stage = "execution";
    const result = requireNoSearchErrors(
      await optionalJobs.run("nat_saturation", key, client, {
        search: spl,
        earliest: String(Math.trunc(selection.window.start)),
        latest: String(Math.trunc(selection.window.end)),
        maxRows: EVIDENCE_LIMITS.records + 1,
        budget: { serverSeconds: 30, clientMilliseconds: 35000 },
        signal,
      }),
      "SC4SNMP session saturation",
    );
    stage = "completion";
    if (result.warnings.length)
      throw new Error(
        "Splunk warnings prevent SC4SNMP metrics completeness verification.",
      );
    const capped =
      Boolean(result.truncated) || result.rows.length > EVIDENCE_LIMITS.records;
    stage = "normalization";
    const normalized = normalizeSc4snmpSessionEvidence(
      result.rows,
      selection,
      source,
      effectiveOptions,
    );
    base.state = "complete";
    base.inputCount = result.rows.length;
    base.inputCapped = capped;
    base.outputCapped = capped;
    base.rejected = normalized.rejected;
    base.records = normalized.records;
  } catch (error) {
    if (signal.aborted)
      throw new Error("Optional investigation cancelled.", { cause: error });
    base.state = "unavailable";
    base.errorCode =
      error instanceof SearchAccessDeniedError ? "denied" : stage;
    base.error =
      error instanceof SearchAccessDeniedError
        ? "Splunk denied access to this metrics search. Ask an administrator to verify caller permissions."
        : "SC4SNMP session metrics unavailable: configuration, permissions, or execution could not be verified.";
  }
  if (signal.aborted) throw new Error("Optional investigation cancelled.");
  let after;
  try {
    after = await configurationClient.read(
      signal,
      selection.identityAddresses ?? selection.addresses,
      selection.scope,
    );
  } catch {
    // Unreadable config invalidates prior result.
  }
  base.configurationChanged =
    !after || after.fingerprint !== config.fingerprint;
  if (base.configurationChanged) {
    base.schemaQualified = false;
    base.state = "unavailable";
    base.records = [];
    base.errorCode = "configuration";
    base.error = "Optional evidence configuration changed during the search.";
  }
  return base;
}

export function loadNatSaturationEvidence(
  client: SearchClient,
  natSource: NatSaturationSource,
  selection: EvidenceSelection,
  signal: AbortSignal,
  configurationClient: EvidenceConfigClient = evidenceConfigClient,
  options: { metricsIndex?: string } = {},
): Promise<SupplementalResult<NatSaturationObservation>> {
  if (natSource === "sc4snmp_session") {
    return loadSc4snmpSessionEvidence(
      client,
      selection,
      signal,
      configurationClient,
      options,
    );
  }
  const contract = NAT_SATURATION_EVENT_CONTRACTS[natSource];
  return loadSupplementalEvidence(
    client,
    selection,
    signal,
    "nat_saturation",
    (config, input) => buildNatSaturationSearch(natSource, config, input),
    (rows, input, config) =>
      normalizeNatSaturationEventEvidence(contract, rows, input, config),
    configurationClient,
    false,
    natSaturationSearchWindow,
    NAT_SATURATION_COVERAGE,
  );
}

export function summarizeNatSaturationResult(
  natSource: NatSaturationSource,
  result: SupplementalResult<NatSaturationObservation>,
): NatSaturationSourceSummary {
  const contract = NAT_SATURATION_CONTRACTS[natSource];
  const lowerBound = isLowerBound(result);
  let status: NatSaturationStatus;
  if (
    result.state === "not_selected" ||
    result.state === "staged" ||
    !result.schemaQualified
  ) {
    status = "not_covered";
  } else if (result.state === "unavailable" || result.configurationChanged) {
    status = "unknown";
  } else if (result.records.some((r) => r.status === "attention")) {
    status = "attention";
  } else if (lowerBound || result.records.some((r) => r.status === "unknown")) {
    status = "unknown";
  } else if (result.records.length === 0) {
    status = "none_observed";
  } else {
    status = "ok";
  }

  let exhaustionEvents = 0;
  let saturationAlerts = 0;
  let maxUtilizationPct: number | undefined;
  let maxActiveCount: number | undefined;
  for (const record of result.records) {
    if (record.status === "attention") {
      if (record.signalKind === "nat_port_exhaustion") exhaustionEvents++;
      else saturationAlerts++;
    }
    if (
      record.utilizationPct !== undefined &&
      (maxUtilizationPct === undefined ||
        record.utilizationPct > maxUtilizationPct)
    ) {
      maxUtilizationPct = record.utilizationPct;
    }
    if (
      record.activeCount !== undefined &&
      (maxActiveCount === undefined || record.activeCount > maxActiveCount)
    ) {
      maxActiveCount = record.activeCount;
    }
  }

  return {
    natSource,
    label: contract.label,
    vendor: contract.vendor,
    splunkbaseId: contract.splunkbaseId,
    status,
    lowerBound,
    exhaustionEvents,
    saturationAlerts,
    ...(maxUtilizationPct !== undefined ? { maxUtilizationPct } : {}),
    ...(maxActiveCount !== undefined ? { maxActiveCount } : {}),
    result,
  };
}

/**
 * Inspect NAT/CGNAT port exhaustion & firewall session-table saturation strictly
 * isolated per vendor/sensor. Never joins or sums exhaustion totals across sensors.
 */
export async function investigateNatSaturation(
  client: SearchClient,
  selection: EvidenceSelection,
  signal: AbortSignal,
  options: {
    sources?: readonly NatSaturationSource[];
    configurationClient?: EvidenceConfigClient;
    metricsIndex?: string;
  } = {},
): Promise<NatSaturationInvestigation> {
  const sourcesToQuery = options.sources ?? NAT_SATURATION_SOURCES;
  const configurationClient =
    options.configurationClient ?? evidenceConfigClient;
  const summaries: NatSaturationSourceSummary[] = [];
  for (const natSource of sourcesToQuery) {
    if (signal.aborted)
      throw new Error("NAT saturation investigation cancelled.");
    const result = await loadNatSaturationEvidence(
      client,
      natSource,
      selection,
      signal,
      configurationClient,
      { metricsIndex: options.metricsIndex },
    );
    summaries.push(summarizeNatSaturationResult(natSource, result));
  }
  return {
    schemaVersion: 1,
    capturedAt: Date.now() / 1000,
    sources: summaries,
    coverage: [...NAT_SATURATION_COVERAGE],
  };
}
