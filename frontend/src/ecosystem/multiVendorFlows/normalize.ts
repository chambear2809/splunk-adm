import {
  EVIDENCE_LIMITS,
  normalizeIp,
  validateSelection,
  type EvidenceSelection,
} from "../../data/evidence";
import {
  evidenceConfigClient,
  type EvidenceConfigClient,
  type SupplementalSourceConfiguration,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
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
  matchedFields,
  parseInteger,
  recordOrigin,
  verifiedAuthorities,
} from "../shared";
import {
  MULTI_VENDOR_CONTRACTS,
  MULTI_VENDOR_COVERAGE,
  MULTI_VENDOR_MAX_SESSION_SECONDS,
  MULTI_VENDOR_SOURCES,
  type MultiVendorColumn,
} from "./contracts";
import { buildMultiVendorSearch, multiVendorSearchWindow } from "./search";
import type {
  MultiVendorContract,
  MultiVendorDecisionSummary,
  MultiVendorEndpoint,
  MultiVendorFirewallSource,
  MultiVendorInvestigation,
  MultiVendorSourceSummary,
  MultiVendorStatus,
  MultiVendorTrafficObservation,
} from "./types";

const INPUT_LIMIT = EVIDENCE_LIMITS.input;

export function rowText(
  row: Row,
  column: MultiVendorColumn,
): string | undefined {
  const value = first(row, column);
  return value === undefined || value === "-" ? undefined : value;
}

export function rowInteger(
  row: Row,
  column: MultiVendorColumn,
  maximum: number,
): number | undefined {
  return parseInteger(rowText(row, column), maximum);
}

/** Unspecified (`0.0.0.0`, `::`), wildcard, and port `0` translated values are not translation evidence. */
export function normalizeEndpoint(
  row: Row,
  ipColumn: MultiVendorColumn,
  portColumn: MultiVendorColumn,
  required: boolean,
): MultiVendorEndpoint | undefined {
  const value = rowText(row, ipColumn);
  if (value === undefined) {
    if (required) throw new Error("Firewall address is missing.");
    return undefined;
  }
  const ip = normalizeIp(value);
  const port = rowInteger(row, portColumn, 65535);
  if (!required && (ip === "0.0.0.0" || ip === "::")) return undefined;
  return port === undefined || (!required && port === 0)
    ? { ip }
    : { ip, port };
}

export function normalizeProtocol(value: string): string {
  if (/^\d{1,3}$/.test(value)) {
    const num = Number(value);
    if (num > 255) throw new Error("Invalid protocol number.");
    return PROTOCOL_NAMES[num] ?? "ip-" + num;
  }
  const lower = value.toLowerCase();
  if (!/^[a-z0-9-]{1,32}$/.test(lower))
    throw new Error("Invalid protocol name.");
  return lower;
}

/** Normalize only projected `fw_*` columns; `_raw` is never read or returned. */
export function normalizeMultiVendorEvidence(
  contract: MultiVendorContract,
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): { records: MultiVendorTrafficObservation[]; rejected: number } {
  const selection = validateSelection(input);
  if (
    config.source !== contract.source ||
    config.schemaQualified !== true ||
    rows.length > INPUT_LIMIT + 1
  )
    throw new Error("Invalid multi-vendor firewall normalization input.");
  indexSelector(config.indexes, true);
  const authorities = verifiedAuthorities(contract, config, selection.scope);
  const selected = new Set(selection.addresses.map(normalizeIp));
  const dispatch = multiVendorSearchWindow(selection);
  const records: MultiVendorTrafficObservation[] = [];
  let rejected = 0;

  for (const row of rows) {
    try {
      if (Number(row.fw_parse_ok) !== 1)
        throw new Error("Unparsed multi-vendor firewall record.");
      const origin = recordOrigin(contract, config, authorities, row);
      const vendorAction = rowText(row, "fw_action") ?? "";
      const actionKey = vendorAction.toLowerCase();
      if (!Object.prototype.hasOwnProperty.call(contract.actions, actionKey))
        throw new Error("Unsupported firewall action.");
      const mapped = contract.actions[actionKey];
      const duration = rowInteger(
        row,
        "fw_duration",
        MULTI_VENDOR_MAX_SESSION_SECONDS,
      );
      const interval =
        duration === undefined
          ? { start: origin.rowTime, end: origin.rowTime }
          : { start: origin.rowTime - duration, end: origin.rowTime };
      const intervalBasis =
        duration === undefined
          ? ("log_time_only" as const)
          : ("log_time_minus_duration" as const);
      if (
        origin.rowTime < dispatch.start ||
        origin.rowTime >= dispatch.end ||
        interval.start >= selection.window.end ||
        interval.end < selection.window.start
      )
        throw new Error("Firewall session is outside the selection.");

      const original = {
        source: normalizeEndpoint(row, "fw_src_ip", "fw_src_port", true)!,
        destination: normalizeEndpoint(
          row,
          "fw_dest_ip",
          "fw_dest_port",
          true,
        )!,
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
        "unqualified_add_on_not_live_verified",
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
        translatedSource || translatedDestination
          ? {
              ...(translatedSource ? { source: translatedSource } : {}),
              ...(translatedDestination
                ? { destination: translatedDestination }
                : {}),
            }
          : undefined;
      const deviceName = rowText(row, "fw_device_name");
      const rule = rowText(row, "fw_rule");
      const application = rowText(row, "fw_application");
      const sessionId = rowText(row, "fw_session_id");
      const ingress = rowText(row, "fw_ingress_interface");
      const egress = rowText(row, "fw_egress_interface");
      const sourceZone = rowText(row, "fw_src_zone");
      const destinationZone = rowText(row, "fw_dest_zone");

      records.push({
        schemaVersion: 1,
        source: contract.source,
        sourcetype: origin.sourcetype,
        authority: origin.authority,
        observerKind: contract.observerKind,
        scope: origin.scope,
        device: {
          ...(deviceName ? { name: deviceName } : {}),
        },
        logType: rowText(row, "fw_type") ?? "traffic",
        logSubtype: rowText(row, "fw_subtype") ?? "flow",
        ...(sessionId ? { sessionId } : {}),
        ...(rule ? { rule } : {}),
        ...(application ? { application } : {}),
        protocol: normalizeProtocol(rowText(row, "fw_protocol")!),
        original,
        ...(translated ? { translated } : {}),
        interfaces: {
          ...(ingress ? { ingress } : {}),
          ...(egress ? { egress } : {}),
          ...(sourceZone ? { sourceZone } : {}),
          ...(destinationZone ? { destinationZone } : {}),
        },
        vendorAction,
        policyDecision: mapped[0],
        actionMeaning: mapped[1],
        counters: Object.fromEntries(
          Object.entries(counters).filter(([, value]) => value !== undefined),
        ),
        interval,
        intervalBasis,
        eventTime: origin.rowTime,
        rowTime: origin.rowTime,
        indexedTime: origin.indexedTime,
        index: origin.index,
        eventFingerprint: origin.eventFingerprint,
        matchedAddressFields,
        attribution: "context_only",
        attributionReason:
          "Address match at one host-mapped firewall or DFW observer; context only, no dependency edges or cross-sensor identity.",
        limitations,
      });
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}

export function multiVendorDecisionSummary(
  result: SupplementalResult<MultiVendorTrafficObservation>,
): MultiVendorDecisionSummary {
  const summary = { allow: 0, deny: 0, notReported: 0 };
  for (const record of result.records) {
    if (record.policyDecision === "allow") summary.allow++;
    else if (record.policyDecision === "deny") summary.deny++;
    else summary.notReported++;
  }
  return {
    ...summary,
    lowerBound: isLowerBound(result),
  };
}

export function loadMultiVendorFlowEvidence(
  client: SearchClient,
  source: MultiVendorFirewallSource,
  selection: EvidenceSelection,
  signal: AbortSignal,
  configurationClient: EvidenceConfigClient = evidenceConfigClient,
): Promise<SupplementalResult<MultiVendorTrafficObservation>> {
  const contract = MULTI_VENDOR_CONTRACTS[source];
  return loadSupplementalEvidence(
    client,
    selection,
    signal,
    source,
    (config, input) => buildMultiVendorSearch(contract, config, input),
    (rows, input, config) =>
      normalizeMultiVendorEvidence(contract, rows, input, config),
    configurationClient,
    false,
    multiVendorSearchWindow,
    MULTI_VENDOR_COVERAGE,
  );
}

export function summarizeMultiVendorResult(
  source: MultiVendorFirewallSource,
  result: SupplementalResult<MultiVendorTrafficObservation>,
): MultiVendorSourceSummary {
  const contract = MULTI_VENDOR_CONTRACTS[source];
  const decisions = multiVendorDecisionSummary(result);
  let status: MultiVendorStatus;
  if (
    result.state === "not_selected" ||
    result.state === "staged" ||
    !result.schemaQualified
  ) {
    status = "not_covered";
  } else if (result.state === "unavailable" || result.configurationChanged) {
    status = "unknown";
  } else if (decisions.deny > 0) {
    status = "attention";
  } else if (decisions.lowerBound) {
    status = "unknown";
  } else if (result.records.length === 0) {
    status = "none_observed";
  } else if (decisions.allow === 0) {
    status = "unknown";
  } else {
    status = "ok";
  }
  return {
    source,
    label: contract.label,
    splunkbaseId: contract.splunkbaseId,
    status,
    decisions,
    result,
  };
}

/**
 * Inspect multi-vendor firewall / NSX DFW sources sequentially and strictly
 * isolated per vendor. Never joins or sums across vendors.
 */
export async function investigateMultiVendorFlows(
  client: SearchClient,
  selection: EvidenceSelection,
  signal: AbortSignal,
  options: {
    sources?: readonly MultiVendorFirewallSource[];
    configurationClient?: EvidenceConfigClient;
  } = {},
): Promise<MultiVendorInvestigation> {
  const sourcesToQuery = options.sources ?? MULTI_VENDOR_SOURCES;
  const configurationClient =
    options.configurationClient ?? evidenceConfigClient;
  const summaries: MultiVendorSourceSummary[] = [];
  for (const source of sourcesToQuery) {
    if (signal.aborted)
      throw new Error("Multi-vendor firewall investigation cancelled.");
    const result = await loadMultiVendorFlowEvidence(
      client,
      source,
      selection,
      signal,
      configurationClient,
    );
    summaries.push(summarizeMultiVendorResult(source, result));
  }
  return {
    schemaVersion: 1,
    capturedAt: Date.now() / 1000,
    sources: summaries,
    coverage: [...MULTI_VENDOR_COVERAGE],
  };
}
