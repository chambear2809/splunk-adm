import {
  EVIDENCE_LIMITS,
  literal,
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
  first,
  indexSelector,
  isLowerBound,
  isoSeconds,
  parseInteger,
  recordOrigin,
  verifiedAuthorities,
} from "../shared";
import {
  CLOUD_TRANSIT_CONTRACTS,
  CLOUD_TRANSIT_COVERAGE,
  CLOUD_TRANSIT_LATE_SECONDS,
  CLOUD_TRANSIT_SOURCES,
} from "./contracts";
import { buildCloudTransitSearch, cloudTransitSearchWindow } from "./search";
import type {
  CloudTransitContract,
  CloudTransitInvestigation,
  CloudTransitObservation,
  CloudTransitObserverMapping,
  CloudTransitSignalKind,
  CloudTransitSource,
  CloudTransitSourceSummary,
  CloudTransitStatus,
} from "./types";

const INPUT_LIMIT = EVIDENCE_LIMITS.input;
const BGP_METRICS = new Set([
  "VirtualInterfaceBgpStatus",
  "VirtualInterfaceBgpEvent",
  "BgpAvailability",
  "BgpPeerStatus",
  "router.googleapis.com/bgp/session_up",
]);
const DROP_METRICS = new Set([
  "PacketDropCountBlackhole",
  "PacketDropCountNoRoute",
  "PacketsDropCountTTLZero",
  "PacketsDropCount",
  "PacketDropCount",
  "router.googleapis.com/nat/dropped_sent_packets_count",
  "interconnect.googleapis.com/network/interconnect/dropped_packets_count",
]);
const NAT_PORT_METRICS = new Set([
  "ErrorPortAllocation",
  "router.googleapis.com/nat/allocated_ports",
  "router.googleapis.com/nat/port_usage",
]);
const LINK_METRICS = new Set([
  "ConnectionState",
  "ArpAvailability",
  "RoutingState",
  "interconnect.googleapis.com/network/attachment/operational_status",
  "interconnect.googleapis.com/network/interconnect/operational_status",
]);

const AWS_RATE_METRICS = new Set([
  "ConnectionBpsIngress",
  "ConnectionBpsEgress",
  "ConnectionPpsIngress",
  "ConnectionPpsEgress",
]);

const AWS_GAUGE_METRICS = new Set(["ActiveConnectionCount"]);

function isValidStatisticForMetric(
  provider: CloudTransitContract["provider"],
  recordShape: string,
  metricName: string,
  statistic: string | undefined,
): boolean {
  if (!statistic) return false;
  if (BGP_METRICS.has(metricName) || LINK_METRICS.has(metricName)) {
    if (recordShape === "aws_dx_event") return statistic === "Event";
    if (provider === "gcp") return statistic === "GAUGE";
    return statistic === "Minimum" || statistic === "Average";
  }
  if (DROP_METRICS.has(metricName) || metricName === "ErrorPortAllocation") {
    if (provider === "aws")
      return statistic === "Sum" || statistic === "Maximum";
    if (provider === "azure")
      return (
        statistic === "Total" || statistic === "Sum" || statistic === "Maximum"
      );
    return statistic === "DELTA";
  }
  if (NAT_PORT_METRICS.has(metricName)) {
    return provider === "gcp" ? statistic === "GAUGE" : false;
  }
  if (provider === "aws") {
    if (AWS_RATE_METRICS.has(metricName)) {
      return statistic === "Average" || statistic === "Maximum";
    }
    if (AWS_GAUGE_METRICS.has(metricName)) {
      return statistic === "Maximum" || statistic === "Average";
    }
    return statistic === "Sum" || statistic === "Maximum";
  }
  if (provider === "azure") {
    return (
      statistic === "Average" ||
      statistic === "Total" ||
      statistic === "Sum" ||
      statistic === "Maximum"
    );
  }
  return statistic === "GAUGE" || statistic === "DELTA";
}

function parseMetricNumber(text: string | undefined): number {
  if (text === undefined || !/^\d+(?:\.\d+)?$/.test(text))
    throw new Error("Invalid cloud transit metric value.");
  const parsed = Number(text);
  if (
    !Number.isFinite(parsed) ||
    parsed < 0 ||
    parsed > Number.MAX_SAFE_INTEGER
  )
    throw new Error("Cloud transit metric value is out of bounds.");
  return parsed;
}

function classifyObservation(
  contract: CloudTransitContract,
  recordShape: string,
  metricName: string,
  metricValue: number,
  metricUnit: string,
  statistic: string | undefined,
  bgpStateRaw: string | undefined,
  statusDetail: string | undefined,
): {
  signalKind: CloudTransitSignalKind;
  status: "ok" | "attention" | "unknown" | "informational";
  bgpState?: "up" | "down" | "unknown";
  honestMeaning: string;
} {
  const validStat = isValidStatisticForMetric(
    contract.provider,
    recordShape,
    metricName,
    statistic,
  );
  if (BGP_METRICS.has(metricName)) {
    if (!validStat) {
      return {
        signalKind: "bgp_state",
        status: "unknown",
        bgpState: "unknown",
        honestMeaning:
          contract.label +
          " BGP state metric (" +
          metricName +
          ") reported unsupported/missing statistic (" +
          (statistic ?? "none") +
          "); state cannot be treated as up or OK.",
      };
    }
    let bgpState: "up" | "down" | "unknown";
    if (metricName === "BgpAvailability") {
      bgpState = metricValue >= 100 ? "up" : "down";
    } else if (bgpStateRaw === "up" || metricValue === 1) {
      bgpState = "up";
    } else if (bgpStateRaw === "down" || metricValue === 0) {
      bgpState = "down";
    } else if (metricValue > 0 && metricValue < 1) {
      return {
        signalKind: "bgp_state",
        status: "attention",
        bgpState: "unknown",
        honestMeaning:
          "BGP control-plane state metric reported fractional value (" +
          metricValue +
          ") on this " +
          contract.label +
          " sensor, indicating partial-interval down/flap state.",
      };
    } else {
      throw new Error("Unsupported BGP state metric value.");
    }
    return {
      signalKind: "bgp_state",
      status: bgpState === "up" ? "ok" : "attention",
      bgpState,
      honestMeaning:
        bgpState === "up"
          ? "BGP control-plane session/availability is up on this " +
            contract.label +
            " sensor only; this does NOT prove packet delivery."
          : "BGP control-plane session/availability is down or degraded on this " +
            contract.label +
            " sensor.",
    };
  }
  if (DROP_METRICS.has(metricName)) {
    const isNatOutOfResources =
      metricName === "router.googleapis.com/nat/dropped_sent_packets_count" &&
      statusDetail?.trim().toUpperCase() === "OUT_OF_RESOURCES";
    if (!validStat) {
      return {
        signalKind: isNatOutOfResources ? "port_exhaustion" : "blackhole_drop",
        status: "unknown",
        honestMeaning:
          contract.label +
          " drop counter (" +
          metricName +
          ") reported unsupported/missing statistic (" +
          (statistic ?? "none") +
          "); drop count cannot be verified.",
      };
    }
    const hasDrops = metricValue > 0;
    if (isNatOutOfResources) {
      return {
        signalKind: "port_exhaustion",
        status: hasDrops ? "attention" : "ok",
        honestMeaning: hasDrops
          ? contract.label +
            " sensor reported " +
            metricValue +
            " " +
            metricUnit +
            " dropped sent packets (reason=OUT_OF_RESOURCES); Cloud NAT port/resource exhaustion signal on this gateway only."
          : "Zero OUT_OF_RESOURCES NAT drops reported by this " +
            contract.label +
            " sensor for this interval; does not prove end-to-end packet delivery.",
      };
    }
    return {
      signalKind: "blackhole_drop",
      status: hasDrops ? "attention" : "ok",
      honestMeaning: hasDrops
        ? contract.label +
          " sensor reported " +
          metricValue +
          " " +
          metricUnit +
          " (" +
          metricName +
          "); this is that sensor's drop verdict only."
        : "Zero drops reported by this " +
          contract.label +
          " sensor for this interval; does not prove end-to-end packet delivery.",
    };
  }
  if (NAT_PORT_METRICS.has(metricName)) {
    const isError = metricName === "ErrorPortAllocation";
    const isUsage = metricName === "router.googleapis.com/nat/port_usage";
    if (isUsage) {
      return {
        signalKind: "port_exhaustion",
        status: "unknown",
        honestMeaning:
          "router.googleapis.com/nat/port_usage reported " +
          metricValue +
          " " +
          metricUnit +
          " (per-VM maximum connections to a single destination endpoint; no per-VM port allocation denominator exists to compute saturation %) — port exhaustion evidence only, never endpoint identity.",
      };
    }
    if (metricName === "router.googleapis.com/nat/allocated_ports") {
      return {
        signalKind: "port_exhaustion",
        status: "unknown",
        honestMeaning:
          "router.googleapis.com/nat/allocated_ports reported " +
          metricValue +
          " " +
          metricUnit +
          " (gateway-wide allocated NAT ports; context only without per-VM exhaustion threshold or OUT_OF_RESOURCES drop metric) — never endpoint identity.",
      };
    }
    if (!validStat) {
      return {
        signalKind: "port_exhaustion",
        status: "unknown",
        honestMeaning:
          metricName +
          " reported unsupported/missing statistic (" +
          (statistic ?? "none") +
          "); port exhaustion cannot be verified.",
      };
    }
    const attention = isError ? metricValue > 0 : false;
    return {
      signalKind: "port_exhaustion",
      status: attention ? "attention" : "ok",
      honestMeaning:
        metricName +
        " reported " +
        metricValue +
        " " +
        metricUnit +
        " — port exhaustion evidence only, never endpoint identity.",
    };
  }
  if (LINK_METRICS.has(metricName)) {
    if (!validStat) {
      return {
        signalKind: "link_state",
        status: "unknown",
        honestMeaning:
          contract.label +
          " link state metric (" +
          metricName +
          ") reported unsupported/missing statistic (" +
          (statistic ?? "none") +
          "); link state cannot be treated as up or OK.",
      };
    }
    if (metricName === "ArpAvailability") {
      if (metricValue > 100) {
        return {
          signalKind: "link_state",
          status: "unknown",
          honestMeaning:
            contract.label +
            " reported out-of-range ArpAvailability (" +
            metricValue +
            ").",
        };
      }
      const down = metricValue < 100;
      return {
        signalKind: "link_state",
        status: down ? "attention" : "ok",
        honestMeaning: down
          ? contract.label + " circuit/attachment operational state is down."
          : contract.label +
            " circuit/attachment operational state is up on this sensor only; this does NOT prove packet delivery.",
      };
    }
    if (metricValue === 1) {
      return {
        signalKind: "link_state",
        status: "ok",
        honestMeaning:
          contract.label +
          " circuit/attachment operational state is up on this sensor only; this does NOT prove packet delivery.",
      };
    }
    if (metricValue === 0) {
      return {
        signalKind: "link_state",
        status: "attention",
        honestMeaning:
          contract.label + " circuit/attachment operational state is down.",
      };
    }
    if (metricValue > 0 && metricValue < 1) {
      return {
        signalKind: "link_state",
        status: "attention",
        honestMeaning:
          contract.label +
          " circuit/attachment operational state flapped during the interval (fractional value " +
          metricValue +
          " on this sensor).",
      };
    }
    return {
      signalKind: "link_state",
      status: "unknown",
      honestMeaning:
        contract.label +
        " reported unexpected link state value (" +
        metricValue +
        ").",
    };
  }
  if (!validStat) {
    return {
      signalKind: "throughput",
      status: "unknown",
      honestMeaning:
        "Per-sensor reading (" +
        metricName +
        ") reported unsupported/missing statistic (" +
        (statistic ?? "none") +
        ").",
    };
  }
  return {
    signalKind: "throughput",
    status: "informational",
    honestMeaning:
      "Per-sensor throughput/context reading (" +
      metricValue +
      " " +
      metricUnit +
      "; context only, never summed across providers or distinct sensors, and does not prove transit health).",
  };
}

function buildObserverContext(
  row: Row,
  mapping: CloudTransitObserverMapping,
  provider: CloudTransitContract["provider"],
): CloudTransitObservation["observerContext"] {
  const entries: CloudTransitObservation["observerContext"] = [];
  const push = (label: string, val: string | undefined) => {
    if (val !== undefined && val !== "") entries.push({ label, value: val });
  };
  const eventAccount = first(row, "ct_account_id", 64);
  const eventSubscription = first(row, "ct_subscription_id", 128);
  const eventProject = first(row, "ct_gcp_project_id", 128);
  const eventRegion = first(row, "ct_region", 64);

  if (provider === "aws") {
    if (
      mapping.account_id &&
      eventAccount &&
      mapping.account_id !== eventAccount
    )
      throw new Error("Event account_id disagrees with observer mapping.");
    push("Account ID", eventAccount ?? mapping.account_id);
  } else if (provider === "azure") {
    if (
      mapping.subscription_id &&
      eventSubscription &&
      mapping.subscription_id.toLowerCase() !== eventSubscription.toLowerCase()
    )
      throw new Error("Event subscription_id disagrees with observer mapping.");
    push("Subscription ID", eventSubscription ?? mapping.subscription_id);
  } else {
    if (
      mapping.gcp_project_id &&
      eventProject &&
      mapping.gcp_project_id !== eventProject
    )
      throw new Error("Event gcp_project_id disagrees with observer mapping.");
    push("GCP project ID", eventProject ?? mapping.gcp_project_id);
  }

  if (mapping.region && eventRegion && mapping.region !== eventRegion)
    throw new Error("Event region disagrees with observer mapping.");
  push("Region", eventRegion ?? mapping.region);
  push("Mapped transit resource", mapping.transit_resource_id);
  return entries;
}

/** Fail-closed normalizer over projected `ct_*` columns; `_raw` is never read. */
export function normalizeCloudTransitEvidence(
  contract: CloudTransitContract,
  rows: readonly Row[],
  input: EvidenceSelection,
  config: SupplementalSourceConfiguration,
): { records: CloudTransitObservation[]; rejected: number } {
  const selection = validateSelection(input);
  if (
    config.source !== "cloud_transit" ||
    config.schemaQualified !== true ||
    rows.length > INPUT_LIMIT + 1
  )
    throw new Error("Invalid cloud transit normalization input.");
  indexSelector(config.indexes, true);
  const authorities = verifiedAuthorities(contract, config, selection.scope);
  const dispatch = cloudTransitSearchWindow(selection);
  const records: CloudTransitObservation[] = [];
  let rejected = 0;

  for (const row of rows) {
    try {
      if (Number(row.ct_parse_ok) !== 1 || Number(row.ct_source_match) !== 1)
        throw new Error("Unparsed or mismatched cloud transit record.");
      const provider = first(row, "ct_provider", 16);
      if (provider !== contract.provider)
        throw new Error("Provider mismatch in cloud transit record.");
      const origin = recordOrigin(contract, config, authorities, row);
      const mapping = config.mappings.find(
        (m) =>
          m.observer_kind === contract.observerKind &&
          m.observer === origin.authority,
      ) as CloudTransitObserverMapping | undefined;
      if (!mapping) throw new Error("Missing observer mapping.");

      const timestampText = first(row, "ct_timestamp", 64);
      if (!timestampText) throw new Error("Missing cloud transit timestamp.");
      const eventTime = isoSeconds(timestampText);
      if (
        origin.rowTime < eventTime - 1 ||
        origin.rowTime > eventTime + CLOUD_TRANSIT_LATE_SECONDS
      )
        throw new Error("Splunk _time disagrees with transit timestamp.");
      if (
        origin.rowTime < dispatch.start ||
        origin.rowTime >= dispatch.end ||
        eventTime < selection.window.start ||
        eventTime >= selection.window.end
      )
        throw new Error("Transit event is outside the selected window.");

      const recordShape = first(row, "ct_shape", 64);
      const namespace = first(row, "ct_namespace", 128);
      if (namespace !== contract.namespace)
        throw new Error("Namespace mismatch in cloud transit record.");
      const metricName = first(row, "ct_metric_name", 128);
      const metricUnit = first(row, "ct_metric_unit", 64);
      const resourceId = first(row, "ct_resource_id", 512);
      if (
        !recordShape ||
        !namespace ||
        !metricName ||
        !metricUnit ||
        !resourceId
      )
        throw new Error("Required cloud transit fields are missing.");

      literal(metricUnit, 64);
      const metricValue = parseMetricNumber(first(row, "ct_metric_value", 64));
      const statistic = first(row, "ct_statistic", 32);
      const periodSeconds = parseInteger(
        first(row, "ct_period_seconds", 16),
        86400,
      );
      const subResourceId = first(row, "ct_sub_resource_id", 255);
      const bgpStateRaw = first(row, "ct_bgp_state", 32);
      const statusDetail = first(row, "ct_status_detail", 128);
      const classified = classifyObservation(
        contract,
        recordShape,
        metricName,
        metricValue,
        metricUnit,
        statistic,
        bgpStateRaw,
        statusDetail,
      );
      const observerContext = buildObserverContext(
        row,
        mapping,
        contract.provider,
      );

      const limitations = [
        "unqualified_add_on_not_live_verified",
        "single_sensor_context_no_cross_provider_sum",
        "no_dependency_edges_or_hop_inference",
        "host_mapping_does_not_prove_device_identity",
      ];
      if (classified.signalKind === "bgp_state")
        limitations.push("bgp_up_is_not_packet_delivery");
      if (classified.signalKind === "port_exhaustion")
        limitations.push("port_allocation_is_exhaustion_evidence_not_identity");

      if (metricName === "router.googleapis.com/nat/port_usage")
        limitations.push("gcp_nat_port_usage_has_no_per_vm_denominator");
      if (metricName === "router.googleapis.com/nat/allocated_ports")
        limitations.push("gcp_nat_allocated_ports_is_context_only");

      records.push({
        schemaVersion: 1,
        source: "cloud_transit",
        transitSource: contract.transitSource,
        provider: contract.provider,
        sourcetype: origin.sourcetype,
        authority: origin.authority,
        observerKind: "cloud_transit",
        scope: origin.scope,
        recordShape,
        signalKind: classified.signalKind,
        status: classified.status,
        namespace,
        metricName,
        metricValue,
        metricUnit,
        ...(statistic !== undefined ? { statistic } : {}),
        ...(periodSeconds !== undefined ? { periodSeconds } : {}),
        ...(classified.bgpState !== undefined
          ? { bgpState: classified.bgpState }
          : {}),
        honestMeaning: classified.honestMeaning,
        resource: {
          id: resourceId,
          ...(subResourceId !== undefined ? { subResourceId } : {}),
        },
        observerContext,
        eventTime,
        rowTime: origin.rowTime,
        indexedTime: origin.indexedTime,
        index: origin.index,
        eventFingerprint: origin.eventFingerprint,
        attribution: "context_only",
        attributionReason:
          "Scoped cloud transit sensor reading via verified observer host; context only, not endpoint identity or path delivery proof.",
        limitations,
      });
    } catch {
      rejected++;
    }
  }
  return { records, rejected };
}

export function loadCloudTransitEvidence(
  client: SearchClient,
  transitSource: CloudTransitSource,
  selection: EvidenceSelection,
  signal: AbortSignal,
  configurationClient: EvidenceConfigClient = evidenceConfigClient,
): Promise<SupplementalResult<CloudTransitObservation>> {
  const contract = CLOUD_TRANSIT_CONTRACTS[transitSource];
  return loadSupplementalEvidence(
    client,
    selection,
    signal,
    "cloud_transit",
    (config, input) => buildCloudTransitSearch(transitSource, config, input),
    (rows, input, config) =>
      normalizeCloudTransitEvidence(contract, rows, input, config),
    configurationClient,
    false,
    cloudTransitSearchWindow,
    CLOUD_TRANSIT_COVERAGE,
  );
}

function isDecisiveOkObservation(record: CloudTransitObservation): boolean {
  if (record.status !== "ok") return false;
  return (
    record.signalKind === "bgp_state" ||
    record.signalKind === "link_state" ||
    record.signalKind === "blackhole_drop" ||
    (record.signalKind === "port_exhaustion" &&
      (record.metricName === "ErrorPortAllocation" ||
        record.metricName ===
          "router.googleapis.com/nat/dropped_sent_packets_count"))
  );
}

export function summarizeTransitResult(
  transitSource: CloudTransitSource,
  result: SupplementalResult<CloudTransitObservation>,
): CloudTransitSourceSummary {
  const contract = CLOUD_TRANSIT_CONTRACTS[transitSource];
  const lowerBound = isLowerBound(result);
  let status: CloudTransitStatus;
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
  } else if (result.records.some(isDecisiveOkObservation)) {
    status = "ok";
  } else {
    status = "unknown";
  }

  let bgpUpCount = 0;
  let bgpDownCount = 0;
  let blackholeDropEvents = 0;
  let portExhaustionEvents = 0;
  for (const record of result.records) {
    if (record.signalKind === "bgp_state") {
      if (record.bgpState === "up") bgpUpCount++;
      else if (record.bgpState === "down") bgpDownCount++;
    } else if (
      record.signalKind === "blackhole_drop" &&
      record.status === "attention"
    ) {
      blackholeDropEvents++;
    } else if (
      record.signalKind === "port_exhaustion" &&
      record.status === "attention"
    ) {
      portExhaustionEvents++;
    }
  }

  return {
    transitSource,
    provider: contract.provider,
    label: contract.label,
    status,
    lowerBound,
    bgpUpCount,
    bgpDownCount,
    blackholeDropEvents,
    portExhaustionEvents,
    result,
  };
}

/**
 * Inspect hybrid cloud transit sources sequentially and strictly isolated per
 * provider and per sensor. Never joins or sums across AWS, Azure, and GCP.
 */
export async function investigateCloudTransit(
  client: SearchClient,
  selection: EvidenceSelection,
  signal: AbortSignal,
  options: {
    sources?: readonly CloudTransitSource[];
    configurationClient?: EvidenceConfigClient;
  } = {},
): Promise<CloudTransitInvestigation> {
  const sourcesToQuery = options.sources ?? CLOUD_TRANSIT_SOURCES;
  const configurationClient =
    options.configurationClient ?? evidenceConfigClient;
  const summaries: CloudTransitSourceSummary[] = [];
  for (const transitSource of sourcesToQuery) {
    if (signal.aborted)
      throw new Error("Cloud transit investigation cancelled.");
    const result = await loadCloudTransitEvidence(
      client,
      transitSource,
      selection,
      signal,
      configurationClient,
    );
    summaries.push(summarizeTransitResult(transitSource, result));
  }
  return {
    schemaVersion: 1,
    capturedAt: Date.now() / 1000,
    sources: summaries,
    coverage: [...CLOUD_TRANSIT_COVERAGE],
  };
}
