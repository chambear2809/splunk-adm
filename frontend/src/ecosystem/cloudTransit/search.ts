import {
  literal,
  validateSelection,
  type EvidenceSelection,
  type EvidenceWindow,
} from "../../data/evidence";
import type { SupplementalSourceConfiguration } from "../../data/evidenceConfig";
import {
  assertActiveSource,
  baseSearch,
  filteredSupplementalTail,
  indexSelector,
  lateWindow,
} from "../shared";
import {
  CLOUD_TRANSIT_COLUMNS,
  CLOUD_TRANSIT_CONTRACTS,
  CLOUD_TRANSIT_LATE_SECONDS,
} from "./contracts";
import type { CloudTransitSource } from "./types";

const DEFAULT_FINGERPRINT =
  "if(isnotnull(_bkt) AND isnotnull(_cd),sha256(json_array(index,_bkt,_cd)),null())";

function rawTermGroup(terms: readonly string[]): string {
  if (!terms.length) throw new Error("Empty raw-term predicate.");
  return (
    "(" + terms.map((term) => '"' + literal(term) + '"').join(" OR ") + ")"
  );
}

/**
 * Indexed/raw-term-safe predicates pushed into the base search BEFORE `| head`
 * so unrelated metrics/events do not exhaust the 10,001 input cap.
 */
function cloudTransitBasePredicate(transitSource: CloudTransitSource): string {
  switch (transitSource) {
    case "aws_dx":
      return (
        '((sourcetype="' +
        literal("aws:cloudwatch") +
        '" AND "' +
        literal("AWS/DX") +
        '" AND ' +
        rawTermGroup([
          "VirtualInterfaceBgpStatus",
          "ConnectionState",
          "ConnectionBpsIngress",
          "ConnectionBpsEgress",
          "ConnectionPpsIngress",
          "ConnectionPpsEgress",
        ]) +
        ') OR (sourcetype="' +
        literal("aws:cloudwatch:events") +
        '" AND "' +
        literal("aws.directconnect") +
        '" AND "' +
        literal("bgpStatus") +
        '"))'
      );
    case "aws_tgw":
      return (
        '("' +
        literal("AWS/TransitGateway") +
        '" AND ' +
        rawTermGroup([
          "PacketDropCountBlackhole",
          "PacketDropCountNoRoute",
          "PacketsDropCountTTLZero",
          "BytesIn",
          "BytesOut",
          "PacketsIn",
          "PacketsOut",
        ]) +
        ")"
      );
    case "aws_natgw":
      return (
        '("' +
        literal("AWS/NATGateway") +
        '" AND ' +
        rawTermGroup([
          "ErrorPortAllocation",
          "PacketsDropCount",
          "ConnectionAttemptCount",
          "ConnectionEstablishedCount",
          "ActiveConnectionCount",
          "BytesInFromDestination",
          "BytesOutToDestination",
          "BytesInFromSource",
          "BytesOutToSource",
        ]) +
        ")"
      );
    case "azure_expressroute":
      return (
        "(" +
        rawTermGroup([
          "Microsoft.Network/expressRouteCircuits",
          "expressRouteCircuits",
        ]) +
        " AND " +
        rawTermGroup([
          "BgpAvailability",
          "ArpAvailability",
          "BitsInPerSecond",
          "BitsOutPerSecond",
          "QosBandwidthUtilization",
        ]) +
        ")"
      );
    case "azure_vwan":
      return (
        "(" +
        rawTermGroup([
          "Microsoft.Network/virtualHubs",
          "virtualHubs",
          "vpnGateways",
          "expressRouteGateways",
        ]) +
        " AND " +
        rawTermGroup([
          "BgpPeerStatus",
          "PacketDropCount",
          "TunnelIngressBytes",
          "TunnelEgressBytes",
          "TunnelAverageBandwidth",
          "RoutingState",
        ]) +
        ")"
      );
    case "gcp_cloud_router":
      return rawTermGroup([
        "router.googleapis.com/bgp/session_up",
        "router.googleapis.com/bgp/received_routes_count",
        "router.googleapis.com/bgp/sent_routes_count",
        "router.googleapis.com/nat/allocated_ports",
        "router.googleapis.com/nat/port_usage",
        "router.googleapis.com/nat/dropped_sent_packets_count",
      ]);
    case "gcp_interconnect":
      return rawTermGroup([
        "interconnect.googleapis.com/network/attachment/operational_status",
        "interconnect.googleapis.com/network/interconnect/operational_status",
        "interconnect.googleapis.com/network/attachment/received_bytes_count",
        "interconnect.googleapis.com/network/attachment/sent_bytes_count",
        "interconnect.googleapis.com/network/interconnect/dropped_packets_count",
      ]);
  }
}

export function cloudTransitSearchWindow(
  selection: EvidenceSelection,
): EvidenceWindow {
  return lateWindow(selection, CLOUD_TRANSIT_LATE_SECONDS);
}

/**
 * Bounded SPL search for one hybrid cloud transit sensor.
 *
 * Enforces:
 * - active + schemaQualified=1 + non-placeholder index + verified observer mapping
 * - source-identifying predicates pushed before `| head (input + 1)`
 * - `| head (input + 1)` strictly BEFORE projection (`spath` / `eval`)
 * - `input_count` computed over all rows read right after `| head` (before `| where`)
 * - allowlisted `ct_*` columns only, with `_raw` explicitly dropped
 * - exact `supplemental_completion` envelope accounting
 */
export function buildCloudTransitSearch(
  transitSource: CloudTransitSource,
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
): string {
  const contract = CLOUD_TRANSIT_CONTRACTS[transitSource];
  if (!contract)
    throw new Error("Unsupported cloud transit source: " + transitSource);
  const selection = validateSelection(input);
  indexSelector(config.indexes, true);
  const authorities = assertActiveSource(contract, config, selection);
  return [
    baseSearch(contract, config, authorities) +
      " " +
      cloudTransitBasePredicate(transitSource),
    ...filteredSupplementalTail(
      CLOUD_TRANSIT_COLUMNS,
      contract.projection,
      'ct_source_match=1 OR (ct_parse_ok=0 AND (ct_namespace="' +
        literal(contract.namespace) +
        '" OR isnull(ct_namespace)))',
      contract.oversized,
      DEFAULT_FINGERPRINT,
    ),
  ].join("\n");
}
