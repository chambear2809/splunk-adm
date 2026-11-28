import type { TraceHop } from "../../data/pathTrace";

export interface DiagnosticScopeOptions {
  scope?: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
}

export type MtuSourceKind =
  "dme_l1physif" | "vmware_vds" | "sc4snmp_ifmib" | "otel_gnmi";

export interface HopMtuReading {
  sourceKind: MtuSourceKind;
  sourcetype: string;
  mtu: number;
  device: string;
  interfaceName?: string;
  ifIndex?: string;
  sampledAt?: number;
  /** True when the field/metric path is grounded in vendor API docs but unverified in live lab feeds. */
  unverifiedLive?: boolean;
}

export interface IcmpPtbObservation {
  srcIp: string;
  destIp: string;
  icmpType: number;
  icmpCode: number;
  isIpv6: boolean;
  nextHopMtu?: number;
  timestamp?: number;
  host?: string;
}

export interface TcpStallObservation {
  srcIp: string;
  destIp: string;
  srcPort?: number;
  destPort?: number;
  duplicatePackets: number;
  missingPackets: number;
  resets: number;
  canceled: boolean;
  refused: boolean;
  bytesIn?: number;
  bytesOut?: number;
  timestamp?: number;
  host?: string;
}

export interface HopMtuAnnotation {
  coverage: "covered" | "not_covered";
  status: "ok" | "mismatch" | "not_covered";
  badge?: "Hop MTU Mismatch";
  configuredMtu?: number;
  expectedPathMtu?: number;
  minPathMtu?: number;
  maxPathMtu?: number;
  readings: HopMtuReading[];
  icmpPtbObserved: boolean;
  tcpStallObserved: boolean;
  basis: "configured_mtu_and_wire_signals";
  reason: string;
  limitations: string[];
}

export interface PathMtuAuditResult {
  status: "ok" | "partial" | "mismatch" | "not_covered";
  hops: DiagnosticTraceHop[];
  minConfiguredMtu?: number;
  maxConfiguredMtu?: number;
  mismatchedHopCount: number;
  icmpPtbCount: number;
  tcpStallCount: number;
  summary: string;
  limitations: string[];
}

export type ObserverDirectionRole =
  "forward_only" | "reverse_only" | "bidirectional";

export type ObserverSourceFamily =
  | "stream_netflow"
  | "stream_sflow"
  | "cisco_estreamer"
  | "pan_traffic"
  | "fortigate_traffic";

export type ObserverNodeKind =
  "firewall" | "switch" | "virtual_switch" | "host" | "unknown";

export interface PerObserverDirectionStats {
  observerKey: string;
  observerLabel: string;
  nodeKind: ObserverNodeKind;
  sourceFamily: ObserverSourceFamily;
  sourcetype: string;
  forwardObservations: number;
  reverseObservations: number;
  directionRole: ObserverDirectionRole;
  firewallAllowForwardCount: number;
  firewallAllowReverseCount: number;
  firewallBidirectionalConfirmed: boolean;
  /** True when FTD responder counters were absent, so return traffic is unknown. */
  firewallReturnUnknown: boolean;
  samplingRateReported?: number | null;
  crossSensorSummed: false;
  limitations: string[];
}

export interface AsymmetricFirewallFinding {
  kind: "asymmetric_firewall";
  observerKey: string;
  observerLabel: string;
  sourcetype: string;
  directionObserved: "forward" | "reverse";
  missingDirection: "reverse" | "forward";
  isDropClaim: false;
  severity: "attention";
  summary: string;
  limitations: string[];
}

export interface EcmpCandidateShare {
  observer: string;
  observations: number;
  share: number;
}

export interface EcmpPolarizationFinding {
  kind: "ecmp_polarization";
  hopLabel: string;
  dominantObserver: string;
  dominantShare: number;
  sourceFamily: ObserverSourceFamily;
  sourcetype: string;
  candidates: EcmpCandidateShare[];
  isFault: false;
  severity: "advisory";
  summary: string;
  limitations: string[];
}

export interface HopRoutingDiagnosticAnnotation {
  coverage: "covered" | "not_covered";
  asymmetricFirewallFlags: AsymmetricFirewallFinding[];
  ecmpPolarizationFlags: EcmpPolarizationFinding[];
  badges: string[];
  crossSensorSummed: false;
  packetOrderProven: false;
  summary: string;
  limitations: string[];
}

export interface AsymmetricRoutingOptions extends DiagnosticScopeOptions {
  src: string;
  dst: string;
  /** Fraction in (0.5, 1] above which one equal-cost candidate is flagged as polarized (default 0.8). */
  ecmpDominanceThreshold?: number;
  /** Minimum observations within a single observer family before polarization is evaluated (default 5). */
  minObservationsForPolarization?: number;
  /** Optional explicit equal-cost candidate groups (device IDs or labels). */
  ecmpCandidateGroups?: Array<{
    groupLabel: string;
    candidates: readonly string[];
  }>;
}

export interface AsymmetricRoutingAuditResult {
  status:
    | "asymmetric_firewall"
    | "ecmp_polarization"
    | "asymmetric_and_polarized"
    | "symmetric_observed"
    | "partial"
    | "not_covered";
  hops: DiagnosticTraceHop[];
  observers: PerObserverDirectionStats[];
  asymmetricFirewallFindings: AsymmetricFirewallFinding[];
  ecmpPolarizationFindings: EcmpPolarizationFinding[];
  forwardObserverCount: number;
  reverseObserverCount: number;
  crossSensorSummed: false;
  packetOrderProven: false;
  summary: string;
  limitations: string[];
}

export interface DiagnosticTraceHop extends TraceHop {
  mtuAudit?: HopMtuAnnotation;
  routingDiagnostics?: HopRoutingDiagnosticAnnotation;
}
