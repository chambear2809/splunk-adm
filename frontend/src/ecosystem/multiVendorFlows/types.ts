import type { EvidenceWindow, SupplementalSource } from "../../data/evidence";
import type { SupplementalResult } from "../../data/supplementalEvidence";
import type { Endpoint, SourceIdentity } from "../shared";

export type MultiVendorFirewallSource =
  "juniper_traffic" | "checkpoint_traffic" | "nsx_dfw_traffic";

export type MultiVendorCompatSource =
  "pan_traffic_v4" | "fortigate_traffic_v16";

export type MultiVendorAddressField =
  | "original_source"
  | "original_destination"
  | "translated_source"
  | "translated_destination";

export type MultiVendorPolicyDecision = "allow" | "deny" | "not_reported";

export type MultiVendorStatus =
  "ok" | "attention" | "not_covered" | "none_observed" | "unknown";

export type MultiVendorEndpoint = Endpoint;

export interface MultiVendorContract extends SourceIdentity {
  source: MultiVendorFirewallSource;
  label: string;
  producer: string;
  splunkbaseId: string;
  observerKind: string;
  sourcetypes: readonly string[];
  qualified: false;
  /** SPL expression per projected `fw_*` column. */
  expressions: Partial<Record<string, string>>;
  /** Columns required to consider an extracted row parseable. */
  required: readonly string[];
  actions: Readonly<
    Record<string, readonly [MultiVendorPolicyDecision, string]>
  >;
}

export interface MultiVendorTrafficObservation {
  schemaVersion: 1;
  source: SupplementalSource;
  compatProfile?: MultiVendorCompatSource;
  sourcetype: string;
  /** Splunk host mapped to one verified observer; not a device identity proof. */
  authority: string;
  observerKind: string;
  /** Operator-attested routing scope; not an access-control boundary. */
  scope: string;
  device: { serial?: string; name?: string; virtualSystem?: string };
  logType: string;
  logSubtype: string;
  sessionId?: string;
  rule?: string;
  application?: string;
  protocol: string;
  /** Reported (pre-NAT) tuple. Original source is the session initiator as logged. */
  original: { source: MultiVendorEndpoint; destination: MultiVendorEndpoint };
  /**
   * Same-event translation evidence. A translated address is never used as
   * endpoint identity and is not a separate packet hop.
   */
  translated?: {
    source?: MultiVendorEndpoint;
    destination?: MultiVendorEndpoint;
    disposition?: string;
    natFlag?: boolean;
  };
  interfaces: {
    ingress?: string;
    egress?: string;
    sourceZone?: string;
    destinationZone?: string;
  };
  vendorAction: string;
  policyDecision: MultiVendorPolicyDecision;
  actionMeaning: string;
  sessionEndReason?: string;
  /** Session counters belong to this record only; never summed across observers. */
  counters: {
    bytes?: number;
    bytesSent?: number;
    bytesReceived?: number;
    packets?: number;
    packetsSent?: number;
    packetsReceived?: number;
  };
  repeatCount?: number;
  interval: EvidenceWindow;
  intervalBasis:
    | "reported_session_start_and_elapsed"
    | "log_time_minus_duration"
    | "log_time_only";
  eventTime: number;
  rowTime: number;
  indexedTime: number;
  inferredZoneOffsetSeconds?: number;
  index: string;
  eventFingerprint: string;
  matchedAddressFields: MultiVendorAddressField[];
  attribution: "context_only";
  attributionReason: string;
  limitations: string[];
}

export interface MultiVendorDecisionSummary {
  allow: number;
  deny: number;
  notReported: number;
  /** Visible records only; a capped or partial result is a lower bound. */
  lowerBound: boolean;
}

export interface MultiVendorSourceSummary {
  source: MultiVendorFirewallSource;
  label: string;
  splunkbaseId: string;
  status: MultiVendorStatus;
  decisions: MultiVendorDecisionSummary;
  result: SupplementalResult<MultiVendorTrafficObservation>;
}

export interface MultiVendorInvestigation {
  schemaVersion: 1;
  capturedAt: number;
  sources: MultiVendorSourceSummary[];
  coverage: string[];
}
