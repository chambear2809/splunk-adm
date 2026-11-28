import type { ObserverMapping } from "../../data/evidenceConfig";
import type { SupplementalResult } from "../../data/supplementalEvidence";
import type { SourceIdentity } from "../shared";

export type CloudTransitSource =
  | "aws_dx"
  | "aws_tgw"
  | "aws_natgw"
  | "azure_expressroute"
  | "azure_vwan"
  | "gcp_cloud_router"
  | "gcp_interconnect";

export type CloudTransitProvider = "aws" | "azure" | "gcp";

export type CloudTransitSignalKind =
  | "bgp_state"
  | "blackhole_drop"
  | "port_exhaustion"
  | "link_state"
  | "throughput";

export type CloudTransitStatus =
  "ok" | "attention" | "not_covered" | "none_observed" | "unknown";

/**
 * Extended observer-scope mapping including hybrid cloud transit context fields
 * (`subscription_id`, `gcp_project_id`, `transit_resource_id`). Always labelled
 * context only; never used as endpoint identity.
 */
export interface CloudTransitObserverMapping extends ObserverMapping {
  subscription_id?: string;
  gcp_project_id?: string;
  transit_resource_id?: string;
}

export interface CloudTransitContract extends SourceIdentity {
  source: "cloud_transit";
  transitSource: CloudTransitSource;
  provider: CloudTransitProvider;
  namespace: string;
  producer: string;
  splunkbaseId: string;
  qualified: false;
  projection: readonly string[];
  columns: readonly string[];
  oversized: string;
}

export interface CloudTransitObservation {
  schemaVersion: 1;
  source: "cloud_transit";
  transitSource: CloudTransitSource;
  provider: CloudTransitProvider;
  sourcetype: string;
  authority: string;
  observerKind: "cloud_transit";
  scope: string;
  recordShape: string;
  signalKind: CloudTransitSignalKind;
  status: "ok" | "attention" | "unknown";
  namespace: string;
  metricName: string;
  metricValue: number;
  metricUnit: string;
  utilizationPct?: number;
  allocatedPorts?: number;
  statistic?: string;
  periodSeconds?: number;
  bgpState?: "up" | "down" | "unknown";
  honestMeaning: string;
  resource: {
    id: string;
    subResourceId?: string;
  };
  observerContext: { label: string; value: string }[];
  eventTime: number;
  rowTime: number;
  indexedTime: number;
  index: string;
  eventFingerprint: string;
  attribution: "context_only";
  attributionReason: string;
  limitations: string[];
}

export interface CloudTransitSourceSummary {
  transitSource: CloudTransitSource;
  provider: CloudTransitProvider;
  label: string;
  status: CloudTransitStatus;
  /** True when caps, rejections, oversized rows, or non-complete state make counts/absence a lower bound. */
  lowerBound: boolean;
  bgpUpCount: number;
  bgpDownCount: number;
  blackholeDropEvents: number;
  portExhaustionEvents: number;
  result: SupplementalResult<CloudTransitObservation>;
}

export interface CloudTransitInvestigation {
  schemaVersion: 1;
  capturedAt: number;
  sources: CloudTransitSourceSummary[];
  coverage: string[];
}
