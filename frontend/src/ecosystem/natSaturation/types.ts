import type { ObserverMapping } from "../../data/evidenceConfig";
import type { SupplementalResult } from "../../data/supplementalEvidence";
import type { SourceIdentity } from "../shared";

export type NatSaturationSource =
  | "asa_nat"
  | "pan_session"
  | "fortigate_session"
  | "f5_snat"
  | "aws_natgw"
  | "sc4snmp_session";

export type NatSignalKind =
  | "nat_port_exhaustion"
  | "session_table_saturation"
  | "conserve_mode"
  | "snmp_session_gauge";

export type NatSaturationStatus =
  "ok" | "attention" | "not_covered" | "none_observed" | "unknown";

export type NatAddressField = "src_ip" | "dest_ip" | "xlate_ip";

export interface NatGatewayObserverMapping extends ObserverMapping {
  account_id?: string;
  region?: string;
}

export interface NatSaturationEventContract extends SourceIdentity {
  source: "nat_saturation";
  natSource: Exclude<NatSaturationSource, "sc4snmp_session">;
  vendor: string;
  producer: string;
  splunkbaseId: string;
  observerKind: "nat_gateway";
  qualified: false;
  projection: readonly string[];
  columns: readonly string[];
  oversized: string;
}

export interface NatSaturationMstatsContract extends SourceIdentity {
  source: "nat_saturation";
  natSource: "sc4snmp_session";
  vendor: string;
  producer: string;
  splunkbaseId: string;
  observerKind: "nat_gateway";
  qualified: false;
  metrics: readonly {
    metric: string;
    agg: "latest" | "max" | "avg";
    alias: string;
  }[];
  dimensions: readonly string[];
  rankBy: string;
}

export type NatSaturationContract =
  NatSaturationEventContract | NatSaturationMstatsContract;

export interface NatSaturationObservation {
  schemaVersion: 1;
  source: "nat_saturation";
  natSource: NatSaturationSource;
  vendor: string;
  sourcetype: string;
  authority: string;
  observerKind: "nat_gateway";
  scope: string;
  signalKind: NatSignalKind;
  status: "ok" | "attention" | "unknown";
  device?: string;
  virtualContext?: string;
  poolName?: string;
  metricName: string;
  metricUnit: string;
  activeCount?: number;
  peakCount?: number;
  limitCount?: number;
  utilizationPct?: number;
  errorCount?: number;
  cpuPct?: number;
  storageUsed?: number;
  statistic?: string;
  periodSeconds?: number;
  honestMeaning: string;
  matchedAddressFields?: NatAddressField[];
  observerContext: { label: string; value: string }[];
  eventTime: number;
  rowTime: number;
  indexedTime: number;
  index: string;
  eventFingerprint?: string;
  attribution: "context_only";
  attributionReason: string;
  limitations: string[];
}

export interface NatSaturationSourceSummary {
  natSource: NatSaturationSource;
  label: string;
  vendor: string;
  splunkbaseId: string;
  status: NatSaturationStatus;
  /** True when caps, rejections, oversized rows, or non-complete state make counts/absence a lower bound. */
  lowerBound: boolean;
  exhaustionEvents: number;
  saturationAlerts: number;
  maxUtilizationPct?: number;
  maxActiveCount?: number;
  result: SupplementalResult<NatSaturationObservation>;
}

export interface NatSaturationInvestigation {
  schemaVersion: 1;
  capturedAt: number;
  sources: NatSaturationSourceSummary[];
  coverage: string[];
}
