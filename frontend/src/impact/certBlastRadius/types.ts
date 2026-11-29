import type { GraphEdge, GraphNode } from "../../graph";
import type { ImpactConversation } from "../classify";

export type CertGraphSlice = {
  nodes: readonly GraphNode[];
  edges: readonly GraphEdge[];
};

export type CertSourceKind =
  "stream_tcp" | "cisco_ise" | "otel_tls_check" | "f5_icontrol";

export type CertSeverity = "critical" | "warning" | "info" | "not_covered";

export type CertCoverageState =
  "covered" | "partial" | "not_covered" | "unknown";

export interface CertExpirySearchOptions {
  source: CertSourceKind;
  index: string;
  earliest?: number;
  latest?: number;
  maxRows?: number;
  destIp?: string;
  destPort?: number;
  sni?: string;
  nasIp?: string;
  /**
   * Explicit qualification gate. Unqualified sources (`otel_tls_check`,
   * `f5_icontrol`) always fail closed regardless of this flag.
   */
  schemaQualified?: boolean;
}

export interface IseRowExpansionSearchOptions {
  index: string;
  earliest: number;
  latest: number;
  nasIp?: string;
  nasPortId?: string;
  messageCode?: string;
  maxRows?: number;
  /** Must be explicitly true; identity fields are never included in overview queries. */
  includeRowExpansion: true;
}

export interface NormalizedCertRecord {
  id: string;
  source: CertSourceKind;
  sourcetype: string;
  qualified: boolean;
  coverage: "covered" | "not_covered";
  certSubject?: string;
  certCommonName?: string;
  certIssuer?: string;
  certNotAfter?: string;
  daysRemaining?: number;
  expired: boolean;
  selfSigned: boolean;
  sni?: string;
  destIp?: string;
  destPort?: number;
  nasIp?: string;
  nasPortId?: string;
  failureReason?: string;
  messageCode?: string;
  openSslError?: string;
  eapAuth?: string;
  tlsVersion?: string;
  host?: string;
  indexName?: string;
  lastSeen?: number;
}

export interface PresentingIdentity {
  kind: "vip" | "sni" | "dest" | "nas" | "subject";
  label: string;
  ip?: string;
  port?: number;
  sni?: string;
  subject?: string;
  nasIp?: string;
  nasPortId?: string;
}

export interface DependentAppImpact {
  app: string;
  nodeIds: string[];
  vips: string[];
  basis:
    | "vip_target"
    | "sni_match"
    | "dest_endpoint"
    | "nas_infrastructure"
    | "conversation";
  detail: string;
}

export interface CertVipMapping {
  vipIp: string;
  vipPort?: number;
  vipLabel?: string;
  sni?: string;
  apps: readonly string[];
  nodeId?: string;
}

export type CertImpactGraphInput =
  | CertGraphSlice
  | readonly ImpactConversation[]
  | {
      graph?: CertGraphSlice;
      conversations?: readonly ImpactConversation[];
      vips?: readonly CertVipMapping[];
    };

export interface CertBlastRadiusThresholds {
  criticalDays: number;
  warningDays: number;
}

export interface UnqualifiedCertSource {
  source: CertSourceKind;
  status: "not_covered";
  reason: string;
}

export interface UnavailableCertSource {
  source: CertSourceKind;
  status: "unavailable";
  reason: string;
}

export interface CertBlastRadiusItem {
  cert: NormalizedCertRecord;
  daysRemaining: number | undefined;
  presentingIdentity: PresentingIdentity;
  dependentApps: DependentAppImpact[];
  dependentVips: string[];
  severity: CertSeverity;
  statement: string;
}

export interface CertBlastRadiusCounts {
  critical: number;
  warning: number;
  info: number;
  notCovered: number;
  affectedApps: number;
  affectedVips: number;
}

export interface CertBlastRadiusResult {
  coverage: CertCoverageState;
  items: CertBlastRadiusItem[];
  unqualifiedSources: UnqualifiedCertSource[];
  unavailableSources: UnavailableCertSource[];
  counts: CertBlastRadiusCounts;
  summary: string;
  caveats: string[];
}

export interface IseRowExpansionIdentity {
  user?: string;
  userName?: string;
  originalUserName?: string;
  srcUser?: string;
  callingStationId?: string;
  srcMac?: string;
}
