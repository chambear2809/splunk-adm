import type { TraceHop } from "../../data/pathTrace";

export type GnmiTransportMode = "dial_in" | "gnmireverse";

export type GnmiVendor =
  "arista" | "juniper" | "nokia" | "sonic" | "cisco" | "unknown";

export type GnmiQualificationStatus = "qualified_pilot" | "unqualified";

export type GnmiFamily =
  "interface_counters" | "bgp_neighbor" | "transceiver_dom" | "qos_queue";

export interface GnmiContextRequest {
  scope?: string;
  earliest?: number;
  latest?: number;
  /** Maximum sample age in seconds before expiring (defaults to 30s). */
  maxSampleAge?: number;
}

export interface GnmiSearchOptions {
  index: string;
  scope: string;
  family: GnmiFamily;
  earliest: number;
  latest: number;
  maxRows?: number;
  authority?: string;
  interfaceName?: string;
  transport?: GnmiTransportMode;
  mode?: "mstats" | "events";
}

export interface GnmiBoundedSearch {
  search: string;
  earliest: number;
  latest: number;
}

export interface GnmiCounterSample {
  value: number;
  sampledAt: number;
}

export interface GnmiOperStatusSample {
  value: string;
  sampledAt: number;
}

export interface GnmiInterfaceHealthSample {
  interface: string;
  ifIndex?: string;
  authority: string;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  qualification: GnmiQualificationStatus;
  operStatus?: GnmiOperStatusSample;
  counters: Record<string, GnmiCounterSample>;
}

export interface GnmiBgpNeighborSample {
  authority: string;
  networkInstance: string;
  peerAddress: string;
  peerAs?: number;
  localAs?: number;
  sessionState?: string;
  receivedPrefixes?: number;
  sentPrefixes?: number;
  establishedTransitions?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  qualification: "unqualified";
}

export interface GnmiTransceiverDomSample {
  authority: string;
  component: string;
  interface?: string;
  channel?: number;
  inputPowerDbm?: number;
  outputPowerDbm?: number;
  laserBiasMa?: number;
  temperatureC?: number;
  supplyVoltageV?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  qualification: "unqualified";
}

export interface GnmiQosQueueSample {
  authority: string;
  interface: string;
  queueName: string;
  ifIndex?: string;
  droppedPkts?: number;
  droppedOctets?: number;
  transmitPkts?: number;
  transmitOctets?: number;
  sampledAt: number;
  vendor: GnmiVendor;
  transport: GnmiTransportMode;
  qualification: "unqualified";
}

export interface GnmiNormalizationResult {
  interfaces: GnmiInterfaceHealthSample[];
  bgpNeighbors: GnmiBgpNeighborSample[];
  transceiverDom: GnmiTransceiverDomSample[];
  qosQueues: GnmiQosQueueSample[];
  ambiguousKeys: string[];
  rejectedCount: number;
  staleCount: number;
  warnings: string[];
  maturity: "alpha";
  tlsRequiredNote: string;
}

export interface GnmiHopTelemetry {
  qualification: GnmiQualificationStatus;
  maturity: "alpha";
  vendors: GnmiVendor[];
  transports: GnmiTransportMode[];
  bgpNeighbors: GnmiBgpNeighborSample[];
  transceiverDom: GnmiTransceiverDomSample[];
  qosQueues: GnmiQosQueueSample[];
  note: string;
}

export interface GnmiAnnotatedTraceHop extends TraceHop {
  gnmiTelemetry?: GnmiHopTelemetry;
}

export interface GnmiTlsPolicyConfig {
  environment: "production" | "lab";
  tlsEnabled: boolean;
  insecure?: boolean;
  insecureSkipVerify?: boolean;
  caFile?: string;
  certFile?: string;
  keyFile?: string;
}
