import type { TraceHop } from "../../data/pathTrace";

export type IntersightFabricId = "A" | "B";

export interface IntersightPinSearchOptions {
  index: string;
  hostMacs: readonly string[];
  earliest: number;
  latest: number;
  maxRows: number;
}

export interface IntersightAttachOptions {
  scope: string;
  earliest: number;
  latest: number;
}

export type IntersightCoverageStatus =
  "covered" | "partial" | "not_covered" | "ambiguous_mac";

export type IntersightRedundancyStatus =
  "dual_fabric" | "single_fabric" | "partial" | "not_covered";

export interface IntersightRedundancyFlag {
  status: "single_fabric";
  presentFabric: IntersightFabricId;
  missingFabric: IntersightFabricId;
  blastRadiusSeverity: "outage";
  risk: "outage_risk";
  degraded: true;
  reason: string;
}

export interface IntersightPinDetail {
  vmnic?: string;
  mac: string;
  switchId: IntersightFabricId;
  slotId?: number;
  portId?: number;
  portChannelId?: number;
  portChannelName?: string;
  physicalPortDn?: string;
  switchProfileName?: string;
  clusterProfileName?: string;
}

export interface IntersightHopAnnotation {
  coverage: IntersightCoverageStatus;
  redundancy: IntersightRedundancyStatus;
  singleFabricFlag?: IntersightRedundancyFlag;
  fabrics: IntersightFabricId[];
  pins: IntersightPinDetail[];
  /** Inventory pinning never establishes packet observation or traffic delivery. */
  basis: "inventory_pinning";
  reason?: string;
}

export interface IntersightTraceHop extends TraceHop {
  intersight?: IntersightHopAnnotation;
}
