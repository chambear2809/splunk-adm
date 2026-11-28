import { EVIDENCE_LIMITS, isObject, literal, normalizeIp } from "./evidence";
import { FORBIDDEN_SENSITIVE_FIELDS } from "../protocols/shared/fields";

export const SFLOW_PROFILE_ID = "sflow_switch" as const;
export const NSX_IPFIX_PROFILE_ID = "vmware_nsx_ipfix" as const;

export const SFLOW_SOURCETYPE = "stream:sflow" as const;
export const NSX_IPFIX_SOURCETYPE = "stream:netflow" as const;

/**
 * Arista Telemetry TA (Splunkbase 1918 v2.0.2) and VMware NSX Add-on
 * (Splunkbase 6805 v1.0.5) are pending authenticated download in
 * research/package-manifest.json and are not extracted yet. Their proprietary
 * sourcetypes and fields stay unqualified until archive inspection and live readback.
 */
export const ARISTA_1918_SCHEMA_QUALIFIED = false as const;
export const NSX_6805_SCHEMA_QUALIFIED = false as const;

export const SFLOW_DEFAULT_MAX_ROWS = 256;

const SENSITIVE_SFLOW_EXCLUSION_RE =
  /^(?:_raw|.*_url|.*_user|user(?:_name|_id)?|cookie|password|passwd|login|authorization|payload|raw_packet|varbind_list|community)$/i;

/**
 * Core fields grounded in
 * research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow
 * and Wire Data 8.1.6 default/props.conf ([source::stream:*]).
 */
export const SFLOW_CORE_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "timestamp",
  "endtime",
  "sflow_version",
  "seqnumber",
  "exporter_ip",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "src_mac",
  "dest_mac",
  "protoid",
  "ip_len",
  "tcp_flags",
  "tos",
  "type",
  "code",
  "packets",
  "time_taken",
  "orig_frame_len",
  "sflow_sampling_rate",
  "sflow_sample_pool",
  "sflow_dropped_pkts",
  "sflow_input_itf_index",
  "sflow_output_itf_index",
  "input_snmpidx",
  "output_snmpidx",
  "interface_name",
  "interface_index",
  "src_vlan",
  "dest_vlan",
  "vlan_id",
] as const;

/**
 * Optional BGP/routing, MPLS, and Ethernet PHY error fields present in
 * research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/sflow.
 * Projected only when present in the active Stream sFlow schema.
 */
export const SFLOW_OPTIONAL_ROUTING_AND_PHY_FIELDS = [
  "next_hop_address",
  "router_as_num",
  "peer_as_num",
  "dest_path_as_nums",
  "gateway_communities",
  "route_local_pref",
  "mpls_in_label",
  "mpls_out_label",
  "dot3_stats_fcs_errs",
  "dot3_stats_symbol_errors",
] as const;

export const SFLOW_BGP_MPLS_FIELDS = [
  "next_hop_address",
  "router_as_num",
  "peer_as_num",
  "dest_path_as_nums",
  "gateway_communities",
  "route_local_pref",
  "mpls_in_label",
  "mpls_out_label",
] as const;

/**
 * Complete safe allowlist of enabled fields from the extracted Stream 8.1.6
 * sFlow schema (default/streams/sflow) plus Wire Data timestamp/endtime and
 * Splunk metadata. URI/URL and user-identity fields are strictly omitted.
 */
export const EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS: ReadonlySet<string> =
  new Set([
    ...SFLOW_CORE_PROJECTED_FIELDS,
    ...SFLOW_OPTIONAL_ROUTING_AND_PHY_FIELDS,
    "src_sysnum",
    "dest_sysnum",
    "sflow_header_protocol",
    "stripped_octets",
    "ethernet_pkt_type",
    "interface_type",
    "interface_speed",
    "interface_direction",
    "interface_status",
    "interface_input_octets",
    "interface_input_pkts",
    "interface_input_multi_pkts",
    "interface_input_broad_pkts",
    "interface_input_discard_pkts",
    "interface_input_errors",
    "interface_input_unk_proto_pkts",
    "interface_output_octets",
    "interface_output_pkts",
    "interface_output_multi_pkts",
    "interface_output_broad_pkts",
    "interface_output_discard_pkts",
    "interface_output_errors",
    "interface_promiscuous_mode",
    "dot3_stats_alignment_errs",
    "dot3_stats_single_collision_frames",
    "dot3_stats_multi_collision_frames",
    "dot3_stats_sqe_test_errors",
    "dot3_stats_deferred_transmissions",
    "dot3_stats_late_collisions",
    "dot3_stats_excessive_collisions",
    "dot3_stats_internal_mac_tranmit_errors",
    "dot3_stats_carrier_sense_errors",
    "dot3_stats_frame_too_longs",
    "dot3_stats_internal_mac_receive_errors",
    "vlan_octets",
    "vlan_ucast_pkts",
    "vlan_multi_cast_pkts",
    "vlan_broad_cast_pkts",
    "vlan_discards",
    "cpu_util_5s",
    "cpu_util_1m",
    "cpu_util_5m",
    "total_mem",
    "free_mem",
    "dest_vlan_priority",
    "src_vlan_priority",
    "src_charset",
    "dest_charset",
    "url_direction",
    "http_host",
    "nat_src_ip",
    "nat_dest_ip",
    "tunnel_name",
    "tunnel_id",
    "tunnel_cos",
    "vc_inst_name",
    "vc_inst_id",
    "vc_label_cos",
    "mpls_ftn_desc",
    "mpls_ftn_mask",
    "stripped_vlan_tags",
    "sflow_elements",
    "event_name",
  ]);

/**
 * Standard IPFIX fields grounded in
 * research/extracted/splunk-app-for-stream_816/splunk_app_stream/default/streams/netflow
 * for the vmware_nsx_ipfix Stream IPFIX profile.
 */
export const NSX_IPFIX_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "timestamp",
  "endtime",
  "netflow_version",
  "seqnumber",
  "exporter_ip",
  "observation_domain_id",
  "flow_id",
  "flow_dir",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "src_mac",
  "dest_mac",
  "protoid",
  "tos",
  "tcp_flags",
  "bytes",
  "packets",
  "time_taken",
  "exporter_sampling_interval",
  "exporter_sampling_mode",
  "input_snmpidx",
  "output_snmpidx",
  "ingress_interface",
  "egress_interface",
  "ingress_vlan",
  "egress_vlan",
  "layer2_segment_id",
  "virtual_station_itf_id",
  "virtual_station_itf_name",
  "virtual_station_uuid",
  "virtual_station_name",
] as const;

export type SflowSourceKind = "stream_sflow" | "arista_1918";
export type NsxIpfixSourceKind = "stream_ipfix" | "nsx_6805";

export interface BuildSflowSearchOptions {
  index: string;
  sourceKind?: SflowSourceKind;
  maxRows?: number;
  schemaQualified?: boolean;
  schemaFields?: readonly string[] | ReadonlySet<string>;
  exporterIp?: string;
  device?: string;
  srcIp?: string;
  destIp?: string;
  port?: number;
  aristaSourcetype?: string;
  aristaFields?: readonly string[];
}

export interface BuildNsxIpfixSearchOptions {
  index: string;
  sourceKind?: NsxIpfixSourceKind;
  maxRows?: number;
  schemaQualified?: boolean;
  exporterIp?: string;
  observationDomainId?: string;
  device?: string;
  srcIp?: string;
  destIp?: string;
  port?: number;
  nsxSourcetype?: string;
  nsxFields?: readonly string[];
}

export type SflowSearchPlan =
  | {
      status: "ok";
      profileId: typeof SFLOW_PROFILE_ID;
      sourceKind: SflowSourceKind;
      spl: string;
      projectedFields: readonly string[];
      limitations: string[];
    }
  | {
      status: "not_covered";
      profileId: typeof SFLOW_PROFILE_ID;
      sourceKind: "arista_1918";
      reason: string;
      limitations: string[];
    };

export type NsxIpfixSearchPlan =
  | {
      status: "ok";
      profileId: typeof NSX_IPFIX_PROFILE_ID;
      sourceKind: NsxIpfixSourceKind;
      spl: string;
      projectedFields: readonly string[];
      limitations: string[];
    }
  | {
      status: "not_covered";
      profileId: typeof NSX_IPFIX_PROFILE_ID;
      sourceKind: "nsx_6805";
      reason: string;
      limitations: string[];
    };

export interface NormalizeSflowOptions {
  sourceKind?: SflowSourceKind;
  profileId?: typeof SFLOW_PROFILE_ID;
  scope?: string;
  schemaQualified?: boolean;
  inputCapped?: boolean;
  maxRows?: number;
}

export interface SflowCoverageMetadata {
  capped: boolean;
  maxRows?: number;
  samplingRateReported: boolean;
  crossSensorSummed: false;
  note: string;
}

export interface SflowObservation {
  schemaVersion: 1;
  status: "ok";
  profileId: typeof SFLOW_PROFILE_ID;
  sourceKind: SflowSourceKind;
  sourcetype: string;
  sensorKey: string;
  exporterIp: string;
  host?: string;
  scope?: string;
  timestamp?: string;
  endtime?: string;
  eventTime?: number;
  sflowVersion?: number;
  seqnumber?: number;
  srcIp: string;
  destIp: string;
  srcPort?: number;
  destPort?: number;
  srcMac?: string;
  destMac?: string;
  protoId?: number;
  tcpFlags?: number;
  tos?: number;
  icmpType?: number;
  icmpCode?: number;
  sflowSamplingRate: number | null;
  samplingBasis: "sampled_estimate";
  countLabel: string;
  metricsAuthoritative: false;
  packetAccurateBytes: false;
  mergeableWithNetflowOrHubble: false;
  rawPackets?: number;
  estimatedPackets?: number;
  origFrameLen?: number;
  ipLen?: number;
  estimatedBytes?: number;
  samplePool?: number;
  droppedPkts?: number;
  inputItfIndex?: number;
  outputItfIndex?: number;
  interfaceName?: string;
  srcVlan?: number;
  destVlan?: number;
  vlanId?: number;
  nextHopAddress?: string;
  routerAsNum?: number;
  peerAsNum?: number;
  destPathAsNums?: string;
  gatewayCommunities?: string;
  routeLocalPref?: number;
  mplsInLabel?: string;
  mplsOutLabel?: string;
  dot3StatsFcsErrs?: number;
  dot3StatsSymbolErrors?: number;
  coverage: SflowCoverageMetadata;
  limitations: string[];
}

export interface SflowNotCoveredObservation {
  schemaVersion: 1;
  status: "not_covered";
  profileId: typeof SFLOW_PROFILE_ID;
  sourceKind: "arista_1918";
  reason: string;
  samplingBasis: "sampled_estimate";
  metricsAuthoritative: false;
  packetAccurateBytes: false;
  mergeableWithNetflowOrHubble: false;
  limitations: string[];
}

export interface SflowRejectedObservation {
  schemaVersion: 1;
  status: "rejected";
  profileId: typeof SFLOW_PROFILE_ID;
  reason: string;
  samplingBasis: "sampled_estimate";
  metricsAuthoritative: false;
  packetAccurateBytes: false;
  mergeableWithNetflowOrHubble: false;
  limitations: string[];
}

export type SflowObservationResult =
  SflowObservation | SflowNotCoveredObservation | SflowRejectedObservation;

export interface SflowSensorBucket {
  profileId: typeof SFLOW_PROFILE_ID;
  sensorKey: string;
  exporterIp: string;
  host?: string;
  srcIp: string;
  destIp: string;
  srcPort?: number;
  destPort?: number;
  protoId?: number;
  samplingRates: number[];
  samplingBasis: "sampled_estimate";
  countLabel: string;
  metricsAuthoritative: false;
  packetAccurateBytes: false;
  crossSensorSummed: false;
  observationCount: number;
  sampledPacketsTotal: number;
  estimatedPacketsTotal?: number;
  estimatedBytesTotal?: number;
  capped: boolean;
  limitations: string[];
}

function isExcludedFieldName(field: string): boolean {
  const normalized = field.trim().toLowerCase();
  if (!normalized) return true;
  if (FORBIDDEN_SENSITIVE_FIELDS.has(normalized)) return true;
  if (SENSITIVE_SFLOW_EXCLUSION_RE.test(normalized)) return true;
  return false;
}

function validateSafeFieldName(field: string): string {
  const trimmed = field.trim();
  if (!/^[A-Za-z_][A-Za-z0-9_.]*$/.test(trimmed)) {
    throw new Error(`Invalid sFlow field identifier "${field}".`);
  }
  if (isExcludedFieldName(trimmed)) {
    throw new Error(
      `Sensitive or raw field "${trimmed}" is strictly excluded from sFlow projections.`,
    );
  }
  return trimmed;
}

function validateCheckedIndex(rawIndex: string): string {
  const idx = literal(rawIndex, 80);
  if (idx === "unconfigured_optional" || idx === "unconfigured_dns") {
    throw new Error(
      `Index selector "${idx}" is fail-closed until configured by an administrator.`,
    );
  }
  if (!/^[a-z][a-z0-9_-]{0,79}$/.test(idx)) {
    throw new Error(
      "Use a lowercase literal index name beginning with a letter.",
    );
  }
  return idx;
}

function clampHeadLimit(maxRows?: number): number {
  const requested =
    maxRows === undefined ? SFLOW_DEFAULT_MAX_ROWS : Math.trunc(maxRows);
  if (!Number.isFinite(requested) || requested < 1) {
    throw new Error("maxRows must be a positive integer.");
  }
  return Math.min(requested, EVIDENCE_LIMITS.input) + 1;
}

function validatePort(port: number | undefined): number | undefined {
  if (port === undefined) return undefined;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Port filter must be an integer between 1 and 65535.");
  }
  return port;
}

function ipCidrWherePredicate(
  column: "exporter_ip" | "src_ip" | "dest_ip",
  rawIp: string,
): string {
  const normalized = normalizeIp(rawIp);
  const candidates = normalized.includes(":")
    ? [normalized]
    : [normalized, "::ffff:" + normalized];
  return (
    "(" +
    candidates
      .map(
        (candidate) =>
          'cidrmatch("' +
          candidate +
          "/" +
          (candidate.includes(":") ? 128 : 32) +
          '",' +
          column +
          ")",
      )
      .join(" OR ") +
    ")"
  );
}

export function resolveProjectedSflowFields(
  schemaFields?: readonly string[] | ReadonlySet<string>,
): string[] {
  const candidateSchema = schemaFields
    ? new Set(
        Array.from(schemaFields, (f) => f.trim()).filter(
          (f) =>
            EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS.has(f) &&
            !isExcludedFieldName(f),
        ),
      )
    : EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS;

  const baseOrder = [
    ...SFLOW_CORE_PROJECTED_FIELDS,
    ...SFLOW_OPTIONAL_ROUTING_AND_PHY_FIELDS,
  ];
  const projected = baseOrder.filter(
    (field) =>
      candidateSchema.has(field) &&
      EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS.has(field) &&
      !isExcludedFieldName(field),
  );

  if (!projected.length) {
    throw new Error(
      "Stream sFlow schema contains no safe allowlisted fields to project.",
    );
  }
  return projected;
}

function assertSplSafety(spl: string): void {
  if (/\|\s*(?:fields|table|rename|foreach|stats)\s+[^|]*\*/i.test(spl)) {
    throw new Error("sFlow SPL must not use wildcard projections.");
  }
  const tableIdx = spl.search(/\|\s*table\b/i);
  const headIdx = spl.search(/\|\s*head\b/i);
  if (headIdx < 0 || tableIdx < 0 || headIdx > tableIdx) {
    throw new Error("sFlow SPL must apply | head before | table.");
  }
  const withoutQuotedLiterals = spl.replace(/=\s*"(?:\\.|[^"\\])*"/g, "=");
  const tokens = withoutQuotedLiterals.match(/[A-Za-z_][A-Za-z0-9_.]*/g) ?? [];
  for (const token of tokens) {
    if (isExcludedFieldName(token)) {
      throw new Error(
        `sFlow SPL references strictly excluded field "${token}".`,
      );
    }
  }
}

export function planSflowBoundedSearch(
  options: BuildSflowSearchOptions,
): SflowSearchPlan {
  const sourceKind: SflowSourceKind = options.sourceKind ?? "stream_sflow";
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);

  if (sourceKind === "arista_1918") {
    const qualified =
      options.schemaQualified === true &&
      typeof options.aristaSourcetype === "string" &&
      options.aristaSourcetype.trim().length > 0 &&
      Array.isArray(options.aristaFields) &&
      options.aristaFields.length > 0;
    if (!qualified) {
      return {
        status: "not_covered",
        profileId: SFLOW_PROFILE_ID,
        sourceKind: "arista_1918",
        reason:
          "not_covered: Arista Telemetry TA (Splunkbase 1918) sFlow schema is unqualified until archive inspection and live readback; refusing to invent field names.",
        limitations: [
          "Arista Telemetry TA (Splunkbase 1918 v2.0.2) is pending archive extraction; proprietary sFlow/LANZ field names are unqualified.",
          "Standard Arista EOS sFlow sent via Splunk Stream netflowReceiver.N.decoder=sflow uses sourceKind stream_sflow (sourcetype stream:sflow).",
        ],
      };
    }

    const aristaSourcetype = literal(options.aristaSourcetype!.trim(), 128);
    const projectedFields = Array.from(
      new Set(options.aristaFields!.map(validateSafeFieldName)),
    );
    const predicates: string[] = [
      `index="${index}"`,
      `sourcetype="${aristaSourcetype}"`,
    ];
    const wherePredicates: string[] = [];
    if (options.exporterIp) {
      wherePredicates.push(
        ipCidrWherePredicate("exporter_ip", options.exporterIp),
      );
    }
    if (options.device) {
      predicates.push(`host="${literal(options.device, 128)}"`);
    }
    if (options.srcIp) {
      wherePredicates.push(ipCidrWherePredicate("src_ip", options.srcIp));
    }
    if (options.destIp) {
      wherePredicates.push(ipCidrWherePredicate("dest_ip", options.destIp));
    }
    const port = validatePort(options.port);
    if (port !== undefined) {
      predicates.push(`(src_port=${port} OR dest_port=${port})`);
    }
    const whereClause = wherePredicates.length
      ? ` | where ${wherePredicates.join(" AND ")}`
      : "";
    const spl = `search ${predicates.join(" ")}${whereClause} | head ${headLimit} | table ${projectedFields.join(" ")}`;
    assertSplSafety(spl);
    return {
      status: "ok",
      profileId: SFLOW_PROFILE_ID,
      sourceKind: "arista_1918",
      spl,
      projectedFields,
      limitations: [
        "All sFlow counters are sampled estimates governed by sflow_sampling_rate; never sum across sensors or merge with NetFlow/Hubble totals.",
        `Search results are capped at ${headLimit - 1} rows (fetches ${headLimit} to detect truncation).`,
      ],
    };
  }

  const projectedFields = resolveProjectedSflowFields(options.schemaFields);
  const predicates: string[] = [
    `index="${index}"`,
    `sourcetype="${SFLOW_SOURCETYPE}"`,
  ];
  const wherePredicates: string[] = [];
  if (options.exporterIp) {
    wherePredicates.push(
      ipCidrWherePredicate("exporter_ip", options.exporterIp),
    );
  }
  if (options.device) {
    predicates.push(`host="${literal(options.device, 128)}"`);
  }
  if (options.srcIp) {
    wherePredicates.push(ipCidrWherePredicate("src_ip", options.srcIp));
  }
  if (options.destIp) {
    wherePredicates.push(ipCidrWherePredicate("dest_ip", options.destIp));
  }
  const port = validatePort(options.port);
  if (port !== undefined) {
    predicates.push(`(src_port=${port} OR dest_port=${port})`);
  }

  const whereClause = wherePredicates.length
    ? ` | where ${wherePredicates.join(" AND ")}`
    : "";
  const spl = `search ${predicates.join(" ")}${whereClause} | head ${headLimit} | table ${projectedFields.join(" ")}`;
  assertSplSafety(spl);

  return {
    status: "ok",
    profileId: SFLOW_PROFILE_ID,
    sourceKind: "stream_sflow",
    spl,
    projectedFields,
    limitations: [
      "sFlow observations represent sampled packet headers, not exact flow byte totals; retain sflow_sampling_rate per observation.",
      "Never sum sFlow counts across distinct sensors or combine with NetFlow/IPFIX or Hubble totals.",
      `Search results are capped at ${headLimit - 1} rows (fetches ${headLimit} to detect truncation).`,
    ],
  };
}

/**
 * Builds a bounded, allowlisted SPL search for `sflow_switch` (`stream:sflow`
 * or explicitly schema-qualified Arista Telemetry TA 1918 sFlow records).
 * Refuses to invent field names when Arista 1918 is unqualified.
 */
export function buildSflowBoundedSearch(
  options: BuildSflowSearchOptions,
): string {
  const plan = planSflowBoundedSearch(options);
  if (plan.status === "not_covered") {
    throw new Error(plan.reason);
  }
  return plan.spl;
}

export function planNsxIpfixBoundedSearch(
  options: BuildNsxIpfixSearchOptions,
): NsxIpfixSearchPlan {
  const sourceKind: NsxIpfixSourceKind = options.sourceKind ?? "stream_ipfix";
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);

  if (sourceKind === "nsx_6805") {
    const qualified =
      options.schemaQualified === true &&
      typeof options.nsxSourcetype === "string" &&
      options.nsxSourcetype.trim().length > 0 &&
      Array.isArray(options.nsxFields) &&
      options.nsxFields.length > 0;
    if (!qualified) {
      return {
        status: "not_covered",
        profileId: NSX_IPFIX_PROFILE_ID,
        sourceKind: "nsx_6805",
        reason:
          "not_covered: VMware NSX Add-on (Splunkbase 6805) proprietary DFW/syslog schema is unqualified until archive inspection and live readback.",
        limitations: [
          "VMware NSX Add-on (Splunkbase 6805 v1.0.5) is pending archive extraction; proprietary DFW fields are unqualified.",
          "Standard VMware NSX IPFIX ingested via Splunk Stream uses sourceKind stream_ipfix (sourcetype stream:netflow, netflow_version=10).",
        ],
      };
    }

    const nsxSourcetype = literal(options.nsxSourcetype!.trim(), 128);
    const projectedFields = Array.from(
      new Set(options.nsxFields!.map(validateSafeFieldName)),
    );
    const predicates: string[] = [
      `index="${index}"`,
      `sourcetype="${nsxSourcetype}"`,
    ];
    const wherePredicates: string[] = [];
    if (options.exporterIp) {
      wherePredicates.push(
        ipCidrWherePredicate("exporter_ip", options.exporterIp),
      );
    }
    if (options.device) {
      predicates.push(`host="${literal(options.device, 128)}"`);
    }
    const whereClause = wherePredicates.length
      ? ` | where ${wherePredicates.join(" AND ")}`
      : "";
    const spl = `search ${predicates.join(" ")}${whereClause} | head ${headLimit} | table ${projectedFields.join(" ")}`;
    assertSplSafety(spl);
    return {
      status: "ok",
      profileId: NSX_IPFIX_PROFILE_ID,
      sourceKind: "nsx_6805",
      spl,
      projectedFields,
      limitations: [
        `Search results are capped at ${headLimit - 1} rows (fetches ${headLimit} to detect truncation).`,
      ],
    };
  }

  const predicates: string[] = [
    `index="${index}"`,
    `sourcetype="${NSX_IPFIX_SOURCETYPE}"`,
    "netflow_version=10",
  ];
  const wherePredicates: string[] = [];
  if (options.exporterIp) {
    wherePredicates.push(
      ipCidrWherePredicate("exporter_ip", options.exporterIp),
    );
  }
  if (options.observationDomainId !== undefined) {
    if (!/^\d{1,10}$/.test(options.observationDomainId)) {
      throw new Error(
        "observationDomainId must be a non-negative integer string.",
      );
    }
    predicates.push(`observation_domain_id=${options.observationDomainId}`);
  }
  if (options.device) {
    predicates.push(`host="${literal(options.device, 128)}"`);
  }
  if (options.srcIp) {
    wherePredicates.push(ipCidrWherePredicate("src_ip", options.srcIp));
  }
  if (options.destIp) {
    wherePredicates.push(ipCidrWherePredicate("dest_ip", options.destIp));
  }
  const port = validatePort(options.port);
  if (port !== undefined) {
    predicates.push(`(src_port=${port} OR dest_port=${port})`);
  }

  const projectedFields = [...NSX_IPFIX_PROJECTED_FIELDS];
  const whereClause = wherePredicates.length
    ? ` | where ${wherePredicates.join(" AND ")}`
    : "";
  const spl = `search ${predicates.join(" ")}${whereClause} | head ${headLimit} | table ${projectedFields.join(" ")}`;
  assertSplSafety(spl);

  return {
    status: "ok",
    profileId: NSX_IPFIX_PROFILE_ID,
    sourceKind: "stream_ipfix",
    spl,
    projectedFields,
    limitations: [
      "vmware_nsx_ipfix queries standard Stream IPFIX (stream:netflow, netflow_version=10); NSX 6805 enterprise IEs and DFW logs remain unqualified.",
      "Do not sum IPFIX counters across distinct exporters or merge with sFlow/Hubble totals.",
      `Search results are capped at ${headLimit - 1} rows (fetches ${headLimit} to detect truncation).`,
    ],
  };
}

/**
 * Builds a bounded, allowlisted SPL search for `vmware_nsx_ipfix`
 * (`stream:netflow` with `netflow_version=10` and `| head` before `| table`).
 */
export function buildNsxIpfixBoundedSearch(
  options: BuildNsxIpfixSearchOptions,
): string {
  const plan = planNsxIpfixBoundedSearch(options);
  if (plan.status === "not_covered") {
    throw new Error(plan.reason);
  }
  return plan.spl;
}

function scalarText(value: unknown): string | undefined {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed === "" || trimmed === "Null" ? undefined : trimmed;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return undefined;
}

function nonNegativeInt(value: unknown): number | undefined {
  if (Array.isArray(value)) return undefined;
  const text = scalarText(value);
  if (text === undefined || !/^\d+$/.test(text)) return undefined;
  const parsed = Number(text);
  return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
}

function positiveInt(value: unknown): number | undefined {
  const parsed = nonNegativeInt(value);
  return parsed !== undefined && parsed >= 1 ? parsed : undefined;
}

function listOrScalarText(value: unknown): string | undefined {
  if (Array.isArray(value)) {
    const parts = value
      .map((item) => scalarText(item))
      .filter((item): item is string => item !== undefined);
    return parts.length ? parts.join(",") : undefined;
  }
  return scalarText(value);
}

function parseEpoch(value: unknown): number | undefined {
  const text = scalarText(value);
  if (text === undefined) return undefined;
  if (/^\d+(?:\.\d+)?$/.test(text)) {
    const num = Number(text);
    return Number.isFinite(num) && num >= 0 ? num : undefined;
  }
  const ms = Date.parse(text);
  return Number.isFinite(ms) && ms >= 0 ? ms / 1000 : undefined;
}

function samplingEstimateLabel(rate: number | null): string {
  if (rate === null) {
    return "Sampled estimate (sampling rate unreported; not packet-accurate bytes)";
  }
  if (rate === 1) {
    return "Sampled estimate (1:1 reported; sFlow semantics are sampled estimates, not packet-accurate bytes)";
  }
  return `Sampled estimate (1-in-${rate} packet sampling; not packet-accurate bytes)`;
}

function makeRejected(reason: string): SflowRejectedObservation {
  return {
    schemaVersion: 1,
    status: "rejected",
    profileId: SFLOW_PROFILE_ID,
    reason,
    samplingBasis: "sampled_estimate",
    metricsAuthoritative: false,
    packetAccurateBytes: false,
    mergeableWithNetflowOrHubble: false,
    limitations: [reason],
  };
}

/**
 * Normalizes a single sFlow observation row.
 * Labels counts as sampled estimates, preserves `sflow_sampling_rate`,
 * refuses unqualified Arista 1918 records (`not_covered`), and rejects
 * NetFlow/Hubble rows so totals can never merge across sensor families.
 */
export function normalizeSflowObservation(
  row: unknown,
  options: NormalizeSflowOptions = {},
): SflowObservationResult {
  const sourceKind: SflowSourceKind = options.sourceKind ?? "stream_sflow";

  if (sourceKind === "arista_1918" && options.schemaQualified !== true) {
    return {
      schemaVersion: 1,
      status: "not_covered",
      profileId: SFLOW_PROFILE_ID,
      sourceKind: "arista_1918",
      reason:
        "Arista Telemetry TA (Splunkbase 1918) sFlow schema is unqualified until archive inspection and live readback.",
      samplingBasis: "sampled_estimate",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      mergeableWithNetflowOrHubble: false,
      limitations: [
        "Arista Telemetry TA (Splunkbase 1918 v2.0.2) fields are unqualified; adapter refuses to guess proprietary field names.",
      ],
    };
  }

  if (!isObject(row)) {
    return makeRejected("sFlow row must be a JSON object.");
  }

  const sourcetype = scalarText(row.sourcetype) ?? SFLOW_SOURCETYPE;
  if (sourceKind === "stream_sflow" && sourcetype !== SFLOW_SOURCETYPE) {
    return makeRejected(
      `Sourcetypes other than ${SFLOW_SOURCETYPE} (received ${sourcetype}) are rejected and never merged into sFlow totals.`,
    );
  }

  if (
    Array.isArray(row.exporter_ip) ||
    Array.isArray(row.src_ip) ||
    Array.isArray(row.dest_ip)
  ) {
    return makeRejected(
      "Multivalue exporter or endpoint addresses are rejected.",
    );
  }

  const rawExporter = scalarText(row.exporter_ip);
  const rawSrc = scalarText(row.src_ip);
  const rawDest = scalarText(row.dest_ip);
  if (!rawExporter || !rawSrc || !rawDest) {
    return makeRejected(
      "sFlow observation requires exporter_ip, src_ip, and dest_ip.",
    );
  }

  let exporterIp: string;
  let srcIp: string;
  let destIp: string;
  try {
    exporterIp = normalizeIp(rawExporter);
    srcIp = normalizeIp(rawSrc);
    destIp = normalizeIp(rawDest);
  } catch {
    return makeRejected("sFlow observation has an invalid IP literal.");
  }

  const host = scalarText(row.host);
  const sensorKey = host ? `${exporterIp}|${host}` : exporterIp;

  let samplingRate: number | null = null;
  let samplingInvalid = false;
  if (
    row.sflow_sampling_rate !== undefined &&
    row.sflow_sampling_rate !== null &&
    row.sflow_sampling_rate !== ""
  ) {
    const parsedRate = positiveInt(row.sflow_sampling_rate);
    if (parsedRate === undefined) {
      samplingInvalid = true;
    } else {
      samplingRate = parsedRate;
    }
  }

  const rawPackets = nonNegativeInt(row.packets);
  const origFrameLen = nonNegativeInt(row.orig_frame_len);
  const ipLen = nonNegativeInt(row.ip_len);
  const estimatedPackets =
    rawPackets !== undefined && samplingRate !== null
      ? rawPackets * samplingRate
      : undefined;
  const estimatedBytes =
    origFrameLen !== undefined && samplingRate !== null
      ? origFrameLen * (rawPackets ?? 1) * samplingRate
      : undefined;

  let nextHopAddress: string | undefined;
  const rawNextHop = scalarText(row.next_hop_address);
  if (rawNextHop) {
    try {
      nextHopAddress = normalizeIp(rawNextHop);
    } catch {
      nextHopAddress = undefined;
    }
  }

  const capped = Boolean(options.inputCapped);
  const limitations: string[] = [
    "All sFlow packet and byte estimates are sampled estimates, never packet-accurate counters.",
    "Never sum sFlow observations across distinct sensors or merge with NetFlow/IPFIX or Hubble totals.",
  ];
  if (samplingRate === null) {
    limitations.push(
      samplingInvalid
        ? "sflow_sampling_rate was invalid; sampled volume scaling was withheld."
        : "sflow_sampling_rate was absent; sampled volume scaling was withheld.",
    );
  }
  if (capped) {
    limitations.push(
      `Result set hit the search cap${options.maxRows ? ` (${options.maxRows} rows)` : ""}; displayed rows are incomplete.`,
    );
  }

  const inputItfIndex =
    nonNegativeInt(row.sflow_input_itf_index) ??
    nonNegativeInt(row.input_snmpidx);
  const outputItfIndex =
    nonNegativeInt(row.sflow_output_itf_index) ??
    nonNegativeInt(row.output_snmpidx);

  const eventTime =
    parseEpoch(row._time) ??
    parseEpoch(row.endtime) ??
    parseEpoch(row.timestamp);

  return {
    schemaVersion: 1,
    status: "ok",
    profileId: options.profileId ?? SFLOW_PROFILE_ID,
    sourceKind,
    sourcetype,
    sensorKey,
    exporterIp,
    ...(host ? { host } : {}),
    ...(options.scope ? { scope: literal(options.scope) } : {}),
    ...(scalarText(row.timestamp)
      ? { timestamp: scalarText(row.timestamp) }
      : {}),
    ...(scalarText(row.endtime) ? { endtime: scalarText(row.endtime) } : {}),
    ...(eventTime !== undefined ? { eventTime } : {}),
    ...(positiveInt(row.sflow_version) !== undefined
      ? { sflowVersion: positiveInt(row.sflow_version) }
      : {}),
    ...(nonNegativeInt(row.seqnumber) !== undefined
      ? { seqnumber: nonNegativeInt(row.seqnumber) }
      : {}),
    srcIp,
    destIp,
    ...(nonNegativeInt(row.src_port) !== undefined
      ? { srcPort: nonNegativeInt(row.src_port) }
      : {}),
    ...(nonNegativeInt(row.dest_port) !== undefined
      ? { destPort: nonNegativeInt(row.dest_port) }
      : {}),
    ...(scalarText(row.src_mac) ? { srcMac: scalarText(row.src_mac) } : {}),
    ...(scalarText(row.dest_mac) ? { destMac: scalarText(row.dest_mac) } : {}),
    ...(nonNegativeInt(row.protoid) !== undefined
      ? { protoId: nonNegativeInt(row.protoid) }
      : {}),
    ...(nonNegativeInt(row.tcp_flags) !== undefined
      ? { tcpFlags: nonNegativeInt(row.tcp_flags) }
      : {}),
    ...(nonNegativeInt(row.tos) !== undefined
      ? { tos: nonNegativeInt(row.tos) }
      : {}),
    ...(nonNegativeInt(row.type) !== undefined
      ? { icmpType: nonNegativeInt(row.type) }
      : {}),
    ...(nonNegativeInt(row.code) !== undefined
      ? { icmpCode: nonNegativeInt(row.code) }
      : {}),
    sflowSamplingRate: samplingRate,
    samplingBasis: "sampled_estimate",
    countLabel: samplingEstimateLabel(samplingRate),
    metricsAuthoritative: false,
    packetAccurateBytes: false,
    mergeableWithNetflowOrHubble: false,
    ...(rawPackets !== undefined ? { rawPackets } : {}),
    ...(estimatedPackets !== undefined ? { estimatedPackets } : {}),
    ...(origFrameLen !== undefined ? { origFrameLen } : {}),
    ...(ipLen !== undefined ? { ipLen } : {}),
    ...(estimatedBytes !== undefined ? { estimatedBytes } : {}),
    ...(nonNegativeInt(row.sflow_sample_pool) !== undefined
      ? { samplePool: nonNegativeInt(row.sflow_sample_pool) }
      : {}),
    ...(nonNegativeInt(row.sflow_dropped_pkts) !== undefined
      ? { droppedPkts: nonNegativeInt(row.sflow_dropped_pkts) }
      : {}),
    ...(inputItfIndex !== undefined ? { inputItfIndex } : {}),
    ...(outputItfIndex !== undefined ? { outputItfIndex } : {}),
    ...(scalarText(row.interface_name)
      ? { interfaceName: scalarText(row.interface_name) }
      : {}),
    ...(nonNegativeInt(row.src_vlan) !== undefined
      ? { srcVlan: nonNegativeInt(row.src_vlan) }
      : {}),
    ...(nonNegativeInt(row.dest_vlan) !== undefined
      ? { destVlan: nonNegativeInt(row.dest_vlan) }
      : {}),
    ...(nonNegativeInt(row.vlan_id) !== undefined
      ? { vlanId: nonNegativeInt(row.vlan_id) }
      : {}),
    ...(nextHopAddress ? { nextHopAddress } : {}),
    ...(nonNegativeInt(row.router_as_num) !== undefined
      ? { routerAsNum: nonNegativeInt(row.router_as_num) }
      : {}),
    ...(nonNegativeInt(row.peer_as_num) !== undefined
      ? { peerAsNum: nonNegativeInt(row.peer_as_num) }
      : {}),
    ...(listOrScalarText(row.dest_path_as_nums) !== undefined
      ? { destPathAsNums: listOrScalarText(row.dest_path_as_nums) }
      : {}),
    ...(listOrScalarText(row.gateway_communities) !== undefined
      ? { gatewayCommunities: listOrScalarText(row.gateway_communities) }
      : {}),
    ...(nonNegativeInt(row.route_local_pref) !== undefined
      ? { routeLocalPref: nonNegativeInt(row.route_local_pref) }
      : {}),
    ...(listOrScalarText(row.mpls_in_label) !== undefined
      ? { mplsInLabel: listOrScalarText(row.mpls_in_label) }
      : {}),
    ...(listOrScalarText(row.mpls_out_label) !== undefined
      ? { mplsOutLabel: listOrScalarText(row.mpls_out_label) }
      : {}),
    ...(nonNegativeInt(row.dot3_stats_fcs_errs) !== undefined
      ? { dot3StatsFcsErrs: nonNegativeInt(row.dot3_stats_fcs_errs) }
      : {}),
    ...(nonNegativeInt(row.dot3_stats_symbol_errors) !== undefined
      ? { dot3StatsSymbolErrors: nonNegativeInt(row.dot3_stats_symbol_errors) }
      : {}),
    coverage: {
      capped,
      ...(options.maxRows !== undefined ? { maxRows: options.maxRows } : {}),
      samplingRateReported: samplingRate !== null,
      crossSensorSummed: false,
      note: samplingEstimateLabel(samplingRate),
    },
    limitations,
  };
}

export interface NsxIpfixObservation {
  schemaVersion: 1;
  status: "ok";
  profileId: typeof NSX_IPFIX_PROFILE_ID;
  sourceKind: NsxIpfixSourceKind;
  sourcetype: string;
  sensorKey: string;
  exporterIp: string;
  observationDomainId: string;
  host?: string;
  timestamp?: string;
  endtime?: string;
  eventTime?: number;
  netflowVersion: 10;
  seqnumber?: number;
  flowId?: string;
  flowDir?: number;
  srcIp: string;
  destIp: string;
  srcPort?: number;
  destPort?: number;
  srcMac?: string;
  destMac?: string;
  protoId?: number;
  bytes?: number;
  packets?: number;
  samplingInterval: number | null;
  samplingBasis: "sampled_estimate" | "unverified_ipfix_counter";
  countLabel: string;
  metricsAuthoritative: false;
  packetAccurateBytes: false;
  mergeableWithSflowOrHubble: false;
  layer2SegmentId?: string;
  virtualStationItfId?: string;
  virtualStationItfName?: string;
  virtualStationUuid?: string;
  virtualStationName?: string;
  coverage: SflowCoverageMetadata;
  limitations: string[];
}

export type NsxIpfixObservationResult =
  | NsxIpfixObservation
  | {
      schemaVersion: 1;
      status: "not_covered" | "rejected";
      profileId: typeof NSX_IPFIX_PROFILE_ID;
      reason: string;
      metricsAuthoritative: false;
      packetAccurateBytes: false;
      limitations: string[];
    };

export function normalizeNsxIpfixObservation(
  row: unknown,
  options: {
    sourceKind?: NsxIpfixSourceKind;
    schemaQualified?: boolean;
    inputCapped?: boolean;
    maxRows?: number;
  } = {},
): NsxIpfixObservationResult {
  const sourceKind: NsxIpfixSourceKind = options.sourceKind ?? "stream_ipfix";
  if (sourceKind === "nsx_6805" && options.schemaQualified !== true) {
    return {
      schemaVersion: 1,
      status: "not_covered",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason:
        "VMware NSX Add-on (Splunkbase 6805) proprietary DFW/syslog schema is unqualified until archive inspection and live readback.",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: [
        "VMware NSX Add-on (Splunkbase 6805 v1.0.5) is pending archive extraction; proprietary fields are unqualified.",
      ],
    };
  }
  if (!isObject(row)) {
    return {
      schemaVersion: 1,
      status: "rejected",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason: "NSX IPFIX row must be a JSON object.",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: ["NSX IPFIX row must be a JSON object."],
    };
  }
  const sourcetype = scalarText(row.sourcetype) ?? NSX_IPFIX_SOURCETYPE;
  if (sourcetype !== NSX_IPFIX_SOURCETYPE) {
    return {
      schemaVersion: 1,
      status: "rejected",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason: `Sourcetypes other than ${NSX_IPFIX_SOURCETYPE} (${sourcetype}) cannot enter vmware_nsx_ipfix.`,
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: [
        "Never merge sFlow, Hubble, or non-IPFIX records into vmware_nsx_ipfix.",
      ],
    };
  }
  const version = nonNegativeInt(row.netflow_version);
  if (version !== 10) {
    return {
      schemaVersion: 1,
      status: "rejected",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason: "vmware_nsx_ipfix requires netflow_version=10 (IPFIX).",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: ["Non-IPFIX records are rejected for vmware_nsx_ipfix."],
    };
  }
  const rawExporter = scalarText(row.exporter_ip);
  const rawSrc = scalarText(row.src_ip);
  const rawDest = scalarText(row.dest_ip);
  const obsDomain = scalarText(row.observation_domain_id);
  if (!rawExporter || !rawSrc || !rawDest || !obsDomain) {
    return {
      schemaVersion: 1,
      status: "rejected",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason:
        "vmware_nsx_ipfix requires exporter_ip, observation_domain_id, src_ip, and dest_ip.",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: [
        "Missing exporter_ip, observation_domain_id, src_ip, or dest_ip.",
      ],
    };
  }
  let exporterIp: string;
  let srcIp: string;
  let destIp: string;
  try {
    exporterIp = normalizeIp(rawExporter);
    srcIp = normalizeIp(rawSrc);
    destIp = normalizeIp(rawDest);
  } catch {
    return {
      schemaVersion: 1,
      status: "rejected",
      profileId: NSX_IPFIX_PROFILE_ID,
      reason: "vmware_nsx_ipfix observation has an invalid IP literal.",
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      limitations: ["Invalid IP literal in NSX IPFIX record."],
    };
  }
  const samplingInterval =
    row.exporter_sampling_interval !== undefined
      ? (positiveInt(row.exporter_sampling_interval) ?? null)
      : null;
  const samplingBasis =
    samplingInterval !== null && samplingInterval > 1
      ? "sampled_estimate"
      : "unverified_ipfix_counter";
  const countLabel =
    samplingInterval !== null && samplingInterval > 1
      ? `Sampled estimate (1-in-${samplingInterval} IPFIX sampling; counter semantics unverified)`
      : "Unverified IPFIX counter (NSX 6805 enterprise IE semantics unqualified)";
  const capped = Boolean(options.inputCapped);
  const host = scalarText(row.host);
  const sensorKey = `${exporterIp}|${obsDomain}${host ? `|${host}` : ""}`;
  const eventTime =
    parseEpoch(row._time) ??
    parseEpoch(row.endtime) ??
    parseEpoch(row.timestamp);

  return {
    schemaVersion: 1,
    status: "ok",
    profileId: NSX_IPFIX_PROFILE_ID,
    sourceKind,
    sourcetype,
    sensorKey,
    exporterIp,
    observationDomainId: obsDomain,
    ...(host ? { host } : {}),
    ...(scalarText(row.timestamp)
      ? { timestamp: scalarText(row.timestamp) }
      : {}),
    ...(scalarText(row.endtime) ? { endtime: scalarText(row.endtime) } : {}),
    ...(eventTime !== undefined ? { eventTime } : {}),
    netflowVersion: 10,
    ...(nonNegativeInt(row.seqnumber) !== undefined
      ? { seqnumber: nonNegativeInt(row.seqnumber) }
      : {}),
    ...(scalarText(row.flow_id) ? { flowId: scalarText(row.flow_id) } : {}),
    ...(nonNegativeInt(row.flow_dir) !== undefined
      ? { flowDir: nonNegativeInt(row.flow_dir) }
      : {}),
    srcIp,
    destIp,
    ...(nonNegativeInt(row.src_port) !== undefined
      ? { srcPort: nonNegativeInt(row.src_port) }
      : {}),
    ...(nonNegativeInt(row.dest_port) !== undefined
      ? { destPort: nonNegativeInt(row.dest_port) }
      : {}),
    ...(scalarText(row.src_mac) ? { srcMac: scalarText(row.src_mac) } : {}),
    ...(scalarText(row.dest_mac) ? { destMac: scalarText(row.dest_mac) } : {}),
    ...(nonNegativeInt(row.protoid) !== undefined
      ? { protoId: nonNegativeInt(row.protoid) }
      : {}),
    ...(nonNegativeInt(row.bytes) !== undefined
      ? { bytes: nonNegativeInt(row.bytes) }
      : {}),
    ...(nonNegativeInt(row.packets) !== undefined
      ? { packets: nonNegativeInt(row.packets) }
      : {}),
    samplingInterval,
    samplingBasis,
    countLabel,
    metricsAuthoritative: false,
    packetAccurateBytes: false,
    mergeableWithSflowOrHubble: false,
    ...(scalarText(row.layer2_segment_id)
      ? { layer2SegmentId: scalarText(row.layer2_segment_id) }
      : {}),
    ...(scalarText(row.virtual_station_itf_id)
      ? { virtualStationItfId: scalarText(row.virtual_station_itf_id) }
      : {}),
    ...(scalarText(row.virtual_station_itf_name)
      ? { virtualStationItfName: scalarText(row.virtual_station_itf_name) }
      : {}),
    ...(scalarText(row.virtual_station_uuid)
      ? { virtualStationUuid: scalarText(row.virtual_station_uuid) }
      : {}),
    ...(scalarText(row.virtual_station_name)
      ? { virtualStationName: scalarText(row.virtual_station_name) }
      : {}),
    coverage: {
      capped,
      ...(options.maxRows !== undefined ? { maxRows: options.maxRows } : {}),
      samplingRateReported: samplingInterval !== null,
      crossSensorSummed: false,
      note: countLabel,
    },
    limitations: [
      "VMware NSX IPFIX uses standard Stream IPFIX (stream:netflow); NSX 6805 enterprise IEs and DFW logs remain unqualified.",
      "Never sum IPFIX counts across distinct exporters or merge with sFlow or Hubble totals.",
    ],
  };
}

/**
 * Aggregates normalized sFlow observations strictly within each individual
 * sensor (`sensorKey`), never summing across distinct sensors even when
 * they report the exact same 5-tuple.
 */
export function groupSflowObservationsBySensor(
  observations: readonly SflowObservationResult[],
  options: { capped?: boolean } = {},
): SflowSensorBucket[] {
  const buckets = new Map<
    string,
    {
      obs: SflowObservation;
      rates: Set<number>;
      count: number;
      rawPackets: number;
      estimatedPackets: number;
      hasEstimatedPackets: boolean;
      estimatedBytes: number;
      hasEstimatedBytes: boolean;
      capped: boolean;
      limitations: Set<string>;
    }
  >();

  for (const item of observations) {
    if (item.status !== "ok") continue;
    const key = [
      item.sensorKey,
      item.srcIp,
      item.destIp,
      item.srcPort ?? "",
      item.destPort ?? "",
      item.protoId ?? "",
    ].join("|");

    let entry = buckets.get(key);
    if (!entry) {
      entry = {
        obs: item,
        rates: new Set<number>(),
        count: 0,
        rawPackets: 0,
        estimatedPackets: 0,
        hasEstimatedPackets: false,
        estimatedBytes: 0,
        hasEstimatedBytes: false,
        capped: Boolean(options.capped) || item.coverage.capped,
        limitations: new Set(item.limitations),
      };
      buckets.set(key, entry);
    }
    entry.count += 1;
    if (item.sflowSamplingRate !== null) {
      entry.rates.add(item.sflowSamplingRate);
    }
    if (item.rawPackets !== undefined) {
      entry.rawPackets += item.rawPackets;
    }
    if (item.estimatedPackets !== undefined) {
      entry.estimatedPackets += item.estimatedPackets;
      entry.hasEstimatedPackets = true;
    }
    if (item.estimatedBytes !== undefined) {
      entry.estimatedBytes += item.estimatedBytes;
      entry.hasEstimatedBytes = true;
    }
    if (item.coverage.capped) {
      entry.capped = true;
    }
    for (const lim of item.limitations) {
      entry.limitations.add(lim);
    }
  }

  return Array.from(buckets.values()).map((entry) => {
    const rates = Array.from(entry.rates).sort((a, b) => a - b);
    const rateForLabel = rates.length === 1 ? rates[0] : null;
    return {
      profileId: SFLOW_PROFILE_ID,
      sensorKey: entry.obs.sensorKey,
      exporterIp: entry.obs.exporterIp,
      ...(entry.obs.host ? { host: entry.obs.host } : {}),
      srcIp: entry.obs.srcIp,
      destIp: entry.obs.destIp,
      ...(entry.obs.srcPort !== undefined
        ? { srcPort: entry.obs.srcPort }
        : {}),
      ...(entry.obs.destPort !== undefined
        ? { destPort: entry.obs.destPort }
        : {}),
      ...(entry.obs.protoId !== undefined
        ? { protoId: entry.obs.protoId }
        : {}),
      samplingRates: rates,
      samplingBasis: "sampled_estimate",
      countLabel:
        rates.length > 1
          ? `Sampled estimate (mixed sampling rates ${rates.join(", ")}; not packet-accurate bytes)`
          : samplingEstimateLabel(rateForLabel),
      metricsAuthoritative: false,
      packetAccurateBytes: false,
      crossSensorSummed: false,
      observationCount: entry.count,
      sampledPacketsTotal: entry.rawPackets,
      ...(entry.hasEstimatedPackets
        ? { estimatedPacketsTotal: entry.estimatedPackets }
        : {}),
      ...(entry.hasEstimatedBytes
        ? { estimatedBytesTotal: entry.estimatedBytes }
        : {}),
      capped: entry.capped,
      limitations: Array.from(entry.limitations),
    };
  });
}
