import { literal, normalizeIp } from "../../../data/evidence";
import type { SearchClient } from "../../../data/searchClient";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
  ProtocolConfiguration,
  ProtocolFilter,
  ProtocolKpi,
  ProtocolLensId,
  ProtocolLensSummary,
  ProtocolMatrixCell,
  ProtocolRequest,
  ProtocolSourceOutcome,
  ProtocolStatus,
  ProtocolTimelineEvent,
} from "../../shared/contract";
import { buildAllowedFieldsClause } from "../../shared/fields";
import {
  buildFlowEndpointPredicates,
  ipv4MappedVariants,
  buildProtocolSearchUrl,
} from "../../shared/filterSpl";
import { formatBytes, formatCount } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
  qualifyVerdictForDegradedSources,
} from "../../shared/runner";
import {
  ALLOWED_DROPS_SOURCE_KINDS,
  DEFAULT_DROPS_THRESHOLDS,
  validateDropsExtra,
  type DropsExtraConfig,
  type DropsSourceKind,
  type ResolvedDropsThresholds,
} from "./validate";

export {
  ALLOWED_DROPS_SOURCE_KINDS,
  DEFAULT_DROPS_THRESHOLDS,
  validateDropsExtra,
  type DropsExtraConfig,
  type DropsSourceKind,
  type ResolvedDropsThresholds,
};

export type DropsEnforcerKind =
  | "ftd"
  | "hubble"
  | "nd"
  | "aci"
  | "firewall"
  | "juniper_srx"
  | "checkpoint"
  | "nsx_dfw"
  | "panos"
  | "fortigate"
  | "cloudflare_waf"
  | "mcd";

export const ENFORCER_LABELS: Record<DropsEnforcerKind, string> = {
  ftd: "FTD",
  hubble: "Hubble",
  nd: "Nexus Dashboard",
  aci: "ACI",
  firewall: "Firewall",
  juniper_srx: "Juniper SRX",
  checkpoint: "Check Point",
  nsx_dfw: "VMware NSX DFW",
  panos: "PAN-OS",
  fortigate: "FortiGate",
  cloudflare_waf: "Cloudflare",
  mcd: "Cisco Multicloud Defense",
};

const SOURCE_KIND_SET = new Set<string>(ALLOWED_DROPS_SOURCE_KINDS);

export function resolveDropsThresholds(
  profile?: BaseProtocolProfile,
): ResolvedDropsThresholds {
  const extra = profile?.extra as DropsExtraConfig | undefined;
  const sourceKind: DropsSourceKind =
    typeof extra?.sourceKind === "string" &&
    SOURCE_KIND_SET.has(extra.sourceKind)
      ? (extra.sourceKind as DropsSourceKind)
      : DEFAULT_DROPS_THRESHOLDS.sourceKind;
  const dropWarnCount =
    typeof extra?.dropWarnCount === "number" &&
    Number.isInteger(extra.dropWarnCount) &&
    extra.dropWarnCount >= 1
      ? extra.dropWarnCount
      : DEFAULT_DROPS_THRESHOLDS.dropWarnCount;
  return {
    sourceKind,
    ...(typeof extra?.sourcetype === "string" && extra.sourcetype.trim()
      ? { sourcetype: extra.sourcetype.trim() }
      : {}),
    dropWarnCount,
  };
}

export const FTD_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "InitiatorIP",
  "InitiatorPort",
  "ResponderIP",
  "ResponderPort",
  "Protocol",
  "AC_RuleAction",
  "AccessControlRuleName",
  "Device",
  "DeviceIP",
  "IngressZone",
  "EgressZone",
  "Application",
  "InitiatorBytes",
  "ResponderBytes",
  "InitiatorPackets",
  "ResponderPackets",
] as const;

export const HUBBLE_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "verdict",
  "drop_reason_desc",
  "drop_reason",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "protocol",
  "transport",
  "src_namespace",
  "dest_namespace",
  "src_pod",
  "dest_pod",
  "namespace",
  "pod_name",
  "node",
  "device",
] as const;

export const ND_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "srcIp",
  "dstIp",
  "srcPort",
  "dstPort",
  "protocolName",
  "dropPktCount",
  "dropReasons",
  "fabricName",
  "nd_host",
  "node",
  "device",
] as const;

export const ACI_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "protocol",
  "drop_reason",
  "contract_name",
  "tenant",
  "vrf",
  "dn",
  "descr",
  "node",
  "device",
  "bytes",
] as const;

export const FIREWALL_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "protocol",
  "action",
  "reason",
  "drop_reason",
  "rule_name",
  "acl_name",
  "policy_name",
  "packets",
  "bytes",
  "device",
  "exporter_ip",
] as const;

export const JUNIPER_SRX_SOURCETYPES = [
  "juniper:junos:firewall",
  "juniper:junos:firewall:structured",
  "netscreen:firewall",
] as const;

export const CHECKPOINT_SOURCETYPES = [
  "cp_log",
  "cp_log:syslog",
  "checkpoint:firewall",
  "checkpoint:syslog",
] as const;

export const NSX_DFW_SOURCETYPES = [
  "vmware:nsx:dfw",
  "vmware:nsx:firewall",
  "vmware:nsx:syslog",
  "nsx:dfw",
] as const;

export const PANOS_SOURCETYPES = ["pan:traffic"] as const;

export const FORTIGATE_SOURCETYPES = [
  "fortigate_traffic",
  "fgt_traffic",
] as const;

export const CLOUDFLARE_WAF_SOURCETYPES = [
  "cloudflare:waf",
  "cloudflare:firewall",
  "cloudflare:json",
  "cloudflare:http",
] as const;

export const MCD_SOURCETYPES = [
  "cisco:multicloud:defense:*",
  "cisco:multicloud:defense",
] as const;

export const JUNIPER_SRX_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "protocol",
  "action",
  "reason",
  "drop_reason",
  "policy_name",
  "rule_name",
  "src_zone",
  "dest_zone",
  "packets",
  "bytes",
  "device",
] as const;

export const CHECKPOINT_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "protocol",
  "action",
  "reason",
  "drop_reason",
  "rule_name",
  "policy_name",
  "layer_name",
  "layer_uuid",
  "src_zone",
  "dest_zone",
  "packets",
  "bytes",
  "device",
] as const;

export const NSX_DFW_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "protocol",
  "action",
  "verdict",
  "reason",
  "drop_reason",
  "dfw_rule_id",
  "rule_name",
  "policy_name",
  "zone",
  "vni",
  "packets",
  "bytes",
  "device",
] as const;

export const PANOS_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "action",
  "subtype",
  "reason",
  "rule_name",
  "src_zone",
  "dest_zone",
  "vsys",
  "packets",
  "bytes",
  "device",
] as const;

export const FORTIGATE_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "action",
  "subtype",
  "logid",
  "logdesc",
  "policy_name",
  "rule_name",
  "reason",
  "src_zone",
  "dest_zone",
  "vd",
  "packets",
  "bytes",
  "device",
] as const;

export const CLOUDFLARE_WAF_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "action",
  "rule_name",
  "reason",
  "zone",
  "bytes",
  "device",
] as const;

export const MCD_DROPS_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "transport",
  "protocol",
  "action",
  "verdict",
  "rule_name",
  "reason",
  "drop_reason",
  "src_zone",
  "packets",
  "bytes",
  "device",
  "vendor",
] as const;

/**
 * Never truncate IPv4 or IPv6 addresses at `.` — only strip DNS domain suffixes.
 */
export function shortenDeviceLabel(device: string): string {
  const trimmed = device.trim();
  if (!trimmed) return "unknown";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed) || trimmed.includes(":")) {
    return trimmed;
  }
  return trimmed.split(".")[0] || trimmed;
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeDropRowId(
  srcIp: string,
  destIp: string,
  enforcerKind: DropsEnforcerKind,
  serviceKey: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const sanitized = `${cleanPart(srcIp)}__${cleanPart(destIp)}__${enforcerKind}__${cleanPart(serviceKey)}`;
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `d_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

export function buildDropsFtdSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cisco:sfw:estreamer"`,
    `(AC_RuleAction="*Block*" OR AC_RuleAction="*Drop*" OR AC_RuleAction="*Deny*" OR AC_RuleAction="Reset")`,
    `NOT AC_RuleAction="Allow*"`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["InitiatorIP", "src_ip"],
      dstFields: ["ResponderIP", "dest_ip"],
      portFields: ["ResponderPort", "InitiatorPort", "dest_port", "src_port"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(Device="${dev}" OR DeviceIP="${dev}" OR host="${dev}")`);
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    FTD_DROPS_PROJECTED_FIELDS,
  );
  return `search ${predicates.join(" ")} | head ${headLimit} ${tableClause}`;
}

export function buildDropsHubbleSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cilium:hubble:flow"`,
    `(flow.verdict="DROPPED" OR verdict="DROPPED")`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "flow.IP.source"],
      dstFields: ["dest_ip", "flow.IP.destination"],
      portFields: [
        "dest_port",
        "src_port",
        "flow.l4.TCP.destination_port",
        "flow.l4.TCP.source_port",
        "flow.l4.UDP.destination_port",
        "flow.l4.UDP.source_port",
      ],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(host="${dev}" OR node="${dev}" OR node_name="${dev}" OR flow.node_name="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    HUBBLE_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath path=flow.verdict output=hubble_verdict ` +
    `| spath path=flow.drop_reason_desc output=hubble_drop_reason_desc ` +
    `| spath path=flow.drop_reason output=hubble_drop_reason ` +
    `| spath path=flow.IP.source output=hubble_src_ip ` +
    `| spath path=flow.IP.destination output=hubble_dest_ip ` +
    `| spath path=flow.l4.TCP.source_port output=hubble_tcp_sport ` +
    `| spath path=flow.l4.TCP.destination_port output=hubble_tcp_dport ` +
    `| spath path=flow.l4.UDP.source_port output=hubble_udp_sport ` +
    `| spath path=flow.l4.UDP.destination_port output=hubble_udp_dport ` +
    `| spath path=flow.source.namespace output=hubble_src_ns ` +
    `| spath path=flow.destination.namespace output=hubble_dst_ns ` +
    `| spath path=flow.source.pod_name output=hubble_src_pod ` +
    `| spath path=flow.destination.pod_name output=hubble_dst_pod ` +
    `| spath path=flow.node_name output=hubble_node_name ` +
    `| eval verdict=coalesce(verdict, hubble_verdict, 'flow.verdict'), ` +
    `drop_reason_desc=coalesce(drop_reason_desc, hubble_drop_reason_desc, 'flow.drop_reason_desc'), ` +
    `drop_reason=coalesce(drop_reason, hubble_drop_reason, 'flow.drop_reason'), ` +
    `src_ip=coalesce(src_ip, hubble_src_ip, 'flow.IP.source'), ` +
    `dest_ip=coalesce(dest_ip, hubble_dest_ip, 'flow.IP.destination'), ` +
    `src_port=coalesce(src_port, hubble_tcp_sport, hubble_udp_sport, 'flow.l4.TCP.source_port', 'flow.l4.UDP.source_port'), ` +
    `dest_port=coalesce(dest_port, hubble_tcp_dport, hubble_udp_dport, 'flow.l4.TCP.destination_port', 'flow.l4.UDP.destination_port'), ` +
    `transport=coalesce(transport, if(isnotnull(hubble_tcp_dport) OR isnotnull('flow.l4.TCP.destination_port'), "TCP", if(isnotnull(hubble_udp_dport) OR isnotnull('flow.l4.UDP.destination_port'), "UDP", null()))), ` +
    `src_namespace=coalesce(src_namespace, hubble_src_ns, 'flow.source.namespace'), ` +
    `dest_namespace=coalesce(dest_namespace, hubble_dst_ns, 'flow.destination.namespace'), ` +
    `src_pod=coalesce(src_pod, hubble_src_pod, 'flow.source.pod_name'), ` +
    `dest_pod=coalesce(dest_pod, hubble_dst_pod, 'flow.destination.pod_name'), ` +
    `node=coalesce(node, hubble_node_name, 'flow.node_name', host) ` +
    tableClause
  );
}

export function buildDropsNdSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cisco:dc:nd:flows"`,
    `(stats{}.dropPktCount>0 OR (stats{}.dropReasons{}=* AND stats{}.dropReasons{}!="0" AND stats{}.dropReasons{}!="[]") OR dropPktCount>0)`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["srcIp"],
      dstFields: ["dstIp"],
      portFields: ["dstPort", "srcPort"],
      endpointVariants: ipv4MappedVariants,
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(host="${dev}" OR nd_host="${dev}" OR fabricName="${dev}" OR stats{}.nodeNames{}="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    ND_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath path=srcIp output=nd_src_ip ` +
    `| spath path=dstIp output=nd_dst_ip ` +
    `| spath path=srcPort output=nd_src_port ` +
    `| spath path=dstPort output=nd_dst_port ` +
    `| spath path=protocolName output=nd_proto ` +
    `| spath path=fabricName output=nd_fabric ` +
    `| spath path=nd_host output=nd_host_ext ` +
    `| spath path=stats{} output=nd_stats ` +
    `| spath path=stats{}.dropPktCount output=nd_drop_pkt ` +
    `| spath path=stats{}.dropReasons{} output=nd_drop_reasons ` +
    `| spath path=stats{}.nodeNames{} output=nd_nodes ` +
    `| eval srcIp=coalesce(srcIp, nd_src_ip), ` +
    `dstIp=coalesce(dstIp, nd_dst_ip), ` +
    `srcPort=coalesce(srcPort, nd_src_port), ` +
    `dstPort=coalesce(dstPort, nd_dst_port), ` +
    `protocolName=coalesce(protocolName, nd_proto), ` +
    `fabricName=coalesce(fabricName, nd_fabric), ` +
    `nd_host=coalesce(nd_host, nd_host_ext), ` +
    `dropPktCount=coalesce(dropPktCount, nd_drop_pkt, 'stats{}.dropPktCount'), ` +
    `dropReasons=coalesce(dropReasons, nd_drop_reasons, 'stats{}.dropReasons{}'), ` +
    `nd_drop_nodes=mvdedup(mvmap(nd_stats, if(tonumber(spath(nd_stats, "dropPktCount"))>0 OR isnotnull(mvfind(spath(nd_stats, "dropReasons{}"), "(?i)^(?!0$|none$|null$|n/a$).+")), mvindex(spath(nd_stats, "nodeNames{}"), 0), null()))), ` +
    `node=coalesce(node, nd_drop_nodes, nd_nodes, 'stats{}.nodeNames{}') ` +
    tableClause
  );
}

export function buildDropsAciSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
  earliest?: number;
  latest?: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause =
    options.sourcetype === "cisco:dc:aci:class"
      ? `sourcetype="cisco:dc:aci:class" component="acllogDropL3Pkt"`
      : options.sourcetype === "cisco:dc:aci:syslog"
        ? `sourcetype="cisco:dc:aci:syslog" (drop_reason=* OR "drop" OR "deny" OR "acllog")`
        : `((sourcetype="cisco:dc:aci:class" component="acllogDropL3Pkt") OR (sourcetype="cisco:dc:aci:syslog" (drop_reason=* OR "drop" OR "deny" OR "acllog")))`;
  const predicates: string[] = [`index=${index}`, stClause];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "srcIp"],
      dstFields: ["dest_ip", "dstIp"],
      portFields: ["dest_port", "src_port", "dstPort", "srcPort"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR node="${dev}" OR host="${dev}" OR apic_host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    ACI_DROPS_PROJECTED_FIELDS,
  );
  const hasWindow =
    Number.isFinite(options.earliest) && Number.isFinite(options.latest);
  const lower = hasWindow ? Math.trunc(options.earliest as number) : 0;
  const upper = hasWindow ? Math.trunc(options.latest as number) : 0;
  const isClass = `sourcetype=="cisco:dc:aci:class" AND component=="acllogDropL3Pkt"`;
  const classDedup =
    `| eval aci_class_key=if(${isClass} AND isnotnull(coalesce(apic_host, host)) AND isnotnull(dn), ` +
    `coalesce(apic_host, host) . "|" . dn . "|" . tostring(coalesce(aci_native_epoch, _time)), ` +
    `null()) ` +
    `| dedup keepempty=true aci_class_key `;
  const nativeTimeClause =
    options.sourcetype === "cisco:dc:aci:class"
      ? (hasWindow
          ? `| eval aci_native_epoch=` +
            "`adm_iso_time(timeStamp)` " +
            `| where isnotnull(aci_native_epoch) AND aci_native_epoch>=${lower} ` +
            `AND aci_native_epoch<${upper} ` +
            `| eval _time=aci_native_epoch `
          : "") + classDedup
      : !options.sourcetype && hasWindow
        ? `| eval aci_is_class=if(${isClass},1,0), ` +
          "aci_native_epoch=if(aci_is_class=1, `adm_iso_time(timeStamp)`, _time) " +
          `| where aci_is_class=0 OR (isnotnull(aci_native_epoch) ` +
          `AND aci_native_epoch>=${lower} AND aci_native_epoch<${upper}) ` +
          `| eval _time=aci_native_epoch ` +
          classDedup
        : "";
  return (
    `search ${predicates.join(" ")} ` +
    nativeTimeClause +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, srcIp), ` +
    `dest_ip=coalesce(dest_ip, dstIp), ` +
    `src_port=coalesce(src_port, srcPort), ` +
    `dest_port=coalesce(dest_port, dstPort), ` +
    `bytes=coalesce(bytes, pktLen), ` +
    `node=coalesce(node, if(match(dn, "topology/pod-[0-9]+/node-[0-9]+"), replace(dn, "^.*topology/(pod-[0-9]+/node-[0-9]+)/.*$", "\\1"), null())), ` +
    `device=coalesce(device, apic_host, host), ` +
    `tenant=coalesce(tenant, if(match(dn, "/tn-[^/]+"), replace(dn, "^.*/tn-([^/]+)/.*$", "\\1"), null())), ` +
    `vrf=coalesce(vrf, if(match(dn, "/ctx-[^/]+"), replace(dn, "^.*/ctx-([^/]+)/.*$", "\\1"), vrfEncap)), ` +
    `descr=coalesce(descr, if(isnotnull(srcEpgName) OR isnotnull(dstEpgName), coalesce(srcEpgName, "?")." -> ".coalesce(dstEpgName, "?"), null())), ` +
    `drop_reason=coalesce(drop_reason, if(component=="acllogDropL3Pkt", "acllogDropL3Pkt", null())) ` +
    tableClause
  );
}

const DEDICATED_EXCLUDED_SOURCETYPES: readonly string[] = [
  "cisco:sfw:estreamer",
  "cilium:hubble:flow",
  "cisco:dc:nd:flows",
  "cisco:dc:aci:class",
  "cisco:dc:aci:syslog",
  ...JUNIPER_SRX_SOURCETYPES,
  ...CHECKPOINT_SOURCETYPES,
  ...NSX_DFW_SOURCETYPES,
  ...PANOS_SOURCETYPES,
  ...FORTIGATE_SOURCETYPES,
  ...CLOUDFLARE_WAF_SOURCETYPES,
  ...MCD_SOURCETYPES,
];

function sourcetypeOrClause(
  defaultSourcetypes: readonly string[],
  overrideSourcetype?: string,
): string {
  if (overrideSourcetype) {
    return `sourcetype="${literal(overrideSourcetype, 80)}"`;
  }
  const parts = defaultSourcetypes.map((st) => `sourcetype="${st}"`);
  return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
}

export function buildDropsJuniperSrxSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(
    JUNIPER_SRX_SOURCETYPES,
    options.sourcetype,
  );
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(action IN ("deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked") OR "RT_FLOW_SESSION_DENY")`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "src", "source-address"],
      dstFields: ["dest_ip", "dest", "dst", "destination-address"],
      portFields: ["dest_port", "src_port", "destination-port", "source-port"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(device="${dev}" OR dvc="${dev}" OR host="${dev}")`);
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    JUNIPER_SRX_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, src, 'source-address'), ` +
    `dest_ip=coalesce(dest_ip, dest, dst, 'destination-address'), ` +
    `src_port=coalesce(src_port, 'source-port'), ` +
    `dest_port=coalesce(dest_port, 'destination-port'), ` +
    `transport=coalesce(transport, protocol, 'protocol-id'), ` +
    `policy_name=coalesce(policy_name, 'policy-name'), ` +
    `rule_name=coalesce(rule_name, rule), ` +
    `src_zone=coalesce(src_zone, source_zone_name, 'source-zone-name'), ` +
    `dest_zone=coalesce(dest_zone, destination_zone_name, 'destination-zone-name'), ` +
    `reason=coalesce(reason, drop_reason), ` +
    `action=coalesce(action, if(match(coalesce(reason, ""), "(?i)RT_FLOW_SESSION_DENY|deny|drop|reject"), "deny", null())), ` +
    `device=coalesce(device, dvc, host) ` +
    tableClause
  );
}

export function buildDropsCheckpointSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(
    CHECKPOINT_SOURCETYPES,
    options.sourcetype,
  );
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `action IN ("drop", "dropped", "reject", "rejected", "block", "blocked", "deny", "denied")`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "src"],
      dstFields: ["dest_ip", "dst", "dest"],
      portFields: ["dest_port", "src_port", "service", "s_port"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR origin="${dev}" OR orig="${dev}" OR dvc="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    CHECKPOINT_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, src), ` +
    `dest_ip=coalesce(dest_ip, dst, dest), ` +
    `src_port=coalesce(src_port, s_port), ` +
    `dest_port=coalesce(dest_port, service), ` +
    `transport=coalesce(transport, proto, protocol), ` +
    `rule_name=coalesce(rule_name, rule, rule_uid), ` +
    `policy_name=coalesce(policy_name, policy), ` +
    `src_zone=coalesce(src_zone, inzone), ` +
    `dest_zone=coalesce(dest_zone, outzone), ` +
    `reason=coalesce(reason, drop_reason, logdesc), ` +
    `device=coalesce(device, origin, orig, dvc, host) ` +
    tableClause
  );
}

export function buildDropsNsxDfwSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(NSX_DFW_SOURCETYPES, options.sourcetype);
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(action IN ("deny", "denied", "drop", "dropped", "reject", "rejected") OR verdict IN ("DENY", "DROP", "REJECT"))`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "src"],
      dstFields: ["dest_ip", "dest", "dst"],
      portFields: ["dest_port", "src_port", "destport", "dstport", "srcport"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR dvc="${dev}" OR transport_node="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    NSX_DFW_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, src), ` +
    `dest_ip=coalesce(dest_ip, dest, dst), ` +
    `src_port=coalesce(src_port, srcport), ` +
    `dest_port=coalesce(dest_port, destport, dstport), ` +
    `transport=coalesce(transport, protocol, proto), ` +
    `action=coalesce(action, verdict), ` +
    `dfw_rule_id=coalesce(dfw_rule_id, rule_id, ruleid), ` +
    `rule_name=coalesce(rule_name, rule), ` +
    `policy_name=coalesce(policy_name, section_name, policy), ` +
    `zone=coalesce(zone, logical_switch), ` +
    `device=coalesce(device, dvc, transport_node, host) ` +
    tableClause
  );
}

export function buildDropsPanosSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(PANOS_SOURCETYPES, options.sourcetype);
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(vendor_action IN ("deny", "drop", "reset-both", "reset-client", "reset-server") OR action IN ("deny", "drop", "reset-both", "reset-client", "reset-server"))`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "src"],
      dstFields: ["dest_ip", "dest"],
      portFields: ["dest_port", "src_port", "destport", "srcport"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR dvc_name="${dev}" OR dvc="${dev}" OR serial_number="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    PANOS_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, src), ` +
    `dest_ip=coalesce(dest_ip, dest), ` +
    `src_port=coalesce(src_port, srcport), ` +
    `dest_port=coalesce(dest_port, destport), ` +
    `transport=coalesce(transport, protocol), ` +
    `action=coalesce(vendor_action, action), ` +
    `subtype=coalesce(subtype, log_subtype), ` +
    `rule_name=coalesce(rule_name, rule), ` +
    `reason=coalesce(reason, session_end_reason), ` +
    `src_zone=coalesce(src_zone, from), ` +
    `dest_zone=coalesce(dest_zone, to), ` +
    `vsys=coalesce(vsys, virtual_system), ` +
    `packets=coalesce(packets, if(isnotnull(packets_in) OR isnotnull(packets_out), coalesce(packets_in, 0)+coalesce(packets_out, 0), null())), ` +
    `bytes=coalesce(bytes, if(isnotnull(bytes_in) OR isnotnull(bytes_out), coalesce(bytes_in, 0)+coalesce(bytes_out, 0), null())), ` +
    `device=coalesce(device, dvc_name, dvc, serial_number, host) ` +
    tableClause
  );
}

export function buildDropsFortigateSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(
    FORTIGATE_SOURCETYPES,
    options.sourcetype,
  );
  const predicates: string[] = [`index=${index}`, stClause, `action="deny"`];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "srcip", "src"],
      dstFields: ["dest_ip", "dstip", "dest"],
      portFields: ["dest_port", "src_port", "dstport", "srcport"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR devname="${dev}" OR devid="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    FORTIGATE_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, srcip, src), ` +
    `dest_ip=coalesce(dest_ip, dstip, dest), ` +
    `src_port=coalesce(src_port, srcport), ` +
    `dest_port=coalesce(dest_port, dstport), ` +
    `transport=coalesce(transport, proto, protocol), ` +
    `policy_name=coalesce(policy_name, policyname, policyid), ` +
    `rule_name=coalesce(rule_name, policyid), ` +
    `vd=coalesce(vd, vdom), ` +
    `src_zone=coalesce(src_zone, srcintf), ` +
    `dest_zone=coalesce(dest_zone, dstintf), ` +
    `packets=coalesce(packets, if(isnotnull(sentpkt) OR isnotnull(rcvdpkt), coalesce(sentpkt, 0)+coalesce(rcvdpkt, 0), null())), ` +
    `bytes=coalesce(bytes, if(isnotnull(sentbyte) OR isnotnull(rcvdbyte), coalesce(sentbyte, 0)+coalesce(rcvdbyte, 0), null())), ` +
    `device=coalesce(device, devname, devid, host) ` +
    tableClause
  );
}

export function buildDropsCloudflareWafSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(
    CLOUDFLARE_WAF_SOURCETYPES,
    options.sourcetype,
  );
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(WAFAction IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied") OR waf_action IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied") OR action IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied"))`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "ClientIP"],
      dstFields: ["dest_ip", "OriginIP", "EdgeServerIP", "ZoneName", "vip"],
      portFields: [
        "dest_port",
        "src_port",
        "OriginPort",
        "EdgeEndPort",
        "ClientSrcPort",
      ],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR cdn_colo="${dev}" OR EdgeColoCode="${dev}" OR ZoneName="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    CLOUDFLARE_WAF_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, ClientIP), ` +
    `dest_ip=coalesce(dest_ip, OriginIP, EdgeServerIP, ZoneName, vip), ` +
    `src_port=coalesce(src_port, ClientSrcPort), ` +
    `dest_port=coalesce(dest_port, OriginPort, EdgeEndPort), ` +
    `action=coalesce(waf_action, WAFAction, action), ` +
    `rule_name=coalesce(rule_name, waf_rule, WAFRuleID, rule_id), ` +
    `reason=coalesce(reason, WAFProfile, FirewallMatchesSources, drop_reason), ` +
    `zone=coalesce(zone, ZoneName, cdn_colo, EdgeColoCode), ` +
    `bytes=coalesce(bytes, ClientRequestBytes, bytes_in), ` +
    `device=coalesce(device, cdn_colo, EdgeColoCode, host) ` +
    tableClause
  );
}

export function buildDropsMcdSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = sourcetypeOrClause(MCD_SOURCETYPES, options.sourcetype);
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(vendor_action IN ("DENY", "DROP", "BLOCK") OR action IN ("DENY", "blocked", "block", "drop", "DROP", "BLOCK") OR mcd_action IN ("DENY", "DROP", "BLOCK"))`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "connection.srcIp", "endToEndConnection.srcIp"],
      dstFields: [
        "dest_ip",
        "egressDestIp",
        "connection.destIp",
        "endToEndConnection.destIp",
      ],
      portFields: [
        "dest_port",
        "src_port",
        "egressDestPort",
        "ingressSrcPort",
        "connection.dstPort",
        "connection.srcPort",
      ],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR dvc="${dev}" OR gatewayName="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    MCD_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval verdict=coalesce(mcd_action, vendor_action, action), ` +
    `action=coalesce(mcd_action, vendor_action, action), ` +
    `rule_name=coalesce(mcd_rule, rule_name, signature, signature_id, 'rule.id'), ` +
    `reason=coalesce(reason, drop_reason, category, statusText), ` +
    `src_zone=coalesce(src_zone, availabilityZone), ` +
    `src_ip=coalesce(src_ip, 'connection.srcIp', 'endToEndConnection.srcIp'), ` +
    `dest_ip=coalesce(dest_ip, egressDestIp, 'connection.destIp', 'endToEndConnection.destIp'), ` +
    `src_port=coalesce(src_port, ingressSrcPort, 'connection.srcPort'), ` +
    `dest_port=coalesce(dest_port, egressDestPort, 'connection.dstPort'), ` +
    `transport=coalesce(transport, protocol, 'connection.protocol'), ` +
    `device=coalesce(device, dvc, gatewayName, host), ` +
    `vendor="Cisco Multicloud Defense" ` +
    tableClause
  );
}

export function buildDropsFirewallSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(${DEDICATED_EXCLUDED_SOURCETYPES.map((st) => `sourcetype!="${st}"`).join(" ")})`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    `(action IN ("block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected", "reset", "reset-client", "reset-server", "reset-both", "client-rst", "server-rst") OR disposition="DROPPED")`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip", "srcip", "srcaddr"],
      dstFields: ["dest_ip", "dstip", "dstaddr"],
      portFields: ["dest_port", "src_port", "dstport", "srcport"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR devname="${dev}" OR exporter_ip="${dev}" OR host="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "drops",
    FIREWALL_DROPS_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval action=coalesce(action, disposition), ` +
    `reason=coalesce(reason, drop_reason), ` +
    `src_ip=coalesce(src_ip, srcip, srcaddr), ` +
    `dest_ip=coalesce(dest_ip, dstip, dstaddr), ` +
    `src_port=coalesce(src_port, srcport), ` +
    `dest_port=coalesce(dest_port, dstport), ` +
    `transport=coalesce(transport, protocol, proto), ` +
    `policy_name=coalesce(policy_name, policyid), ` +
    `device=coalesce(device, devname, exporter_ip, host) ` +
    tableClause
  );
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` link for raw drop events.
 */
export function buildDropsRawEventsUrl(options: {
  index: string;
  enforcerKind: DropsEnforcerKind;
  sourcetypes: readonly string[];
  srcIp: string;
  destIp: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const src = literal(options.srcIp, 128);
  const dst = literal(options.destIp, 128);

  let q: string;
  if (options.enforcerKind === "ftd") {
    q = `search index=${index} sourcetype="cisco:sfw:estreamer" (AC_RuleAction="*Block*" OR AC_RuleAction="*Drop*" OR AC_RuleAction="*Deny*" OR AC_RuleAction="Reset") NOT AC_RuleAction="Allow*" (InitiatorIP="${src}" OR src_ip="${src}") (ResponderIP="${dst}" OR dest_ip="${dst}")`;
  } else if (options.enforcerKind === "hubble") {
    q = `search index=${index} sourcetype="cilium:hubble:flow" (flow.verdict="DROPPED" OR verdict="DROPPED") (src_ip="${src}" OR flow.IP.source="${src}") (dest_ip="${dst}" OR flow.IP.destination="${dst}")`;
  } else if (options.enforcerKind === "nd") {
    const endpoints = buildFlowEndpointPredicates({
      filter: { src, dst },
      srcFields: ["srcIp"],
      dstFields: ["dstIp"],
      endpointVariants: ipv4MappedVariants,
    }).join(" ");
    q = `search index=${index} sourcetype="cisco:dc:nd:flows" (stats{}.dropPktCount>0 OR stats{}.dropReasons{}=* OR dropPktCount>0) ${endpoints}`;
  } else if (options.enforcerKind === "aci") {
    q = `search index=${index} (sourcetype="cisco:dc:aci:class" OR sourcetype="cisco:dc:aci:syslog") (src_ip="${src}" OR srcIp="${src}") (dest_ip="${dst}" OR dstIp="${dst}")`;
  } else if (options.enforcerKind === "juniper_srx") {
    const stFilter = sourcetypeOrClause(JUNIPER_SRX_SOURCETYPES);
    q = `search index=${index} ${stFilter} (action IN ("deny", "denied", "drop", "dropped", "reject", "rejected", "block", "blocked") OR "RT_FLOW_SESSION_DENY") (src_ip="${src}" OR src="${src}" OR source-address="${src}") (dest_ip="${dst}" OR dest="${dst}" OR dst="${dst}" OR destination-address="${dst}")`;
  } else if (options.enforcerKind === "checkpoint") {
    const stFilter = sourcetypeOrClause(CHECKPOINT_SOURCETYPES);
    q = `search index=${index} ${stFilter} action IN ("drop", "dropped", "reject", "rejected", "block", "blocked", "deny", "denied") (src_ip="${src}" OR src="${src}") (dest_ip="${dst}" OR dst="${dst}" OR dest="${dst}")`;
  } else if (options.enforcerKind === "nsx_dfw") {
    const stFilter = sourcetypeOrClause(NSX_DFW_SOURCETYPES);
    q = `search index=${index} ${stFilter} (action IN ("deny", "denied", "drop", "dropped", "reject", "rejected") OR verdict IN ("DENY", "DROP", "REJECT")) (src_ip="${src}" OR src="${src}") (dest_ip="${dst}" OR dest="${dst}" OR dst="${dst}")`;
  } else if (options.enforcerKind === "panos") {
    q = `search index=${index} sourcetype="pan:traffic" (vendor_action IN ("deny", "drop", "reset-both", "reset-client", "reset-server") OR action IN ("deny", "drop", "reset-both", "reset-client", "reset-server")) (src_ip="${src}" OR src="${src}") (dest_ip="${dst}" OR dest="${dst}")`;
  } else if (options.enforcerKind === "fortigate") {
    const stFilter = sourcetypeOrClause(FORTIGATE_SOURCETYPES);
    q = `search index=${index} ${stFilter} action="deny" (src_ip="${src}" OR srcip="${src}" OR src="${src}") (dest_ip="${dst}" OR dstip="${dst}" OR dest="${dst}")`;
  } else if (options.enforcerKind === "cloudflare_waf") {
    const stFilter = sourcetypeOrClause(CLOUDFLARE_WAF_SOURCETYPES);
    q = `search index=${index} ${stFilter} (WAFAction IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied") OR waf_action IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied") OR action IN ("block", "blocked", "drop", "dropped", "challenge", "managed_challenge", "jschallenge", "interactive_challenge", "deny", "denied")) (src_ip="${src}" OR ClientIP="${src}") (dest_ip="${dst}" OR OriginIP="${dst}" OR EdgeServerIP="${dst}" OR ZoneName="${dst}" OR vip="${dst}")`;
  } else if (options.enforcerKind === "mcd") {
    const stFilter = sourcetypeOrClause(MCD_SOURCETYPES);
    q = `search index=${index} ${stFilter} (vendor_action IN ("DENY", "DROP", "BLOCK") OR action IN ("DENY", "blocked", "block", "drop", "DROP", "BLOCK") OR mcd_action IN ("DENY", "DROP", "BLOCK")) (src_ip="${src}" OR connection.srcIp="${src}" OR endToEndConnection.srcIp="${src}") (dest_ip="${dst}" OR egressDestIp="${dst}" OR connection.destIp="${dst}" OR endToEndConnection.destIp="${dst}")`;
  } else {
    const sts = options.sourcetypes.filter(Boolean);
    const stFilter = sts.length
      ? `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")}) `
      : "";
    q = `search index=${index} ${stFilter}(src_ip="${src}" OR srcip="${src}" OR srcaddr="${src}") (dest_ip="${dst}" OR dstip="${dst}" OR dstaddr="${dst}")`;
  }

  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedDropEvent {
  enforcerKind: DropsEnforcerKind;
  enforcerLabel: string;
  sourcetype: string;
  timestamp: number;
  device: string;
  srcIp: string;
  destIp: string;
  srcPort?: number;
  destPort?: number;
  protocol?: string;
  serviceKey: string;
  serviceLabel?: string;
  nativeReason: string;
  shortReason: string;
  attributed: boolean;
  packets?: number;
  bytes?: number;
  dedupKey?: string;
  srcPodLabel?: string;
  destPodLabel?: string;
  nativeDetails: string[];
}

export interface DropsPairRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  srcIp: string;
  destIp: string;
  serviceKey: string;
  serviceLabel?: string;
  enforcerKind: DropsEnforcerKind;
  enforcerLabel: string;
  primaryReason: string;
  attributed: boolean;
  eventCount: number;
  packetCount?: number;
  byteCount?: number;
  devices: string[];
  sourcetypes: string[];
  nativeDetails: string[];
  srcPods: string[];
  destPods: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface DropsInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: DropsPairRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  timelineEvents: ProtocolTimelineEvent[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  bannerState?:
    "empty" | "partial" | "blocked" | "unavailable" | "stale_config";
  bannerReason?: string;
  checkedAt: number;
}

function asString(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return "";
}

function asStringArray(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap((v) => asStringArray(v));
  if (typeof value === "string") {
    const t = value.trim();
    return t ? [t] : [];
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return [String(value)];
  }
  return [];
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

/** Nexus Dashboard may emit IPv4 endpoints in IPv4-mapped IPv6 form. */
function canonicalIp(value: string): string {
  if (!value) return value;
  try {
    return normalizeIp(value);
  } catch {
    return value;
  }
}

function asNumberSum(value: unknown): number | undefined {
  if (Array.isArray(value)) {
    let total = 0;
    let found = false;
    for (const item of value) {
      const n = asFiniteNumber(item);
      if (n !== undefined) {
        total += Math.max(0, n);
        found = true;
      }
    }
    return found ? total : undefined;
  }
  const n = asFiniteNumber(value);
  return n !== undefined ? Math.max(0, n) : undefined;
}

function asPort(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && Number.isInteger(num) && num > 0 && num <= 65535) {
    return num;
  }
  return undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) return num;
  if (typeof value === "string" && value.trim()) {
    const parsed = Date.parse(value.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed / 1000);
    }
  }
  return undefined;
}

function asObject(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function normalizeProtocolName(value: unknown): string | undefined {
  const raw = asString(value).toUpperCase();
  if (!raw || raw === "0") return undefined;
  if (raw === "6") return "TCP";
  if (raw === "17") return "UDP";
  if (raw === "1") return "ICMP";
  if (raw === "58") return "IPV6-ICMP";
  if (raw === "132") return "SCTP";
  return raw;
}

function buildServiceDescriptor(
  protocol?: string,
  destPort?: number,
): { serviceKey: string; serviceLabel?: string } {
  if (protocol && destPort !== undefined) {
    return {
      serviceKey: `${protocol.toLowerCase()}_${destPort}`,
      serviceLabel: `${protocol}/${destPort}`,
    };
  }
  if (destPort !== undefined) {
    return {
      serviceKey: `port_${destPort}`,
      serviceLabel: String(destPort),
    };
  }
  if (protocol) {
    return {
      serviceKey: protocol.toLowerCase(),
      serviceLabel: protocol,
    };
  }
  return { serviceKey: "any" };
}

function isFtdDenyAction(action: string): boolean {
  const lower = action.trim().toLowerCase();
  if (!lower) return false;
  if (/^(allow|trust|monitor)\b/.test(lower)) return false;
  return /\b(block|drop|reset|deny|reject)\b/.test(lower);
}

const GENERIC_DENY_RE =
  /^(?:block(?:ed)?|deny|denied|drop(?:ped)?|reject(?:ed)?|reset(?:-client|-server|-both)?|client-rst|server-rst)$/i;

const JUNIPER_DENY_RE =
  /^(?:deny|denied|drop|dropped|reject|rejected|block|blocked)$/i;

const CHECKPOINT_DENY_RE =
  /^(?:drop(?:ped)?|reject(?:ed)?|block(?:ed)?|deny|denied)$/i;

const NSX_DFW_DENY_RE = /^(?:deny|denied|drop|dropped|reject|rejected)$/i;

const PANOS_DENY_ACTIONS = new Set([
  "deny",
  "drop",
  "reset-both",
  "reset-client",
  "reset-server",
]);

const FORTIGATE_DENY_ACTIONS = new Set(["deny"]);

const CLOUDFLARE_WAF_DENY_RE =
  /^(?:block(?:ed)?|drop(?:ped)?|challenge|managed_challenge|jschallenge|interactive_challenge|deny|denied)$/i;

const MCD_DENY_RE = /^(?:deny|denied|block(?:ed)?|drop(?:ped)?)$/i;

const JUNIPER_SRX_ST_SET = new Set<string>(JUNIPER_SRX_SOURCETYPES);
const CHECKPOINT_ST_SET = new Set<string>(CHECKPOINT_SOURCETYPES);
const NSX_DFW_ST_SET = new Set<string>(NSX_DFW_SOURCETYPES);
const FORTIGATE_ST_SET = new Set<string>(FORTIGATE_SOURCETYPES);

function detectSourceKind(
  row: ProtocolRow,
  hint?: DropsEnforcerKind,
): DropsEnforcerKind {
  const st = asString(row.sourcetype).toLowerCase();
  if (st === "cisco:sfw:estreamer") return "ftd";
  if (st === "cilium:hubble:flow") return "hubble";
  if (st === "cisco:dc:nd:flows") return "nd";
  if (st.startsWith("cisco:dc:aci")) return "aci";
  if (hint) return hint;
  if (JUNIPER_SRX_ST_SET.has(st)) return "juniper_srx";
  if (CHECKPOINT_ST_SET.has(st)) return "checkpoint";
  if (NSX_DFW_ST_SET.has(st)) return "nsx_dfw";
  if (st === "pan:traffic") return "panos";
  if (FORTIGATE_ST_SET.has(st)) return "fortigate";
  if (st.startsWith("cloudflare:")) return "cloudflare_waf";
  if (st.startsWith("cisco:multicloud:defense")) return "mcd";
  if (row.AC_RuleAction !== undefined || row.InitiatorIP !== undefined) {
    return "ftd";
  }
  if (
    row.flow !== undefined ||
    row["flow.verdict"] !== undefined ||
    row.drop_reason_desc !== undefined
  ) {
    return "hubble";
  }
  if (
    row.dropPktCount !== undefined ||
    row.dropReasons !== undefined ||
    row.stats !== undefined
  ) {
    return "nd";
  }
  if (
    row.component === "acllogDropL3Pkt" ||
    (typeof row.dn === "string" && row.dn.includes("acllog"))
  ) {
    return "aci";
  }
  if (row.dfw_rule_id !== undefined) return "nsx_dfw";
  if (row.layer_name !== undefined || row.layer_uuid !== undefined) {
    return "checkpoint";
  }
  if (row.vsys !== undefined) return "panos";
  if (row.vd !== undefined || row.logid !== undefined) return "fortigate";
  if (row.mcd_action !== undefined || row.mcd_rule !== undefined) return "mcd";
  if (row.waf_action !== undefined || row.WAFAction !== undefined) {
    return "cloudflare_waf";
  }
  return "firewall";
}

/**
 * Normalizes one drop/deny row from any of the supported source families
 * preserving native vendor reasons and action vocabularies without conflation.
 */
export function normalizeDropsRow(
  row: ProtocolRow,
  hintKind?: DropsEnforcerKind,
): NormalizedDropEvent | undefined {
  const kind = detectSourceKind(row, hintKind);
  const timestamp = asEpochSeconds(row._time) ?? 0;
  const host = asString(row.host);

  if (kind === "ftd") {
    const action = asString(row.AC_RuleAction ?? row.action);
    if (!isFtdDenyAction(action)) return undefined;
    const srcIp = asString(row.InitiatorIP ?? row.src_ip);
    const destIp = asString(row.ResponderIP ?? row.dest_ip);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.InitiatorPort ?? row.src_port);
    const destPort = asPort(row.ResponderPort ?? row.dest_port);
    const protocol = normalizeProtocolName(row.Protocol ?? row.protocol);
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const ruleName = asString(row.AccessControlRuleName ?? row.rule_name);
    const device =
      asString(row.Device) || asString(row.DeviceIP) || host || "ftd";
    const deviceIp = asString(row.DeviceIP);
    const ingressZone = asString(row.IngressZone);
    const egressZone = asString(row.EgressZone);
    const app = asString(row.Application);

    const initPkts = asFiniteNumber(row.InitiatorPackets);
    const respPkts = asFiniteNumber(row.ResponderPackets);
    const packets =
      initPkts !== undefined || respPkts !== undefined
        ? (initPkts ?? 0) + (respPkts ?? 0)
        : undefined;
    const initBytes = asFiniteNumber(row.InitiatorBytes);
    const respBytes = asFiniteNumber(row.ResponderBytes);
    const bytes =
      initBytes !== undefined || respBytes !== undefined
        ? (initBytes ?? 0) + (respBytes ?? 0)
        : undefined;

    const nativeReason = ruleName ? `${action} (${ruleName})` : action;
    const nativeDetails: string[] = [`AC_RuleAction: ${action}`];
    if (ruleName) nativeDetails.push(`AccessControlRuleName: ${ruleName}`);
    if (ingressZone || egressZone) {
      nativeDetails.push(`Zones: ${ingressZone || "?"} → ${egressZone || "?"}`);
    }
    if (app) nativeDetails.push(`Application: ${app}`);
    if (device) {
      nativeDetails.push(
        deviceIp && deviceIp !== device
          ? `Device: ${device} (${deviceIp})`
          : `Device: ${device}`,
      );
    }

    return {
      enforcerKind: "ftd",
      enforcerLabel: ENFORCER_LABELS.ftd,
      sourcetype: asString(row.sourcetype) || "cisco:sfw:estreamer",
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason: action,
      attributed: Boolean(ruleName || action),
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "hubble") {
    const flow = asObject(row.flow);
    const ipObj = asObject(flow?.IP);
    const l4Obj = asObject(flow?.l4);
    const tcpObj = asObject(l4Obj?.TCP);
    const udpObj = asObject(l4Obj?.UDP);
    const srcObj = asObject(flow?.source);
    const dstObj = asObject(flow?.destination);

    const verdict = asString(
      row.verdict ?? row["flow.verdict"] ?? flow?.verdict,
    ).toUpperCase();
    if (verdict !== "DROPPED") return undefined;

    const srcIp = asString(
      row.src_ip ?? row["flow.IP.source"] ?? ipObj?.source,
    );
    const destIp = asString(
      row.dest_ip ?? row["flow.IP.destination"] ?? ipObj?.destination,
    );
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(
      row.src_port ??
        tcpObj?.source_port ??
        udpObj?.source_port ??
        row["flow.l4.TCP.source_port"] ??
        row["flow.l4.UDP.source_port"],
    );
    const destPort = asPort(
      row.dest_port ??
        tcpObj?.destination_port ??
        udpObj?.destination_port ??
        row["flow.l4.TCP.destination_port"] ??
        row["flow.l4.UDP.destination_port"],
    );
    const inferredProto =
      tcpObj || row["flow.l4.TCP.destination_port"] !== undefined
        ? "TCP"
        : udpObj || row["flow.l4.UDP.destination_port"] !== undefined
          ? "UDP"
          : undefined;
    const protocol = normalizeProtocolName(
      row.transport ?? row.protocol ?? inferredProto,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const dropReasonDesc = asString(
      row.drop_reason_desc ??
        row["flow.drop_reason_desc"] ??
        flow?.drop_reason_desc,
    );
    const dropReasonCode = asString(
      row.drop_reason ?? row["flow.drop_reason"] ?? flow?.drop_reason,
    );

    const rawNode =
      asString(row.node) ||
      asString(flow?.node_name) ||
      asString(row.node_name) ||
      asString(row.device) ||
      host ||
      "cilium-node";
    const device = rawNode.includes("/")
      ? rawNode.split("/").pop() || rawNode
      : rawNode;

    const srcNs = asString(
      row.src_namespace ?? row.namespace ?? srcObj?.namespace,
    );
    const srcPod = asString(row.src_pod ?? row.pod_name ?? srcObj?.pod_name);
    const destNs = asString(row.dest_namespace ?? dstObj?.namespace);
    const destPod = asString(row.dest_pod ?? dstObj?.pod_name);

    const srcPodLabel =
      srcNs && srcPod ? `${srcNs}/${srcPod}` : srcPod || undefined;
    const destPodLabel =
      destNs && destPod ? `${destNs}/${destPod}` : destPod || undefined;

    const attributed = Boolean(
      dropReasonDesc || (dropReasonCode && dropReasonCode !== "0"),
    );
    const nativeReason =
      dropReasonDesc ||
      (dropReasonCode && dropReasonCode !== "0"
        ? `drop_reason ${dropReasonCode}`
        : "DROPPED (unattributed)");

    const nativeDetails: string[] = [`verdict: ${verdict}`];
    if (dropReasonDesc)
      nativeDetails.push(`drop_reason_desc: ${dropReasonDesc}`);
    if (dropReasonCode) nativeDetails.push(`drop_reason: ${dropReasonCode}`);
    if (srcPodLabel) nativeDetails.push(`source pod: ${srcPodLabel}`);
    if (destPodLabel) nativeDetails.push(`dest pod: ${destPodLabel}`);
    if (device) nativeDetails.push(`node: ${device}`);

    const flowTs = timestamp || asEpochSeconds(flow?.time) || 0;

    return {
      enforcerKind: "hubble",
      enforcerLabel: ENFORCER_LABELS.hubble,
      sourcetype: asString(row.sourcetype) || "cilium:hubble:flow",
      timestamp: flowTs,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason: dropReasonDesc || "DROPPED",
      attributed,
      ...(srcPodLabel ? { srcPodLabel } : {}),
      ...(destPodLabel ? { destPodLabel } : {}),
      nativeDetails,
    };
  }

  if (kind === "nd") {
    const srcIp = canonicalIp(asString(row.srcIp ?? row.src_ip));
    const destIp = canonicalIp(asString(row.dstIp ?? row.dest_ip));
    if (!srcIp || !destIp) return undefined;

    let dropPktCount = asNumberSum(row.dropPktCount) ?? 0;
    const reasonSet = new Set<string>();
    for (const r of asStringArray(row.dropReasons)) {
      if (r && r !== "0" && r.toLowerCase() !== "none" && r !== "N/A") {
        reasonSet.add(r);
      }
    }

    const dropStatsNodes: string[] = [];
    const allStatsNodes: string[] = [];
    if (Array.isArray(row.stats)) {
      let statsDropSum = 0;
      for (const entry of row.stats) {
        const obj = asObject(entry);
        if (!obj) continue;
        const cnt = asFiniteNumber(obj.dropPktCount);
        if (cnt !== undefined && cnt > 0) statsDropSum += cnt;
        let entryHasReason = false;
        for (const r of asStringArray(obj.dropReasons)) {
          if (r && r !== "0" && r.toLowerCase() !== "none" && r !== "N/A") {
            reasonSet.add(r);
            entryHasReason = true;
          }
        }
        const entryNodes = asStringArray(obj.nodeNames);
        for (const n of entryNodes) {
          if (!allStatsNodes.includes(n)) allStatsNodes.push(n);
        }
        if (
          ((cnt !== undefined && cnt > 0) || entryHasReason) &&
          entryNodes.length
        ) {
          if (!dropStatsNodes.includes(entryNodes[0])) {
            dropStatsNodes.push(entryNodes[0]);
          }
        }
      }
      if (dropPktCount === 0 && statsDropSum > 0) {
        dropPktCount = statsDropSum;
      }
    }

    const dropReasons = [...reasonSet];
    if (dropPktCount <= 0 && dropReasons.length === 0) return undefined;

    const srcPort = asPort(row.srcPort ?? row.src_port);
    const destPort = asPort(row.dstPort ?? row.dest_port);
    const protocol = normalizeProtocolName(
      row.protocolName ?? row.protocol ?? row.transport,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const fabricName = asString(row.fabricName);
    const ndHost = asString(row.nd_host);
    const rawRowNodes = asStringArray(row.node);
    const indexedDropNodes: string[] = [];
    if (
      Array.isArray(row.dropPktCount) &&
      Array.isArray(row.node) &&
      row.dropPktCount.length === row.node.length
    ) {
      for (let i = 0; i < row.dropPktCount.length; i += 1) {
        const cnt = asFiniteNumber(row.dropPktCount[i]);
        const n = asString(row.node[i]);
        if (
          cnt !== undefined &&
          cnt > 0 &&
          n &&
          !indexedDropNodes.includes(n)
        ) {
          indexedDropNodes.push(n);
        }
      }
    }
    const rowNodes = [...new Set(rawRowNodes)];
    let effectiveNodes: string[];
    let nodeNotIsolated = false;
    if (indexedDropNodes.length > 0) {
      effectiveNodes = indexedDropNodes;
    } else if (rowNodes.length > 0) {
      effectiveNodes = rowNodes;
    } else if (dropStatsNodes.length > 0) {
      effectiveNodes = dropStatsNodes;
    } else {
      effectiveNodes = allStatsNodes;
      nodeNotIsolated = allStatsNodes.length > 1;
    }
    const node = effectiveNodes[0] ?? "";
    const device =
      node || fabricName || ndHost || asString(row.device) || host || "nd";

    const attributed = dropReasons.length > 0;
    const nativeReason = attributed
      ? dropReasons.join(", ")
      : `${dropPktCount} dropped packets (no reason reported)`;
    const shortReason = attributed
      ? dropReasons[0]
      : `${dropPktCount} dropped pkts`;

    const nativeDetails: string[] = [];
    if (dropReasons.length) {
      nativeDetails.push(`dropReasons: ${dropReasons.join(", ")}`);
    }
    if (dropPktCount > 0) {
      nativeDetails.push(`dropPktCount: ${dropPktCount}`);
    }
    if (fabricName) nativeDetails.push(`fabricName: ${fabricName}`);
    if (ndHost) nativeDetails.push(`nd_host: ${ndHost}`);
    if (effectiveNodes.length > 1) {
      nativeDetails.push(
        nodeNotIsolated
          ? `node: ${node} (other flow nodes: ${effectiveNodes.slice(1).join(", ")}; drop node not isolated)`
          : `node: ${effectiveNodes.join(", ")}`,
      );
    } else if (node) {
      nativeDetails.push(`node: ${node}`);
    }

    return {
      enforcerKind: "nd",
      enforcerLabel: ENFORCER_LABELS.nd,
      sourcetype: asString(row.sourcetype) || "cisco:dc:nd:flows",
      timestamp: timestamp || asEpochSeconds(row.ts) || 0,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(dropPktCount > 0 ? { packets: dropPktCount } : {}),
      nativeDetails,
    };
  }

  if (kind === "aci") {
    const stLower = asString(row.sourcetype).toLowerCase();
    const component = asString(row.component);
    const dn = asString(row.dn);
    const dropReasonRaw = asString(row.drop_reason);
    const contractName = asString(row.contract_name);
    const descr = asString(row.descr);
    const isAclDropL3 =
      component === "acllogDropL3Pkt" ||
      dropReasonRaw.toLowerCase() === "acllogdropl3pkt" ||
      /dropl3pkt/i.test(dn);

    if (stLower === "cisco:dc:aci:syslog") {
      const actionRaw = asString(row.action);
      const looksLikeDrop =
        Boolean(dropReasonRaw) ||
        isAclDropL3 ||
        /\b(drop|deny|block)\b/i.test(`${actionRaw} ${descr}`);
      if (!looksLikeDrop) return undefined;
    } else if (
      stLower === "cisco:dc:aci:class" &&
      !isAclDropL3 &&
      !dropReasonRaw
    ) {
      return undefined;
    }

    const srcIp = asString(row.src_ip ?? row.srcIp);
    const destIp = asString(row.dest_ip ?? row.dstIp);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.srcPort);
    const destPort = asPort(row.dest_port ?? row.dstPort);
    const protocol = normalizeProtocolName(row.protocol ?? row.transport);
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const dnNodeMatch = /topology\/(pod-\d+\/node-\d+)/i.exec(dn);
    const dnTenantMatch = /\/tn-([^/]+)/i.exec(dn);
    const dnVrfMatch = /\/ctx-([^/]+)/i.exec(dn);

    const node = asString(row.node) || (dnNodeMatch ? dnNodeMatch[1] : "");
    const tenant =
      asString(row.tenant) || (dnTenantMatch ? dnTenantMatch[1] : "");
    const vrf =
      asString(row.vrf) ||
      (dnVrfMatch ? dnVrfMatch[1] : asString(row.vrfEncap));
    const device =
      node || asString(row.device) || asString(row.apic_host) || host || "apic";

    const reasonText = dropReasonRaw || (isAclDropL3 ? "acllogDropL3Pkt" : "");
    const attributed = Boolean(reasonText || contractName || descr);
    const nativeReason =
      reasonText && contractName
        ? `${reasonText} (contract ${contractName})`
        : reasonText ||
          (contractName ? `Contract ${contractName}` : "") ||
          descr ||
          "ACI ACL drop";
    const shortReason = contractName || reasonText || "ACL drop";

    const bytes = asFiniteNumber(row.bytes ?? row.pktLen);
    const explicitPackets = asFiniteNumber(row.packets);
    const packets =
      explicitPackets !== undefined
        ? explicitPackets
        : isAclDropL3
          ? 1
          : undefined;

    const nativeDetails: string[] = [];
    if (reasonText) nativeDetails.push(`drop_reason: ${reasonText}`);
    if (contractName) nativeDetails.push(`contract_name: ${contractName}`);
    if (tenant) nativeDetails.push(`tenant: ${tenant}`);
    if (vrf) nativeDetails.push(`vrf: ${vrf}`);
    if (node) nativeDetails.push(`node: ${node}`);
    if (descr) nativeDetails.push(`descr: ${descr}`);
    if (dn) nativeDetails.push(`dn: ${dn}`);

    return {
      enforcerKind: "aci",
      enforcerLabel: ENFORCER_LABELS.aci,
      sourcetype: asString(row.sourcetype) || "cisco:dc:aci:class",
      timestamp: timestamp || asEpochSeconds(row.timeStamp) || 0,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      ...(isAclDropL3 && dn ? { dedupKey: `aci:${dn}` } : {}),
      nativeDetails,
    };
  }

  if (kind === "juniper_srx") {
    const rawReason = asString(row.reason ?? row.drop_reason ?? row.descr);
    const rawAction = asString(row.action);
    const action =
      rawAction || (/RT_FLOW_SESSION_DENY/i.test(rawReason) ? "deny" : "");
    if (!JUNIPER_DENY_RE.test(action)) return undefined;

    const srcIp = asString(row.src_ip ?? row.src ?? row["source-address"]);
    const destIp = asString(
      row.dest_ip ?? row.dest ?? row.dst ?? row["destination-address"],
    );
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row["source-port"]);
    const destPort = asPort(row.dest_port ?? row["destination-port"]);
    const protocol = normalizeProtocolName(
      row.transport ?? row.protocol ?? row["protocol-id"],
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const policyName = asString(row.policy_name ?? row["policy-name"]);
    const ruleName = asString(row.rule_name ?? row.rule);
    const policyRef = policyName || ruleName;
    const srcZone = asString(
      row.src_zone ?? row.source_zone_name ?? row["source-zone-name"],
    );
    const destZone = asString(
      row.dest_zone ??
        row.destination_zone_name ??
        row["destination-zone-name"],
    );
    const device =
      asString(row.device) || asString(row.dvc) || host || "juniper-srx";
    const sourcetype = asString(row.sourcetype) || "juniper:junos:firewall";

    const attributed = Boolean(policyRef || rawReason);
    const nativeReason =
      policyRef && rawReason
        ? `${action} · ${policyRef} (${rawReason})`
        : policyRef
          ? `${action} (${policyRef})`
          : rawReason
            ? `${action} (${rawReason})`
            : action;
    const shortReason = policyRef || rawReason || action;

    const packets = asFiniteNumber(row.packets);
    const bytes = asFiniteNumber(row.bytes);

    const nativeDetails: string[] = [`action: ${action}`];
    if (policyName) nativeDetails.push(`policy_name: ${policyName}`);
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (rawReason) nativeDetails.push(`reason: ${rawReason}`);
    if (srcZone || destZone) {
      nativeDetails.push(`Zones: ${srcZone || "?"} → ${destZone || "?"}`);
    }
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "juniper_srx",
      enforcerLabel: ENFORCER_LABELS.juniper_srx,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "checkpoint") {
    const action = asString(row.action);
    if (!CHECKPOINT_DENY_RE.test(action)) return undefined;

    const srcIp = asString(row.src_ip ?? row.src);
    const destIp = asString(row.dest_ip ?? row.dst ?? row.dest);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.s_port);
    const destPort = asPort(row.dest_port ?? row.service);
    const protocol = normalizeProtocolName(
      row.transport ?? row.proto ?? row.protocol,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const ruleName = asString(row.rule_name ?? row.rule ?? row.rule_uid);
    const policyName = asString(row.policy_name ?? row.policy);
    const layerName = asString(row.layer_name);
    const layerUuid = asString(row.layer_uuid);
    const srcZone = asString(row.src_zone ?? row.inzone);
    const destZone = asString(row.dest_zone ?? row.outzone);
    const reason = asString(row.reason ?? row.drop_reason ?? row.logdesc);
    const policyRef = ruleName || policyName || layerName;
    const device =
      asString(row.device) ||
      asString(row.origin) ||
      asString(row.orig) ||
      asString(row.dvc) ||
      host ||
      "checkpoint";
    const sourcetype = asString(row.sourcetype) || "cp_log";

    const attributed = Boolean(policyRef || reason);
    const nativeReason =
      policyRef && reason
        ? `${action} · ${policyRef} (${reason})`
        : policyRef
          ? `${action} (${policyRef})`
          : reason
            ? `${action} (${reason})`
            : action;
    const shortReason = policyRef || reason || action;

    const packets = asFiniteNumber(row.packets);
    const bytes = asFiniteNumber(row.bytes);

    const nativeDetails: string[] = [`action: ${action}`];
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (policyName) nativeDetails.push(`policy_name: ${policyName}`);
    if (layerName) nativeDetails.push(`layer_name: ${layerName}`);
    if (layerUuid) nativeDetails.push(`layer_uuid: ${layerUuid}`);
    if (reason) nativeDetails.push(`reason: ${reason}`);
    if (srcZone || destZone) {
      nativeDetails.push(`Zones: ${srcZone || "?"} → ${destZone || "?"}`);
    }
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "checkpoint",
      enforcerLabel: ENFORCER_LABELS.checkpoint,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "nsx_dfw") {
    const action = asString(row.action ?? row.verdict);
    if (!NSX_DFW_DENY_RE.test(action)) return undefined;

    const srcIp = asString(row.src_ip ?? row.src);
    const destIp = asString(row.dest_ip ?? row.dest ?? row.dst);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.srcport);
    const destPort = asPort(row.dest_port ?? row.destport ?? row.dstport);
    const protocol = normalizeProtocolName(
      row.transport ?? row.protocol ?? row.proto,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const dfwRuleId = asString(row.dfw_rule_id ?? row.rule_id ?? row.ruleid);
    const ruleName = asString(row.rule_name ?? row.rule);
    const policyName = asString(
      row.policy_name ?? row.section_name ?? row.policy,
    );
    const zone = asString(row.zone ?? row.logical_switch);
    const vni = asString(row.vni);
    const reason = asString(row.reason ?? row.drop_reason);
    const policyRef =
      ruleName || (dfwRuleId ? `rule ${dfwRuleId}` : "") || policyName;
    const device =
      asString(row.device) ||
      asString(row.dvc) ||
      asString(row.transport_node) ||
      host ||
      "nsx-dfw";
    const sourcetype = asString(row.sourcetype) || "vmware:nsx:dfw";

    const attributed = Boolean(dfwRuleId || ruleName || policyName || reason);
    const nativeReason =
      policyRef && reason
        ? `${action} · ${policyRef} (${reason})`
        : policyRef
          ? `${action} (${policyRef})`
          : reason
            ? `${action} (${reason})`
            : action;
    const shortReason = policyRef || reason || action;

    const packets = asFiniteNumber(row.packets);
    const bytes = asFiniteNumber(row.bytes);

    const nativeDetails: string[] = [`action: ${action}`];
    if (dfwRuleId) nativeDetails.push(`dfw_rule_id: ${dfwRuleId}`);
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (policyName) nativeDetails.push(`policy_name: ${policyName}`);
    if (zone) nativeDetails.push(`zone: ${zone}`);
    if (vni) nativeDetails.push(`vni: ${vni}`);
    if (reason) nativeDetails.push(`reason: ${reason}`);
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "nsx_dfw",
      enforcerLabel: ENFORCER_LABELS.nsx_dfw,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "panos") {
    const action = asString(row.vendor_action ?? row.action);
    if (!PANOS_DENY_ACTIONS.has(action.toLowerCase())) return undefined;

    const srcIp = asString(row.src_ip ?? row.src);
    const destIp = asString(row.dest_ip ?? row.dest);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.srcport);
    const destPort = asPort(row.dest_port ?? row.destport);
    const protocol = normalizeProtocolName(row.transport ?? row.protocol);
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const ruleName = asString(row.rule_name ?? row.rule);
    const reason = asString(row.reason ?? row.session_end_reason);
    const subtype = asString(row.subtype ?? row.log_subtype);
    const vsys = asString(row.vsys ?? row.virtual_system);
    const srcZone = asString(row.src_zone ?? row.from);
    const destZone = asString(row.dest_zone ?? row.to);
    const device =
      asString(row.device) ||
      asString(row.dvc_name) ||
      asString(row.dvc) ||
      asString(row.serial_number) ||
      host ||
      "pan-os";
    const sourcetype = asString(row.sourcetype) || "pan:traffic";

    const explicitPackets = asFiniteNumber(row.packets);
    const pktsIn = asFiniteNumber(row.packets_in);
    const pktsOut = asFiniteNumber(row.packets_out);
    const packets =
      explicitPackets !== undefined
        ? explicitPackets
        : pktsIn !== undefined || pktsOut !== undefined
          ? (pktsIn ?? 0) + (pktsOut ?? 0)
          : undefined;
    const explicitBytes = asFiniteNumber(row.bytes);
    const bytesIn = asFiniteNumber(row.bytes_in);
    const bytesOut = asFiniteNumber(row.bytes_out);
    const bytes =
      explicitBytes !== undefined
        ? explicitBytes
        : bytesIn !== undefined || bytesOut !== undefined
          ? (bytesIn ?? 0) + (bytesOut ?? 0)
          : undefined;

    const attributed = Boolean(ruleName || reason);
    const nativeReason =
      ruleName && reason
        ? `${action} · ${ruleName} (${reason})`
        : ruleName
          ? `${action} (${ruleName})`
          : reason
            ? `${action} (${reason})`
            : action;
    const shortReason = ruleName || reason || action;

    const nativeDetails: string[] = [`action: ${action}`];
    if (subtype) nativeDetails.push(`subtype: ${subtype}`);
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (reason) nativeDetails.push(`reason: ${reason}`);
    if (vsys) nativeDetails.push(`vsys: ${vsys}`);
    if (srcZone || destZone) {
      nativeDetails.push(`Zones: ${srcZone || "?"} → ${destZone || "?"}`);
    }
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "panos",
      enforcerLabel: ENFORCER_LABELS.panos,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "fortigate") {
    const action = asString(row.action);
    if (!FORTIGATE_DENY_ACTIONS.has(action.toLowerCase())) return undefined;

    const srcIp = asString(row.src_ip ?? row.srcip ?? row.src);
    const destIp = asString(row.dest_ip ?? row.dstip ?? row.dest);
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.srcport);
    const destPort = asPort(row.dest_port ?? row.dstport);
    const protocol = normalizeProtocolName(
      row.transport ?? row.proto ?? row.protocol,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const policyName = asString(
      row.policy_name ?? row.policyname ?? row.policyid,
    );
    const ruleName = asString(row.rule_name);
    const policyRef = policyName || ruleName;
    const logid = asString(row.logid);
    const logdesc = asString(row.logdesc);
    const subtype = asString(row.subtype);
    const vd = asString(row.vd ?? row.vdom);
    const srcZone = asString(row.src_zone ?? row.srcintf);
    const destZone = asString(row.dest_zone ?? row.dstintf);
    const reason = asString(row.reason) || logdesc;
    const device =
      asString(row.device) ||
      asString(row.devname) ||
      asString(row.devid) ||
      host ||
      "fortigate";
    const sourcetype = asString(row.sourcetype) || "fortigate_traffic";

    const explicitPackets = asFiniteNumber(row.packets);
    const sentPkt = asFiniteNumber(row.sentpkt);
    const rcvdPkt = asFiniteNumber(row.rcvdpkt);
    const packets =
      explicitPackets !== undefined
        ? explicitPackets
        : sentPkt !== undefined || rcvdPkt !== undefined
          ? (sentPkt ?? 0) + (rcvdPkt ?? 0)
          : undefined;
    const explicitBytes = asFiniteNumber(row.bytes);
    const sentByte = asFiniteNumber(row.sentbyte);
    const rcvdByte = asFiniteNumber(row.rcvdbyte);
    const bytes =
      explicitBytes !== undefined
        ? explicitBytes
        : sentByte !== undefined || rcvdByte !== undefined
          ? (sentByte ?? 0) + (rcvdByte ?? 0)
          : undefined;

    const attributed = Boolean(policyRef || reason || logid);
    const nativeReason =
      policyRef && reason
        ? `${action} · policy ${policyRef} (${reason})`
        : policyRef
          ? `${action} (policy ${policyRef})`
          : reason
            ? `${action} (${reason})`
            : action;
    const shortReason = policyRef ? `policy ${policyRef}` : reason || action;

    const nativeDetails: string[] = [`action: ${action}`];
    if (subtype) nativeDetails.push(`subtype: ${subtype}`);
    if (logid) nativeDetails.push(`logid: ${logid}`);
    if (logdesc) nativeDetails.push(`logdesc: ${logdesc}`);
    if (policyName) nativeDetails.push(`policy_name: ${policyName}`);
    if (vd) nativeDetails.push(`vd: ${vd}`);
    if (srcZone || destZone) {
      nativeDetails.push(`Zones: ${srcZone || "?"} → ${destZone || "?"}`);
    }
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "fortigate",
      enforcerLabel: ENFORCER_LABELS.fortigate,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "cloudflare_waf") {
    const action = asString(row.waf_action ?? row.WAFAction ?? row.action);
    if (!CLOUDFLARE_WAF_DENY_RE.test(action)) return undefined;

    const srcIp = asString(row.src_ip ?? row.ClientIP);
    const zone = asString(
      row.zone ?? row.ZoneName ?? row.cdn_colo ?? row.EdgeColoCode,
    );
    const destIp =
      asString(
        row.dest_ip ??
          row.OriginIP ??
          row.EdgeServerIP ??
          row.ZoneName ??
          row.vip,
      ) ||
      zone ||
      "cloudflare-edge";
    if (!srcIp) return undefined;

    const srcPort = asPort(row.src_port ?? row.ClientSrcPort);
    const destPort = asPort(row.dest_port ?? row.OriginPort ?? row.EdgeEndPort);
    const protocol = normalizeProtocolName(row.transport ?? row.protocol);
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const ruleName = asString(
      row.rule_name ?? row.waf_rule ?? row.WAFRuleID ?? row.rule_id,
    );
    const reason = asString(
      row.reason ??
        row.WAFProfile ??
        row.FirewallMatchesSources ??
        row.drop_reason,
    );
    const device =
      asString(row.device) ||
      asString(row.cdn_colo) ||
      asString(row.EdgeColoCode) ||
      host ||
      "cloudflare-edge";
    const sourcetype = asString(row.sourcetype) || "cloudflare:waf";
    const bytes = asFiniteNumber(
      row.bytes ?? row.ClientRequestBytes ?? row.bytes_in,
    );

    const attributed = Boolean(ruleName || reason);
    const nativeReason =
      ruleName && reason
        ? `WAF ${action} · rule ${ruleName} (${reason})`
        : ruleName
          ? `WAF ${action} (rule ${ruleName})`
          : reason
            ? `WAF ${action} (${reason})`
            : `WAF ${action}`;
    const shortReason = ruleName
      ? `WAF ${action} (${ruleName})`
      : `WAF ${action}`;

    const nativeDetails: string[] = [`action: ${action}`];
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (reason) nativeDetails.push(`reason: ${reason}`);
    if (zone) nativeDetails.push(`zone: ${zone}`);
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "cloudflare_waf",
      enforcerLabel: ENFORCER_LABELS.cloudflare_waf,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  if (kind === "mcd") {
    const connObj = asObject(row.connection);
    const e2eObj = asObject(row.endToEndConnection);
    const ruleObj = asObject(row.rule);
    const action = asString(
      row.verdict ?? row.mcd_action ?? row.vendor_action ?? row.action,
    );
    if (!MCD_DENY_RE.test(action)) return undefined;

    const srcIp = asString(
      row.src_ip ??
        row["connection.srcIp"] ??
        row["endToEndConnection.srcIp"] ??
        connObj?.srcIp ??
        e2eObj?.srcIp,
    );
    const destIp = asString(
      row.dest_ip ??
        row.egressDestIp ??
        row["connection.destIp"] ??
        row["endToEndConnection.destIp"] ??
        connObj?.destIp ??
        e2eObj?.destIp,
    );
    if (!srcIp || !destIp) return undefined;

    const srcPort = asPort(
      row.src_port ??
        row.ingressSrcPort ??
        row["connection.srcPort"] ??
        connObj?.srcPort,
    );
    const destPort = asPort(
      row.dest_port ??
        row.egressDestPort ??
        row["connection.dstPort"] ??
        connObj?.dstPort,
    );
    const protocol = normalizeProtocolName(
      row.transport ??
        row.protocol ??
        row["connection.protocol"] ??
        connObj?.protocol,
    );
    const { serviceKey, serviceLabel } = buildServiceDescriptor(
      protocol,
      destPort,
    );

    const ruleName = asString(
      row.rule_name ??
        row.mcd_rule ??
        row.signature ??
        row.signature_id ??
        row["rule.id"] ??
        ruleObj?.id,
    );
    const reason = asString(
      row.reason ?? row.drop_reason ?? row.category ?? row.statusText,
    );
    const srcZone = asString(row.src_zone ?? row.availabilityZone);
    const device =
      asString(row.device) ||
      asString(row.dvc) ||
      asString(row.gatewayName) ||
      host ||
      "mcd-gateway";
    const sourcetype =
      asString(row.sourcetype) || "cisco:multicloud:defense:waf";

    const packets = asFiniteNumber(row.packets);
    const bytes = asFiniteNumber(row.bytes);

    const attributed = Boolean(ruleName || reason);
    const nativeReason =
      ruleName && reason
        ? `${action} · ${ruleName} (${reason})`
        : ruleName
          ? `${action} (${ruleName})`
          : reason
            ? `${action} (${reason})`
            : action;
    const shortReason = ruleName || reason || action;

    const nativeDetails: string[] = [`action: ${action}`];
    if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
    if (reason) nativeDetails.push(`reason: ${reason}`);
    if (srcZone) nativeDetails.push(`src_zone: ${srcZone}`);
    if (device) nativeDetails.push(`device: ${device}`);
    nativeDetails.push(`sourcetype: ${sourcetype}`);

    return {
      enforcerKind: "mcd",
      enforcerLabel: ENFORCER_LABELS.mcd,
      sourcetype,
      timestamp,
      device,
      srcIp,
      destIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(destPort !== undefined ? { destPort } : {}),
      ...(protocol ? { protocol } : {}),
      serviceKey,
      ...(serviceLabel ? { serviceLabel } : {}),
      nativeReason,
      shortReason,
      attributed,
      ...(packets !== undefined ? { packets } : {}),
      ...(bytes !== undefined ? { bytes } : {}),
      nativeDetails,
    };
  }

  // Generic Firewall / Cloud Flow-Log Denies
  const action = asString(row.action ?? row.verdict);
  if (!GENERIC_DENY_RE.test(action)) return undefined;

  const srcIp = asString(row.src_ip ?? row.srcip ?? row.srcaddr);
  const destIp = asString(row.dest_ip ?? row.dstip ?? row.dstaddr);
  if (!srcIp || !destIp) return undefined;

  const srcPort = asPort(row.src_port ?? row.srcport);
  const destPort = asPort(row.dest_port ?? row.dstport);
  const protocol = normalizeProtocolName(
    row.transport ?? row.protocol ?? row.proto,
  );
  const { serviceKey, serviceLabel } = buildServiceDescriptor(
    protocol,
    destPort,
  );

  const reason = asString(row.reason ?? row.drop_reason);
  const ruleName = asString(row.rule_name);
  const aclName = asString(row.acl_name);
  const policyName = asString(row.policy_name);
  const policyRef = ruleName || aclName || policyName;
  const device =
    asString(row.device) || asString(row.exporter_ip) || host || "firewall";
  const exporterIp = asString(row.exporter_ip);
  const sourcetype = asString(row.sourcetype) || "firewall:deny";

  const attributed = Boolean(policyRef || reason);
  const nativeReason =
    policyRef && reason
      ? `${action} · ${policyRef} (${reason})`
      : policyRef
        ? `${action} (${policyRef})`
        : reason
          ? `${action} (${reason})`
          : action;
  const shortReason = policyRef || reason || action;

  const packets = asFiniteNumber(row.packets);
  const bytes = asFiniteNumber(row.bytes);

  const nativeDetails: string[] = [`action: ${action}`];
  if (reason) nativeDetails.push(`reason: ${reason}`);
  if (ruleName) nativeDetails.push(`rule_name: ${ruleName}`);
  if (aclName) nativeDetails.push(`acl_name: ${aclName}`);
  if (policyName) nativeDetails.push(`policy_name: ${policyName}`);
  if (device) nativeDetails.push(`device: ${device}`);
  if (exporterIp && exporterIp !== device) {
    nativeDetails.push(`exporter_ip: ${exporterIp}`);
  }
  if (sourcetype) nativeDetails.push(`sourcetype: ${sourcetype}`);

  return {
    enforcerKind: "firewall",
    enforcerLabel: ENFORCER_LABELS.firewall,
    sourcetype,
    timestamp,
    device,
    srcIp,
    destIp,
    ...(srcPort !== undefined ? { srcPort } : {}),
    ...(destPort !== undefined ? { destPort } : {}),
    ...(protocol ? { protocol } : {}),
    serviceKey,
    ...(serviceLabel ? { serviceLabel } : {}),
    nativeReason,
    shortReason,
    attributed,
    ...(packets !== undefined ? { packets } : {}),
    ...(bytes !== undefined ? { bytes } : {}),
    nativeDetails,
  };
}

function buildSparklineBuckets(
  events: readonly NormalizedDropEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedDropEvent) => number | undefined,
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const sums = new Array<number>(buckets).fill(0);
  const seen = new Array<boolean>(buckets).fill(false);
  for (const ev of events) {
    const val = extract(ev);
    if (val === undefined) continue;
    const ts = ev.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    sums[idx] += val;
    seen[idx] = true;
  }
  const activeBuckets = seen.filter(Boolean).length;
  return activeBuckets >= 2 ? sums : [];
}

/**
 * Pure aggregation of normalized multi-vendor drop events into Overview rows,
 * KPI tiles, Source × Destination HeatMatrix, SwimlaneTimeline, and plain-language verdict.
 */
export function buildDropsAnalysis(options: {
  events: readonly { event: NormalizedDropEvent; indexName: string }[];
  thresholds: ResolvedDropsThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  unqualifiedOnly?: boolean;
}): DropsInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    unqualifiedOnly = false,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial = anyPartialOutcome || capped || anyDegraded;

  // Deduplicate ACI acllogDropL3Pkt repolls across APIC polls by DN.
  const deduped: { event: NormalizedDropEvent; indexName: string }[] = [];
  const seenDedupKeys = new Set<string>();
  for (const entry of events) {
    if (entry.event.dedupKey) {
      if (seenDedupKeys.has(entry.event.dedupKey)) continue;
      seenDedupKeys.add(entry.event.dedupKey);
    }
    deduped.push(entry);
  }

  if (!deduped.length) {
    if (anyBlocked) {
      return {
        verdict: "Source evidence could not be read for this role.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Blocked",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "blocked",
        bannerReason:
          outcomes.find((o) => o.state === "blocked")?.detail ??
          "Access denied for one or more source indexes.",
        checkedAt: nowSec,
      };
    }
    if (anyUnavailable) {
      return {
        verdict: "One or more configured sources failed in this UTC window.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unavailable",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped,
        bannerState: "unavailable",
        bannerReason:
          outcomes.find((o) => o.state === "unavailable")?.detail ??
          "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before matching drop events could be confirmed.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Capped",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped: true,
        bannerState: "partial",
        bannerReason:
          "Search hit row cap with zero matching drop events; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (unqualifiedOnly) {
      return {
        verdict:
          "Juniper SRX, Check Point, NSX DFW, PAN-OS, FortiGate, Cloudflare, and Multicloud Defense drop feeds are unqualified until live readback — those sources are not covered.",
        verdictStatus: "not_covered",
        coverageStatus: "not_covered",
        coverageLabel: "Not covered",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes,
        capped: false,
        bannerState: "unavailable",
        bannerReason:
          "Unqualified multi-vendor drop TAs stay fail-closed until live schema readback.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict: "No drops observed in configured sources.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel: "None observed",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      outcomes,
      capped: false,
      bannerState: "empty",
      bannerReason:
        "No matching deny or drop events observed in configured sources for this UTC window.",
      checkedAt: nowSec,
    };
  }

  // Group by (srcIp, destIp, enforcerKind, serviceKey)
  interface GroupBucket {
    id: string;
    srcIp: string;
    destIp: string;
    enforcerKind: DropsEnforcerKind;
    enforcerLabel: string;
    serviceKey: string;
    serviceLabel?: string;
    indexName: string;
    events: NormalizedDropEvent[];
  }
  const groups = new Map<string, GroupBucket>();

  for (const entry of deduped) {
    const ev = entry.event;
    const id = makeDropRowId(
      ev.srcIp,
      ev.destIp,
      ev.enforcerKind,
      ev.serviceKey,
    );
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
      if (!existing.serviceLabel && ev.serviceLabel) {
        existing.serviceLabel = ev.serviceLabel;
      }
    } else {
      groups.set(id, {
        id,
        srcIp: ev.srcIp,
        destIp: ev.destIp,
        enforcerKind: ev.enforcerKind,
        enforcerLabel: ev.enforcerLabel,
        serviceKey: ev.serviceKey,
        ...(ev.serviceLabel ? { serviceLabel: ev.serviceLabel } : {}),
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: DropsPairRow[] = [];
  for (const group of groups.values()) {
    const eventCount = group.events.length;
    const packetEvents = group.events
      .map((e) => e.packets)
      .filter((p): p is number => p !== undefined);
    const byteEvents = group.events
      .map((e) => e.bytes)
      .filter((b): b is number => b !== undefined);
    const packetCount = packetEvents.length
      ? packetEvents.reduce((a, b) => a + b, 0)
      : undefined;
    const byteCount = byteEvents.length
      ? byteEvents.reduce((a, b) => a + b, 0)
      : undefined;

    const reasonCounts = new Map<string, number>();
    let anyAttributed = false;
    for (const ev of group.events) {
      if (ev.attributed) anyAttributed = true;
      reasonCounts.set(
        ev.nativeReason,
        (reasonCounts.get(ev.nativeReason) ?? 0) + 1,
      );
    }
    const primaryReason =
      [...reasonCounts.entries()].sort(
        (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
      )[0]?.[0] ?? "Drop observed";

    const devices = [...new Set(group.events.map((e) => e.device))];
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);
    const srcPods = [
      ...new Set(
        group.events
          .map((e) => e.srcPodLabel)
          .filter((v): v is string => Boolean(v)),
      ),
    ];
    const destPods = [
      ...new Set(
        group.events
          .map((e) => e.destPodLabel)
          .filter((v): v is string => Boolean(v)),
      ),
    ];
    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);

    const attention = eventCount >= thresholds.dropWarnCount;
    const status: ProtocolStatus = attention
      ? "attention"
      : anyPartial
        ? "unknown"
        : "ok";
    const rowReasons: string[] = [];
    if (attention) {
      rowReasons.push(
        `${group.enforcerLabel}: ${primaryReason} (${eventCount} ${eventCount === 1 ? "event" : "events"})`,
      );
      if (!anyAttributed) {
        rowReasons.push(
          "Drop reported without a native rule, contract, or reason description.",
        );
      }
    } else {
      rowReasons.push(
        `${eventCount} ${eventCount === 1 ? "drop" : "drops"} below warn threshold (${thresholds.dropWarnCount}).`,
      );
    }

    rows.push({
      id: group.id,
      attention,
      srcIp: group.srcIp,
      destIp: group.destIp,
      serviceKey: group.serviceKey,
      ...(group.serviceLabel ? { serviceLabel: group.serviceLabel } : {}),
      enforcerKind: group.enforcerKind,
      enforcerLabel: group.enforcerLabel,
      primaryReason,
      attributed: anyAttributed,
      eventCount,
      ...(packetCount !== undefined ? { packetCount } : {}),
      ...(byteCount !== undefined ? { byteCount } : {}),
      devices,
      sourcetypes,
      nativeDetails,
      srcPods,
      destPods,
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    if (a.attributed !== b.attributed) return a.attributed ? -1 : 1;
    if (a.eventCount !== b.eventCount) return b.eventCount - a.eventCount;
    return (
      a.srcIp.localeCompare(b.srcIp) ||
      a.destIp.localeCompare(b.destIp) ||
      a.enforcerLabel.localeCompare(b.enforcerLabel)
    );
  });

  // KPI strip (<= 4 tiles, one metric per tile, readable units)
  const allEvents = deduped.map((d) => d.event);
  const totalEvents = allEvents.length;
  const distinctPairs = new Set(rows.map((r) => `${r.srcIp}\0${r.destIp}`))
    .size;

  const enforcerCounts = new Map<
    DropsEnforcerKind,
    { label: string; count: number }
  >();
  for (const ev of allEvents) {
    const prev = enforcerCounts.get(ev.enforcerKind);
    if (prev) {
      prev.count += 1;
    } else {
      enforcerCounts.set(ev.enforcerKind, {
        label: ev.enforcerLabel,
        count: 1,
      });
    }
  }
  const topEnforcerEntry = [...enforcerCounts.entries()].sort(
    (a, b) => b[1].count - a[1].count || a[1].label.localeCompare(b[1].label),
  )[0];

  const packetValues = allEvents
    .map((e) => e.packets)
    .filter((p): p is number => p !== undefined);
  const hasPacketCounts = packetValues.length > 0;
  const totalPackets = packetValues.reduce((a, b) => a + b, 0);

  const flaggedRows = rows.filter((r) => r.attention);
  const dropSpark = buildSparklineBuckets(allEvents, earliest, latest, () => 1);
  const topEnforcerSpark = topEnforcerEntry
    ? buildSparklineBuckets(allEvents, earliest, latest, (ev) =>
        ev.enforcerKind === topEnforcerEntry[0] ? 1 : 0,
      )
    : [];
  const packetSpark = hasPacketCounts
    ? buildSparklineBuckets(allEvents, earliest, latest, (ev) => ev.packets)
    : [];

  const capPrefix = capped ? "≥ " : "";
  const capHintSuffix = capped ? " (lower bound; sample capped)" : "";

  const kpis: ProtocolKpi[] = [
    {
      id: "drop-events",
      label: "Drop Events",
      value: `${capPrefix}${formatCount(totalEvents)}`,
      unit: totalEvents === 1 ? "event" : "events",
      status:
        flaggedRows.length > 0 ? "attention" : anyPartial ? "unknown" : "ok",
      ...(capped ? { hint: `Drop events observed${capHintSuffix}` } : {}),
      ...(dropSpark.length ? { sparkline: dropSpark } : {}),
    },
    {
      id: "blocked-pairs",
      label: "Blocked Pairs",
      value: `${capPrefix}${formatCount(distinctPairs)}`,
      unit: distinctPairs === 1 ? "pair" : "pairs",
      status:
        flaggedRows.length > 0 ? "attention" : anyPartial ? "unknown" : "ok",
      ...(capped ? { hint: `Distinct blocked pairs${capHintSuffix}` } : {}),
      ...(dropSpark.length ? { sparkline: dropSpark } : {}),
    },
    {
      id: "top-enforcer",
      label: "Top Enforcer",
      value: topEnforcerEntry ? topEnforcerEntry[1].label : "Not covered",
      ...(topEnforcerEntry
        ? {
            unit: `${capPrefix}${formatCount(topEnforcerEntry[1].count)} ${topEnforcerEntry[1].count === 1 ? "drop" : "drops"}`,
          }
        : {}),
      status: topEnforcerEntry
        ? flaggedRows.length > 0
          ? "attention"
          : anyPartial
            ? "unknown"
            : "ok"
        : "not_covered",
      ...(topEnforcerEntry && capped
        ? { hint: `Top enforcer drop count${capHintSuffix}` }
        : {}),
      ...(topEnforcerSpark.length ? { sparkline: topEnforcerSpark } : {}),
    },
    {
      id: "dropped-packets",
      label: "Dropped Packets",
      value: hasPacketCounts
        ? `${capPrefix}${formatCount(totalPackets)}`
        : "Not covered",
      ...(hasPacketCounts ? { unit: totalPackets === 1 ? "pkt" : "pkts" } : {}),
      status: !hasPacketCounts
        ? "not_covered"
        : flaggedRows.length > 0
          ? "attention"
          : anyPartial
            ? "unknown"
            : "ok",
      ...(hasPacketCounts && capped
        ? { hint: `Dropped packets observed${capHintSuffix}` }
        : {}),
      ...(packetSpark.length ? { sparkline: packetSpark } : {}),
    },
  ];

  // Matrix: Source × Destination (rows sorted flagged-first)
  const srcOrder = new Map<string, { attention: boolean; count: number }>();
  const dstOrder = new Map<string, { count: number }>();
  for (const r of rows) {
    const s = srcOrder.get(r.srcIp) ?? { attention: false, count: 0 };
    s.attention = s.attention || r.attention;
    s.count += r.eventCount;
    srcOrder.set(r.srcIp, s);

    const d = dstOrder.get(r.destIp) ?? { count: 0 };
    d.count += r.eventCount;
    dstOrder.set(r.destIp, d);
  }
  const matrixRows = [...srcOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].count - a[1].count ||
        a[0].localeCompare(b[0]),
    )
    .map(([src]) => src);
  const matrixCols = [...dstOrder.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .map(([dst]) => dst);

  const cellGroups = new Map<string, DropsPairRow[]>();
  for (const r of rows) {
    const key = `${r.srcIp}\0${r.destIp}`;
    const list = cellGroups.get(key) ?? [];
    list.push(r);
    cellGroups.set(key, list);
  }
  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellGroups.values()) {
    const lead = groupRows[0];
    const sumEvents = groupRows.reduce((acc, r) => acc + r.eventCount, 0);
    const anyCellAttention = groupRows.some((r) => r.attention);
    const enforcers = [...new Set(groupRows.map((r) => r.enforcerLabel))];
    const cellValue =
      enforcers.length === 1
        ? `${lead.enforcerLabel} (${formatCount(sumEvents)})`
        : `${enforcers.length} enforcers (${formatCount(sumEvents)})`;
    matrixCells.push({
      row: lead.srcIp,
      col: lead.destIp,
      status: anyCellAttention ? "attention" : anyPartial ? "unknown" : "ok",
      value: cellValue,
      count: sumEvents,
      detail: groupRows
        .map((r) => `${r.enforcerLabel}: ${r.primaryReason}`)
        .join("; "),
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline grouped by enforcement point / native source
  const timelineEvents: ProtocolTimelineEvent[] = deduped
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event }, idx) => {
      const rowId = makeDropRowId(
        event.srcIp,
        event.destIp,
        event.enforcerKind,
        event.serviceKey,
      );
      const matchingRow = rows.find((r) => r.id === rowId);
      const kind: ProtocolTimelineEvent["kind"] =
        matchingRow && !matchingRow.attention ? "info" : "attention";
      const lanePrefix =
        event.enforcerKind === "nd" ? "ND" : event.enforcerLabel;
      return {
        id: `${rowId}\u001f${idx}`,
        lane: `${lanePrefix} · ${shortenDeviceLabel(event.device)}`,
        timestamp: event.timestamp,
        kind,
        label: `${event.srcIp} → ${event.destIp} (${event.shortReason})`,
        detail: `${event.enforcerLabel}: ${event.nativeReason}`,
      };
    });

  // Plain-language single-sentence verdict above the fold
  const attributedRows = rows.filter((r) => r.attributed);
  const topReasons: string[] = [];
  const seenSummaries = new Set<string>();
  for (const r of rows) {
    if (!r.attributed) continue;
    const snippet = `${r.enforcerLabel} ${r.primaryReason}`;
    if (!seenSummaries.has(snippet)) {
      seenSummaries.add(snippet);
      topReasons.push(snippet);
    }
    if (topReasons.length >= 2) break;
  }

  let verdict: string;
  let verdictStatus: ProtocolStatus;
  const flowNoun = rows.length === 1 ? "blocked flow" : "blocked flows";

  if (rows.length === 0) {
    verdict = "No drop observations were returned for this window.";
    verdictStatus = "none_observed";
  } else if (flaggedRows.length === 0) {
    verdict = `${rows.length} low-volume ${flowNoun} observed below alert threshold (${thresholds.dropWarnCount}).`;
    verdictStatus = "ok";
  } else if (attributedRows.length > 0) {
    const reasonsPhrase = topReasons.join(" and ");
    const unattributedCount = rows.length - attributedRows.length;
    const unattributedNote =
      unattributedCount > 0 ? ` (${unattributedCount} unattributed)` : "";
    verdict = `${attributedRows.length} of ${rows.length} ${flowNoun} attributed: ${reasonsPhrase}${unattributedNote}.`;
    verdictStatus = "attention";
  } else {
    verdict = `${rows.length} ${flowNoun} observed without native rule or drop reason.`;
    verdictStatus = "attention";
  }
  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus = anyPartial ? "attention" : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel = `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); drop visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); drop visibility is incomplete.`
      : "Sample capped at 256 rows — narrow the UTC window or filter.";

  return {
    verdict,
    verdictStatus,
    coverageStatus,
    coverageLabel,
    kpis,
    rows,
    matrixRows,
    matrixCols,
    matrixCells,
    timelineEvents,
    outcomes,
    capped,
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateDropsOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

const DROPS_AUTO_QUALIFIED_KINDS: readonly DropsEnforcerKind[] = [
  "ftd",
  "hubble",
  "nd",
  "aci",
  "firewall",
];

const DROPS_UNQUALIFIED_KINDS = new Set<DropsEnforcerKind>([
  "juniper_srx",
  "checkpoint",
  "nsx_dfw",
  "panos",
  "fortigate",
  "cloudflare_waf",
  "mcd",
]);

function resolveSourcesForProfile(
  thresholds: ResolvedDropsThresholds,
): DropsEnforcerKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  if (thresholds.sourcetype) {
    const st = thresholds.sourcetype.toLowerCase();
    if (st === "cisco:sfw:estreamer") return ["ftd"];
    if (st === "cilium:hubble:flow") return ["hubble"];
    if (st === "cisco:dc:nd:flows") return ["nd"];
    if (st.startsWith("cisco:dc:aci")) return ["aci"];
    if (JUNIPER_SRX_ST_SET.has(st)) return ["juniper_srx"];
    if (CHECKPOINT_ST_SET.has(st)) return ["checkpoint"];
    if (NSX_DFW_ST_SET.has(st)) return ["nsx_dfw"];
    if (st === "pan:traffic") return ["panos"];
    if (FORTIGATE_ST_SET.has(st)) return ["fortigate"];
    if (st.startsWith("cloudflare:")) return ["cloudflare_waf"];
    if (st.startsWith("cisco:multicloud:defense")) return ["mcd"];
    return ["firewall"];
  }
  return [...DROPS_AUTO_QUALIFIED_KINDS];
}

function buildSearchForKind(options: {
  kind: DropsEnforcerKind;
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
  earliest: number;
  latest: number;
}): string {
  switch (options.kind) {
    case "ftd":
      return buildDropsFtdSearch(options);
    case "hubble":
      return buildDropsHubbleSearch(options);
    case "nd":
      return buildDropsNdSearch(options);
    case "aci":
      return buildDropsAciSearch(options);
    case "juniper_srx":
      return buildDropsJuniperSrxSearch(options);
    case "checkpoint":
      return buildDropsCheckpointSearch(options);
    case "nsx_dfw":
      return buildDropsNsxDfwSearch(options);
    case "panos":
      return buildDropsPanosSearch(options);
    case "fortigate":
      return buildDropsFortigateSearch(options);
    case "cloudflare_waf":
      return buildDropsCloudflareWafSearch(options);
    case "mcd":
      return buildDropsMcdSearch(options);
    case "firewall":
      return buildDropsFirewallSearch(options);
  }
}

/**
 * Executes the on-demand Blocked Traffic & Drop Reasons investigation across
 * configured `drops` profiles, rechecking the `adm_protocol_profiles` fingerprint
 * so stale configuration cannot pass.
 */
export async function investigateDrops(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateDropsOptions = {},
): Promise<DropsInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "drops",
    request.scope,
    request.earliest,
    request.latest,
  );
  if (!scoped.length) {
    return {
      verdict: "No active source profile covers this scope.",
      verdictStatus: "not_covered",
      coverageStatus: "not_covered",
      coverageLabel: "Not covered",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      outcomes: [],
      capped: false,
      bannerState: "unavailable",
      bannerReason: `No drops profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: { event: NormalizedDropEvent; indexName: string }[] = [];
    let capped = false;
    const primaryThresholds = resolveDropsThresholds(scoped[0]);
    const dispatchedKinds = new Set<DropsEnforcerKind>();

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveDropsThresholds(profile);
      const kinds = resolveSourcesForProfile(thresholds);
      for (const kind of kinds) dispatchedKinds.add(kind);

      for (const kind of kinds) {
        signal.throwIfAborted();
        const spl = buildSearchForKind({
          kind,
          index: profile.index,
          sourcetype: thresholds.sourcetype,
          filter: request.filter,
          maxRows: 256,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
        });
        const res = await runBoundedProtocolSearch(client, {
          lens: "drops",
          profile,
          spl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          signal,
          keySuffix: kind,
        });
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeDropsRow(row, kind);
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildDropsAnalysis({
      events: collected,
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      unqualifiedOnly:
        dispatchedKinds.size > 0 &&
        [...dispatchedKinds].every((kind) => DROPS_UNQUALIFIED_KINDS.has(kind)),
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    drops: validateDropsExtra,
  };

  try {
    return await withProtocolConfigRecheck(
      configuration.fingerprint,
      validators,
      runProfiles,
      signal,
    );
  } catch (error) {
    if (error instanceof ProtocolConfigurationChangedError) {
      return {
        verdict: error.message,
        verdictStatus: "attention",
        coverageStatus: "unknown",
        coverageLabel: "Stale config",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        outcomes: [],
        capped: false,
        bannerState: "stale_config",
        bannerReason: error.message,
        checkedAt: Math.floor(Date.now() / 1000),
      };
    }
    throw error;
  }
}

/**
 * Hub "Check all" summary runner for `drops`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeDrops(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateDropsOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateDrops(
    client,
    request,
    configuration,
    signal,
    options,
  );
  const degraded =
    result.capped ||
    result.outcomes.some(
      (o) =>
        o.state === "blocked" ||
        o.state === "unavailable" ||
        o.state === "partial",
    );
  const status: ProtocolStatus =
    degraded && result.verdictStatus === "ok"
      ? "attention"
      : degraded && result.verdictStatus === "none_observed"
        ? "unknown"
        : result.verdictStatus;
  return {
    lens: "drops",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}

export function formatDropVolume(packets?: number, bytes?: number): string {
  const parts: string[] = [];
  if (packets !== undefined) {
    parts.push(`${formatCount(packets)} ${packets === 1 ? "pkt" : "pkts"}`);
  }
  if (bytes !== undefined) {
    parts.push(formatBytes(bytes));
  }
  return parts.join(" · ");
}
