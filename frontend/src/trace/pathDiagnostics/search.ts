import {
  EVIDENCE_LIMITS,
  literal,
  normalizeIp,
  scopedAddressPredicate,
} from "../../data/evidence";
import { FORBIDDEN_SENSITIVE_FIELDS } from "../../protocols/shared/fields";
import type { ObserverSourceFamily } from "./types";

export interface DiagnosticBoundedSearch {
  search: string;
  earliest: number;
  latest: number;
}

const MAX_BOUNDED_ROWS = EVIDENCE_LIMITS.input;
/** Builders read `maxRows + 1` rows; more than `maxRows` rows means the search was truncated. */
export const DIAGNOSTIC_DEFAULT_MAX_ROWS = 256;
const DEFAULT_MAX_ROWS = DIAGNOSTIC_DEFAULT_MAX_ROWS;
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,79}$/;
const IF_INDEX_RE = /^[1-9]\d{0,9}$/;
const EXCLUDED_SFLOW_FIELDS = new Set<string>([
  "http_url",
  "src_user",
  "dest_user",
]);

const DME_MTU_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "component",
  "dn",
  "interface",
  "interface_name",
  "mtu",
] as const;

const VMWARE_VDS_MTU_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "hypervisor_name",
  "ip",
  "dvsName",
  "dvsUuid",
  "mtu",
] as const;

const SC4SNMP_EVENT_MTU_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "ifIndex",
  "ifName",
  "ifMtu",
  "ifMtuOid",
] as const;

const ICMP_PTB_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "type",
  "code",
  "icmp_type",
  "icmp_code",
  "bytes",
  "time_taken",
] as const;

const TCP_STALL_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "bytes_in",
  "bytes_out",
  "packets_in",
  "packets_out",
  "duplicate_packets_in",
  "duplicate_packets_out",
  "missing_packets_in",
  "missing_packets_out",
  "canceled",
  "refused",
  "tcp_status",
  "time_taken",
] as const;

const OBSERVER_FAMILY_FIELDS: Record<ObserverSourceFamily, readonly string[]> =
  {
    stream_netflow: [
      "_time",
      "host",
      "sourcetype",
      "exporter_ip",
      "observation_domain_id",
      "src_ip",
      "dest_ip",
      "src_port",
      "dest_port",
      "protoid",
      "input_snmpidx",
      "output_snmpidx",
      "bytes",
      "packets",
    ],
    stream_sflow: [
      "_time",
      "host",
      "sourcetype",
      "exporter_ip",
      "src_ip",
      "dest_ip",
      "src_port",
      "dest_port",
      "protoid",
      "sflow_sampling_rate",
      "sflow_input_itf_index",
      "sflow_output_itf_index",
      "input_snmpidx",
      "output_snmpidx",
      "packets",
      "orig_frame_len",
    ],
    cisco_estreamer: [
      "_time",
      "host",
      "sourcetype",
      "Device",
      "DeviceIP",
      "InitiatorIP",
      "InitiatorPort",
      "ResponderIP",
      "ResponderPort",
      "Protocol",
      "AC_RuleAction",
      "IngressInterface",
      "EgressInterface",
      "IngressZone",
      "EgressZone",
      "InitiatorBytes",
      "ResponderBytes",
      "InitiatorPackets",
      "ResponderPackets",
    ],
    pan_traffic: [
      "_time",
      "host",
      "sourcetype",
      "dvc_name",
      "vsys",
      "src_ip",
      "dest_ip",
      "src_port",
      "dest_port",
      "transport",
      "vendor_action",
      "src_interface",
      "dest_interface",
      "src_zone",
      "dest_zone",
      "bytes",
      "bytes_in",
      "bytes_out",
      "packets",
      "packets_in",
      "packets_out",
    ],
    fortigate_traffic: [
      "_time",
      "host",
      "sourcetype",
      "devname",
      "vd",
      "srcip",
      "dstip",
      "srcport",
      "dstport",
      "proto",
      "action",
      "vendor_action",
      "srcintf",
      "dstintf",
      "sentbyte",
      "rcvdbyte",
      "sentpkt",
      "rcvdpkt",
    ],
  };

function validateCheckedIndex(rawIndex: string): string {
  const safe = literal(rawIndex, 80);
  if (safe === "unconfigured_optional" || safe === "unconfigured_dns") {
    throw new Error(
      `Index selector "${safe}" is fail-closed until configured by an administrator.`,
    );
  }
  if (!INDEX_NAME_RE.test(safe)) {
    throw new Error("Invalid index selector.");
  }
  return safe;
}

function clampHeadLimit(maxRows?: number): number {
  const requested =
    maxRows === undefined ? DEFAULT_MAX_ROWS : Math.trunc(maxRows);
  if (
    !Number.isInteger(requested) ||
    requested < 1 ||
    requested > MAX_BOUNDED_ROWS
  ) {
    throw new Error(
      `maxRows must be an integer between 1 and ${MAX_BOUNDED_ROWS}.`,
    );
  }
  return requested + 1;
}

function timeWindowRange(
  earliest: number,
  latest: number,
): { earliest: number; latest: number } {
  if (
    !Number.isFinite(earliest) ||
    !Number.isFinite(latest) ||
    earliest < 0 ||
    latest <= earliest ||
    latest > MAX_EPOCH_SECONDS
  ) {
    throw new Error("Search time bounds require 0 <= earliest < latest.");
  }
  return {
    earliest: Math.floor(earliest),
    latest: Math.ceil(latest),
  };
}

function timeBounds(earliest: number, latest: number): string {
  const window = timeWindowRange(earliest, latest);
  return `earliest=${window.earliest} latest=${window.latest}`;
}

type DiagnosticAddressField =
  "src_ip" | "dest_ip" | "InitiatorIP" | "ResponderIP" | "srcip" | "dstip";

function diagnosticAddressPredicate(
  field: DiagnosticAddressField,
  ip: string,
): string {
  if (field === "src_ip") {
    return scopedAddressPredicate("src_ip", [ip]);
  }
  const normalized = normalizeIp(ip);
  return normalized.includes(":")
    ? `cidrmatch("${normalized}/128",${field})`
    : `(cidrmatch("${normalized}/32",${field}) OR cidrmatch("::ffff:${normalized}/128",${field}))`;
}

function isDisallowedFieldToken(token: string): boolean {
  const lower = token.toLowerCase();
  return (
    FORBIDDEN_SENSITIVE_FIELDS.has(lower) || EXCLUDED_SFLOW_FIELDS.has(lower)
  );
}

/** Verify wildcard absence, | head before | table, and zero sensitive/_raw fields. */
export function assertDiagnosticSplSafety(
  spl: string,
  opts: { allowMstats?: boolean } = {},
): void {
  if (/\|\s*(?:fields|table|rename|foreach|stats)\s+[^|]*\*/i.test(spl)) {
    throw new Error("Path diagnostic SPL must not use wildcard projections.");
  }
  const headIdx = spl.search(/\|\s*head\b/i);
  const tableIdx = spl.search(/\|\s*table\b/i);
  if (opts.allowMstats && /^\s*\|\s*mstats\b/i.test(spl)) {
    if (headIdx < 0) {
      throw new Error("Metrics SPL must apply | head.");
    }
  } else if (headIdx < 0 || tableIdx < 0 || headIdx > tableIdx) {
    throw new Error("Path diagnostic SPL must apply | head before | table.");
  }
  const withoutRhsLiterals = spl
    .replace(/=\s*"(?:\\.|[^"\\])*"/g, "=")
    .replace(
      /\bIN\s*\(\s*"(?:\\.|[^"\\])*"(?:\s*,\s*"(?:\\.|[^"\\])*")*\s*\)/gi,
      "IN ()",
    );
  const tokens = withoutRhsLiterals.match(/[A-Za-z_][A-Za-z0-9_.]*/g) ?? [];
  for (const token of tokens) {
    if (isDisallowedFieldToken(token)) {
      throw new Error(
        `Path diagnostic SPL references strictly excluded field "${token}".`,
      );
    }
  }
}

export function buildDmeMtuSearch(options: {
  index: string;
  device?: string;
  iface?: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);
  const bounds = timeBounds(options.earliest, options.latest);
  const predicates: string[] = [
    `index="${index}"`,
    bounds,
    `(sourcetype="cisco:dc:nexus9k:dme" OR sourcetype="cisco:dc:aci:class" OR sourcetype="cisco:dc:nexus9k")`,
    `(component="l1PhysIf" OR component="nxinterface" OR dn="sys/intf/phys-*")`,
  ];
  if (options.device) {
    const dev = literal(options.device, 128);
    predicates.push(`(host="${dev}" OR device="${dev}" OR nodeName="${dev}")`);
  }
  if (options.iface) {
    const iface = literal(options.iface, 64);
    predicates.push(
      `(interface="${iface}" OR interface_name="${iface}" OR id="${iface}" OR dn="*[${iface}]*")`,
    );
  }
  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval mtu=coalesce(mtu, eth_mtu, 'Row_info.mtu', 'Row_info.eth_mtu'), ` +
    `interface=coalesce(interface, interface_name, id, 'Row_info.interface') ` +
    `| table ${DME_MTU_FIELDS.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return spl;
}

export function buildVmwareVdsMtuSearch(options: {
  index: string;
  hostName?: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);
  const bounds = timeBounds(options.earliest, options.latest);
  const predicates: string[] = [
    `index="${index}"`,
    bounds,
    `sourcetype="vmware:inv:hostsystem"`,
  ];
  if (options.hostName) {
    const h = literal(options.hostName, 128);
    predicates.push(`(hypervisor_name="${h}" OR ip="${h}" OR host="${h}")`);
  }
  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath path=changeSet.config.network.proxySwitch.HostProxySwitch{}.dvsName output=_dvs_name_a ` +
    `| spath path=changeSet.config.network.proxySwitch.HostProxySwitch{}.dvsUuid output=_dvs_uuid_a ` +
    `| spath path=changeSet.config.network.proxySwitch.HostProxySwitch{}.mtu output=_dvs_mtu_a ` +
    `| spath path=changeSet.config.network.proxySwitch{}.dvsName output=_dvs_name_b ` +
    `| spath path=changeSet.config.network.proxySwitch{}.dvsUuid output=_dvs_uuid_b ` +
    `| spath path=changeSet.config.network.proxySwitch{}.mtu output=_dvs_mtu_b ` +
    `| eval dvsName=coalesce(_dvs_name_a, _dvs_name_b), ` +
    `dvsUuid=coalesce(_dvs_uuid_a, _dvs_uuid_b), ` +
    `mtu=coalesce(_dvs_mtu_a, _dvs_mtu_b) ` +
    `| table ${VMWARE_VDS_MTU_FIELDS.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return spl;
}

export function buildSc4snmpMtuSearchJob(options: {
  index: string;
  mode?: "event" | "mstats";
  scope?: string;
  exporterIp?: string;
  ifIndex?: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): DiagnosticBoundedSearch {
  const index = validateCheckedIndex(options.index);
  const mode = options.mode ?? "mstats";
  const headLimit = clampHeadLimit(options.maxRows);
  const window = timeWindowRange(options.earliest, options.latest);
  const bounds = `earliest=${window.earliest} latest=${window.latest}`;

  if (options.ifIndex !== undefined && !IF_INDEX_RE.test(options.ifIndex)) {
    throw new Error("ifIndex must be a positive integer string.");
  }

  const scope =
    options.scope !== undefined ? literal(options.scope, 253) : undefined;
  if (scope !== undefined && /^(unmapped|unknown|reserved)(:|$)/i.test(scope)) {
    throw new Error(`Invalid SC4SNMP MTU scope "${scope}".`);
  }

  if (mode === "mstats") {
    // Dispatch search job with earliest/latest; Splunk mstats rejects WHERE time modifiers
    // and bare earliest=/latest= args before WHERE in strict metric pipelines.
    const whereTerms = [`index="${index}"`];
    if (scope !== undefined) {
      whereTerms.push(`"atlas.scope"="${scope}"`);
    }
    if (options.exporterIp) {
      whereTerms.push(`host="${normalizeIp(options.exporterIp)}:161"`);
    }
    if (options.ifIndex) {
      whereTerms.push(`ifIndex="${options.ifIndex}"`);
    }
    const spl =
      `| mstats fillnull_value="-" latest("sc4snmp.IF-MIB.ifMtu") AS ifMtu latest_time("sc4snmp.IF-MIB.ifMtu") AS _time ` +
      `WHERE ${whereTerms.join(" AND ")} BY "atlas.scope" sourcetype host ifName ifIndex ` +
      `| eval metric_name="sc4snmp.IF-MIB.ifMtu" ` +
      `| sort 0 - _time ` +
      `| head ${headLimit}`;
    assertDiagnosticSplSafety(spl, { allowMstats: true });
    return {
      search: spl,
      earliest: window.earliest,
      latest: window.latest,
    };
  }

  const predicates: string[] = [
    `index="${index}"`,
    bounds,
    `sourcetype="sc4snmp:event"`,
    `"IF-MIB.ifMtu"`,
  ];
  if (scope !== undefined) {
    predicates.push(`"atlas.scope"="${scope}"`);
  }
  if (options.exporterIp) {
    predicates.push(`host="${normalizeIp(options.exporterIp)}:161"`);
  }
  if (options.ifIndex) {
    predicates.push(`ifIndex="${options.ifIndex}"`);
  }
  const spl =
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath path="IF-MIB.ifMtu.value" output=_snmp_ifmtu ` +
    `| spath path="IF-MIB.ifMtu.oid" output=ifMtuOid ` +
    `| eval ifMtu=coalesce(ifMtu, _snmp_ifmtu) ` +
    `| table ${SC4SNMP_EVENT_MTU_FIELDS.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return {
    search: spl,
    earliest: window.earliest,
    latest: window.latest,
  };
}

export function buildSc4snmpMtuSearch(options: {
  index: string;
  mode?: "event" | "mstats";
  scope?: string;
  exporterIp?: string;
  ifIndex?: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  return buildSc4snmpMtuSearchJob(options).search;
}

export function buildGnmiMtuSearchJob(options: {
  index: string;
  scope: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): DiagnosticBoundedSearch {
  const index = validateCheckedIndex(options.index);
  const scope = literal(options.scope, 253);
  if (/^(unmapped|unknown|reserved)(:|$)/i.test(scope)) {
    throw new Error(`Invalid gNMI MTU scope "${scope}".`);
  }
  const headLimit = clampHeadLimit(options.maxRows);
  const window = timeWindowRange(options.earliest, options.latest);
  // Bounds are returned for search job dispatch (matching gnmi/search.ts) rather than
  // embedded inside | mstats, where WHERE time modifiers fail in Splunk.
  const spl =
    `| mstats fillnull_value="-" latest("openconfig.interfaces.interface.state.mtu") AS mtu latest_time("openconfig.interfaces.interface.state.mtu") AS _time ` +
    `WHERE index="${index}" AND sourcetype IN ("otel:gnmi","otel:gnmireverse") AND "atlas.scope"="${scope}" ` +
    `BY "atlas.scope" sourcetype "gnmi.target" "server.address" "atlas.interface" "atlas.ifindex" ` +
    `| eval metric_name="openconfig.interfaces.interface.state.mtu" ` +
    `| sort 0 - _time ` +
    `| head ${headLimit}`;
  assertDiagnosticSplSafety(spl, { allowMstats: true });
  return {
    search: spl,
    earliest: window.earliest,
    latest: window.latest,
  };
}

export function buildGnmiMtuSearch(options: {
  index: string;
  scope: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  return buildGnmiMtuSearchJob(options).search;
}

export function buildIcmpPtbSearch(options: {
  index: string;
  srcIp?: string;
  dstIp?: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);
  const bounds = timeBounds(options.earliest, options.latest);
  const predicates: string[] = [
    `index="${index}"`,
    bounds,
    `sourcetype="stream:icmp"`,
    `((type=3 code=4) OR type=2 OR (icmp_type=3 icmp_code=4) OR icmp_type=2)`,
  ];
  const whereClauses: string[] = [];
  if (options.srcIp) {
    whereClauses.push(
      `(${diagnosticAddressPredicate("dest_ip", options.srcIp)} AND NOT ${diagnosticAddressPredicate("src_ip", options.srcIp)})`,
    );
  } else if (options.dstIp) {
    whereClauses.push(
      `(${diagnosticAddressPredicate("dest_ip", options.dstIp)} OR ${diagnosticAddressPredicate("src_ip", options.dstIp)})`,
    );
  }
  const wherePipe =
    whereClauses.length > 0 ? `| where ${whereClauses.join(" AND ")} ` : "";
  const spl =
    `search ${predicates.join(" ")} ` +
    wherePipe +
    `| head ${headLimit} ` +
    `| table ${ICMP_PTB_FIELDS.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return spl;
}

export function buildTcpStallSearch(options: {
  index: string;
  srcIp: string;
  dstIp: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);
  const bounds = timeBounds(options.earliest, options.latest);
  const predicates: string[] = [
    `index="${index}"`,
    bounds,
    `sourcetype="stream:tcp"`,
  ];
  const forwardMatch = `(${diagnosticAddressPredicate("src_ip", options.srcIp)} AND ${diagnosticAddressPredicate("dest_ip", options.dstIp)})`;
  const reverseMatch = `(${diagnosticAddressPredicate("src_ip", options.dstIp)} AND ${diagnosticAddressPredicate("dest_ip", options.srcIp)})`;
  const spl =
    `search ${predicates.join(" ")} ` +
    `| where (${forwardMatch} OR ${reverseMatch}) ` +
    `| head ${headLimit} ` +
    `| table ${TCP_STALL_FIELDS.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return spl;
}

export function buildObserverDirectionSearch(options: {
  index: string;
  sourceFamily: ObserverSourceFamily;
  srcIp: string;
  dstIp: string;
  earliest: number;
  latest: number;
  maxRows?: number;
}): string {
  const index = validateCheckedIndex(options.index);
  const headLimit = clampHeadLimit(options.maxRows);
  const bounds = timeBounds(options.earliest, options.latest);

  let stClause: string;
  let pairWhereClause: string;
  switch (options.sourceFamily) {
    case "stream_netflow":
    case "stream_sflow":
    case "pan_traffic": {
      stClause =
        options.sourceFamily === "stream_netflow"
          ? `sourcetype="stream:netflow"`
          : options.sourceFamily === "stream_sflow"
            ? `sourcetype="stream:sflow"`
            : `sourcetype="pan:traffic"`;
      const fwd = `(${diagnosticAddressPredicate("src_ip", options.srcIp)} AND ${diagnosticAddressPredicate("dest_ip", options.dstIp)})`;
      const rev = `(${diagnosticAddressPredicate("src_ip", options.dstIp)} AND ${diagnosticAddressPredicate("dest_ip", options.srcIp)})`;
      pairWhereClause = `(${fwd} OR ${rev})`;
      break;
    }
    case "cisco_estreamer": {
      stClause = `sourcetype="cisco:sfw:estreamer"`;
      const fwd = `(${diagnosticAddressPredicate("InitiatorIP", options.srcIp)} AND ${diagnosticAddressPredicate("ResponderIP", options.dstIp)})`;
      const rev = `(${diagnosticAddressPredicate("InitiatorIP", options.dstIp)} AND ${diagnosticAddressPredicate("ResponderIP", options.srcIp)})`;
      pairWhereClause = `(${fwd} OR ${rev})`;
      break;
    }
    case "fortigate_traffic": {
      stClause = `sourcetype IN ("fgt_traffic","fortigate_traffic")`;
      const srcA = `(${diagnosticAddressPredicate("srcip", options.srcIp)} OR ${diagnosticAddressPredicate("src_ip", options.srcIp)})`;
      const dstB = `(${diagnosticAddressPredicate("dstip", options.dstIp)} OR ${diagnosticAddressPredicate("dest_ip", options.dstIp)})`;
      const srcB = `(${diagnosticAddressPredicate("srcip", options.dstIp)} OR ${diagnosticAddressPredicate("src_ip", options.dstIp)})`;
      const dstA = `(${diagnosticAddressPredicate("dstip", options.srcIp)} OR ${diagnosticAddressPredicate("dest_ip", options.srcIp)})`;
      pairWhereClause = `((${srcA} AND ${dstB}) OR (${srcB} AND ${dstA}))`;
      break;
    }
  }

  const predicates = [`index="${index}"`, bounds, stClause];
  const fields = OBSERVER_FAMILY_FIELDS[options.sourceFamily];
  const spl =
    `search ${predicates.join(" ")} ` +
    `| where ${pairWhereClause} ` +
    `| head ${headLimit} ` +
    `| table ${fields.join(" ")}`;
  assertDiagnosticSplSafety(spl);
  return spl;
}
