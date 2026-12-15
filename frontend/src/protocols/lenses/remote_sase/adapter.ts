import { literal, splQuoted } from "../../../data/evidence";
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
  buildProtocolSearchUrl,
} from "../../shared/filterSpl";
import { formatCount } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  qualifyVerdictForDegradedSources,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
} from "../../shared/runner";
import {
  DEFAULT_REMOTE_SASE_THRESHOLDS,
  REMOTE_SASE_SCHEMA_QUALIFIED,
  validateRemoteSaseExtra,
  type RemoteSaseExtraConfig,
  type RemoteSaseSourceKind,
  type ResolvedRemoteSaseThresholds,
} from "./validate";

export {
  DEFAULT_REMOTE_SASE_THRESHOLDS,
  REMOTE_SASE_SCHEMA_QUALIFIED,
  validateRemoteSaseExtra,
  type RemoteSaseExtraConfig,
  type RemoteSaseSourceKind,
  type ResolvedRemoteSaseThresholds,
};

export type RemoteSaseConcreteKind = Exclude<RemoteSaseSourceKind, "auto">;

export const REMOTE_SASE_CONCRETE_KINDS: readonly RemoteSaseConcreteKind[] = [
  "umbrella",
  "zscaler",
  "asa_vpn",
  "globalprotect",
  "nvm",
] as const;

export const SOURCE_KIND_LABELS: Record<RemoteSaseConcreteKind, string> = {
  umbrella: "Cisco Secure Access (Unqualified)",
  zscaler: "Zscaler (Unqualified)",
  asa_vpn: "Cisco ASA VPN (Unqualified)",
  globalprotect: "GlobalProtect (Unqualified)",
  nvm: "Cisco NVM",
};

/**
 * Operational fields projected for Overview & Matrix searches.
 * Strictly excludes `LENS_ROW_EXPANSION_ONLY_FIELDS.remote_sase`
 * (`user`, `user_name`, `username`, `src_user_name`), `src_user`,
 * and all globally forbidden fields.
 */
export const REMOTE_SASE_OVERVIEW_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "device",
  "gateway",
  "tunnel",
  "vpn",
  "action",
  "status",
  "reason",
  "bytes",
  "duration",
  "dest_ip",
  "src_port",
  "dest_port",
  "org",
  "location",
  "category",
  "severity_id",
  "mnemonics",
  "descr",
] as const;

/**
 * Fields projected ONLY during explicit opt-in single-row drawer expansion.
 * `src_user` is globally forbidden and is NEVER included even here.
 */
export const REMOTE_SASE_EXPANSION_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "device",
  "gateway",
  "tunnel",
  "vpn",
  "action",
  "status",
  "reason",
  "src_ip",
  "dest_ip",
  "private_ip",
  "public_ip",
  "org",
  "location",
  "user",
  "user_name",
  "username",
  "src_user_name",
] as const;

export const UMBRELLA_SOURCETYPES = [
  "cisco:secure:access",
  "cisco:secure:access:dns",
  "cisco:secure:access:proxy",
  "cisco:secure:access:firewall",
  "cisco:umbrella",
  "cisco:umbrella:dns",
  "cisco:umbrella:proxy",
] as const;

export const ZSCALER_SOURCETYPES = [
  "zscaler:zscalernss",
  "zscaler:zia",
  "zscaler:zpa",
  "zscalernss-web",
  "zscalernss-tunnel",
  "zscalernss-fw",
  "zscalernss-dns",
] as const;

/**
 * Documented Cisco ASA VPN session and tunnel state message IDs
 * (`CiscoSecurityCloud/default/eventtypes.conf` `[cisco_vpn]`, `[cisco_vpn_start]`,
 * `[cisco_vpn_end]`, `[cisco_asa_network_sessions]`, `[cisco_authentication]`).
 * Never uses `IN ("LOGIN")`.
 */
export const ASA_VPN_MESSAGE_IDS = [
  "113019",
  "113039",
  "602303",
  "602304",
  "713049",
  "713050",
  "713120",
  "713228",
  "716001",
  "716002",
  "716038",
  "716039",
  "722022",
  "722023",
  "722028",
  "722029",
  "722030",
  "722031",
  "722033",
  "722034",
  "722037",
  "722051",
  "751025",
] as const;

const ASA_VPN_ALWAYS_FLAP_IDS = new Set<string>(["722028"]);

const ASA_VPN_DISCONNECT_IDS = new Set<string>([
  "113019",
  "602304",
  "713050",
  "716002",
  "722023",
  "722037",
]);

const ASA_RECONNECT_FLAP_WINDOW_SEC = 120;

const ASA_VPN_CONNECTED_IDS = new Set<string>([
  "113039",
  "602303",
  "713049",
  "713120",
  "713228",
  "716001",
  "722022",
  "722033",
  "722034",
  "722051",
  "751025",
]);

const UNQUALIFIED_SASE_KINDS = new Set<RemoteSaseConcreteKind>([
  "umbrella",
  "zscaler",
  "asa_vpn",
  "globalprotect",
]);

export function resolveRemoteSaseThresholds(
  profile?: BaseProtocolProfile,
): ResolvedRemoteSaseThresholds {
  const extra = profile?.extra as RemoteSaseExtraConfig | undefined;
  const sourceKind: RemoteSaseSourceKind =
    extra?.sourceKind === "umbrella" ||
    extra?.sourceKind === "zscaler" ||
    extra?.sourceKind === "asa_vpn" ||
    extra?.sourceKind === "globalprotect" ||
    extra?.sourceKind === "nvm" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_REMOTE_SASE_THRESHOLDS.sourceKind;

  const parseIntThreshold = (
    val: unknown,
    fallback: number,
    min: number,
    max: number,
  ): number =>
    typeof val === "number" && Number.isInteger(val) && val >= min && val <= max
      ? val
      : fallback;

  return {
    sourceKind,
    blockWarnCount: parseIntThreshold(
      extra?.blockWarnCount,
      DEFAULT_REMOTE_SASE_THRESHOLDS.blockWarnCount,
      1,
      100_000,
    ),
    flapWarnCount: parseIntThreshold(
      extra?.flapWarnCount,
      DEFAULT_REMOTE_SASE_THRESHOLDS.flapWarnCount,
      1,
      100_000,
    ),
    latencyWarnMs: parseIntThreshold(
      extra?.latencyWarnMs,
      DEFAULT_REMOTE_SASE_THRESHOLDS.latencyWarnMs,
      1,
      60_000,
    ),
  };
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeRemoteSaseRowId(
  sourceKind: RemoteSaseConcreteKind,
  gateway: string,
  tunnel: string,
  reasonKey: string,
  indexName?: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const parts = [
    sourceKind,
    ...(indexName ? [cleanPart(indexName)] : []),
    cleanPart(gateway),
    cleanPart(tunnel),
    cleanPart(reasonKey),
  ];
  const sanitized = parts.join("__");
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `rs_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

interface RemoteSaseFilterSpec {
  gatewayFields: readonly string[];
  tunnelFields: readonly string[];
  srcFields: readonly string[];
  dstFields: readonly string[];
  portFields?: readonly string[];
}

const FILTER_SPEC_BY_KIND: Record<
  RemoteSaseConcreteKind,
  RemoteSaseFilterSpec
> = {
  umbrella: {
    gatewayFields: ["gateway", "datacenter", "colo", "device", "host"],
    tunnelFields: ["tunnel", "tunnel_id", "vpn"],
    srcFields: ["src_ip", "private_ip", "public_ip"],
    dstFields: ["dest_ip", "gateway"],
    portFields: ["src_port", "dest_port"],
  },
  zscaler: {
    gatewayFields: [
      "gateway",
      "datacenter",
      "tunnel_gateway",
      "connector",
      "device",
      "host",
    ],
    tunnelFields: ["tunnel", "tunneltype", "vpn"],
    srcFields: ["src_ip", "private_ip", "public_ip", "ClientIP"],
    dstFields: ["dest_ip", "serverip", "gateway"],
    portFields: ["src_port", "dest_port"],
  },
  asa_vpn: {
    gatewayFields: ["gateway", "dvc", "device", "host"],
    tunnelFields: ["tunnel", "tunnel_group", "Group", "vpn"],
    srcFields: ["src_ip", "private_ip", "public_ip", "assigned_ipv4"],
    dstFields: ["dest_ip", "gateway"],
    portFields: ["src_port", "dest_port"],
  },
  globalprotect: {
    gatewayFields: ["gateway", "portal", "dvc", "device", "host"],
    tunnelFields: ["tunnel", "tunnel_type", "vpn"],
    srcFields: ["src_ip", "private_ip", "public_ip", "virtual_ip"],
    dstFields: ["dest_ip", "gateway"],
    portFields: ["src_port", "dest_port"],
  },
  nvm: {
    gatewayFields: ["gateway", "dh", "dest_hostname", "device", "host"],
    tunnelFields: ["tunnel", "iid", "src_interface", "ds", "flow_dns_suffix"],
    srcFields: ["src_ip", "sa", "sa6"],
    dstFields: ["dest_ip", "da", "da6", "dh"],
    portFields: ["src_port", "dest_port", "sp", "dp"],
  },
};

function buildFilterPredicates(
  filter: ProtocolFilter | undefined,
  options: RemoteSaseFilterSpec,
): string[] {
  const out: string[] = [];
  if (filter?.device && options.gatewayFields.length) {
    const dev = literal(filter.device, 128);
    out.push(
      `(${options.gatewayFields.map((f) => `${f}="${dev}"`).join(" OR ")})`,
    );
  }
  if (filter?.iface && options.tunnelFields.length) {
    const iface = literal(filter.iface, 128);
    out.push(
      `(${options.tunnelFields.map((f) => `${f}="${iface}"`).join(" OR ")})`,
    );
  }
  out.push(
    ...buildFlowEndpointPredicates({
      filter,
      srcFields: options.srcFields,
      dstFields: options.dstFields,
      portFields: options.portFields,
    }),
  );
  return out;
}

function sourcetypeOrClause(sourcetypes: readonly string[]): string {
  if (sourcetypes.length === 1) {
    return `sourcetype="${literal(sourcetypes[0], 80)}"`;
  }
  return `(${sourcetypes.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")})`;
}

/**
 * Builds Overview/Matrix bounded SPL for Cisco Secure Access / Umbrella (`7569`, UNQUALIFIED).
 * Strictly excludes identity fields, `_raw`, `cookie`, and `uri_query`.
 */
export function buildRemoteSaseUmbrellaSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates = [
    `index=${index}`,
    sourcetypeOrClause(UMBRELLA_SOURCETYPES),
    ...buildFilterPredicates(options.filter, FILTER_SPEC_BY_KIND.umbrella),
  ];
  const tableClause = buildAllowedFieldsClause(
    "remote_sase",
    REMOTE_SASE_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval gateway=coalesce(gateway, datacenter, colo, host), ` +
    `tunnel=coalesce(tunnel, tunnel_id, vpn, "umbrella-sse"), ` +
    `vpn=coalesce(vpn, "SSE"), ` +
    `device=coalesce(device, host), ` +
    `reason=coalesce(reason, Categories, Policy, Rule, action), ` +
    `org=coalesce(org, org_id, organization), ` +
    `location=coalesce(location, site, region), ` +
    `duration=coalesce(duration, latency_ms, response_time_ms) ` +
    tableClause
  );
}

/**
 * Builds Overview/Matrix bounded SPL for Zscaler (`3865`/`3866`, UNQUALIFIED).
 * Strictly excludes identity fields, `_raw`, `cookie`, and `uri_query`.
 */
export function buildRemoteSaseZscalerSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates = [
    `index=${index}`,
    sourcetypeOrClause(ZSCALER_SOURCETYPES),
    ...buildFilterPredicates(options.filter, FILTER_SPEC_BY_KIND.zscaler),
  ];
  const tableClause = buildAllowedFieldsClause(
    "remote_sase",
    REMOTE_SASE_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval gateway=coalesce(gateway, datacenter, tunnel_gateway, connector, host), ` +
    `tunnel=coalesce(tunnel, tunneltype, vpn, "z-tunnel"), ` +
    `vpn=coalesce(vpn, "ZIA"), ` +
    `device=coalesce(device, devicehostname, host), ` +
    `src_ip=coalesce(src_ip, ClientIP), ` +
    `private_ip=coalesce(private_ip, ClientIP), ` +
    `public_ip=coalesce(public_ip, ClientPublicIP), ` +
    `dest_ip=coalesce(dest_ip, serverip), ` +
    `reason=coalesce(reason, threatname, rulelabel, status_reason, action), ` +
    `location=coalesce(location, department), ` +
    `duration=coalesce(duration, latency_ms, tunnel_latency_ms, response_time_ms) ` +
    tableClause
  );
}

/**
 * Builds Overview/Matrix bounded SPL for Cisco ASA AnyConnect VPN (`1620`, UNQUALIFIED).
 * Uses documented session/tunnel state message IDs only (never `IN ("LOGIN")`) and
 * never copies usernames or raw `syslog_msg` into Overview results.
 */
const ASA_VPN_ID_LIST = ASA_VPN_MESSAGE_IDS.map((id) => `"${id}"`).join(", ");
/** Shared by the summary, drawer expansion and raw link so identity fields never come from non-VPN ASA events. */
const ASA_VPN_SOURCE_PREDICATE =
  `sourcetype="cisco:asa" (mnemonics IN (${ASA_VPN_ID_LIST}) OR message_id IN (${ASA_VPN_ID_LIST}) OR ` +
  `(${ASA_VPN_MESSAGE_IDS.map((id) => `"${id}"`).join(" OR ")}))`;
const ASA_MESSAGE_GATE =
  `| rex "%(?:ASA|FTD)-(?<asa_sev>[0-7])-(?<asa_id>\\d{6}):" ` +
  `| eval mnemonics=coalesce(mnemonics, message_id, asa_id) ` +
  `| where isnotnull(mnemonics) AND mnemonics IN (${ASA_VPN_ID_LIST})`;

export function buildRemoteSaseAsaVpnSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates = [
    `index=${index}`,
    ASA_VPN_SOURCE_PREDICATE,
    ...buildFilterPredicates(options.filter, FILTER_SPEC_BY_KIND.asa_vpn),
  ];
  const tableClause = buildAllowedFieldsClause("remote_sase", [
    ...REMOTE_SASE_OVERVIEW_FIELDS,
    "adm_rapid_reconnect",
  ]);
  return (
    `search ${predicates.join(" ")} ` +
    `${ASA_MESSAGE_GATE} ` +
    `| head ${headLimit} ` +
    `| eval category=coalesce(category, "ASA_VPN"), ` +
    `severity_id=coalesce(severity_id, asa_sev), ` +
    `gateway=coalesce(gateway, dvc, host), ` +
    `device=coalesce(device, dvc, host), ` +
    `tunnel=coalesce(tunnel, tunnel_group, Group, signature, "AnyConnect"), ` +
    `vpn=coalesce(vpn, app, signature, "AnyConnect"), ` +
    `private_ip=coalesce(private_ip, assigned_ipv4), ` +
    `public_ip=coalesce(public_ip, src_ip), ` +
    `action=coalesce(action, vendor_action, case(mnemonics IN ("722022","722033","722034","722051","716001","113039","602303","713049","713120","713228","751025"), "connected", mnemonics IN ("722023","722028","722037","716002","113019","602304","713050"), "disconnected", true(), "session")), ` +
    `bytes=coalesce(bytes, bytes_in+bytes_out, inbound_data_bytes+outbound_data_bytes), ` +
    `adm_asa_tunnel=coalesce(tunnel_group, Group, "AnyConnect"), ` +
    `adm_asa_key=coalesce(session_id, private_ip), ` +
    `adm_asa_is_conn=if(mnemonics IN ("722022","722033","722034","722051","716001","113039","602303","713049","713120","713228","751025") OR lower(action)=="connected", 1, 0), ` +
    `adm_asa_is_disc=if(mnemonics IN ("722023","722028","722037","716002","113019","602304","713050") OR lower(action) IN ("disconnect","disconnected","terminated"), 1, 0) ` +
    `| sort 0 - _time - adm_asa_is_conn ` +
    `| streamstats current=f last(eval(if(adm_asa_is_conn==1, _time, null()))) AS adm_next_conn_time by gateway adm_asa_tunnel adm_asa_key ` +
    `| eval adm_rr_cand=if(adm_asa_is_disc==1 AND isnotnull(adm_asa_key) AND isnotnull(adm_next_conn_time) AND (adm_next_conn_time - _time)>=0 AND (adm_next_conn_time - _time)<=${ASA_RECONNECT_FLAP_WINDOW_SEC}, 1, 0) ` +
    `| streamstats count(eval(adm_rr_cand==1)) AS adm_rr_seq by gateway adm_asa_tunnel adm_asa_key adm_next_conn_time ` +
    `| eval adm_rapid_reconnect=if(adm_rr_cand==1 AND adm_rr_seq==1, 1, 0) ` +
    `| fields - adm_asa_tunnel adm_asa_key adm_asa_is_conn adm_asa_is_disc adm_next_conn_time adm_rr_cand adm_rr_seq ` +
    tableClause
  );
}

/**
 * Builds Overview/Matrix bounded SPL for Palo Alto GlobalProtect (`7523`, UNQUALIFIED).
 * Excludes `pan:system` `subtype="general"` admin/config events and identity fields.
 */
export function buildRemoteSaseGlobalProtectSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates = [
    `index=${index}`,
    `(sourcetype="pan:globalprotect" OR (sourcetype="pan:system" subtype="vpn"))`,
    ...buildFilterPredicates(options.filter, FILTER_SPEC_BY_KIND.globalprotect),
  ];
  const tableClause = buildAllowedFieldsClause(
    "remote_sase",
    REMOTE_SASE_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| where sourcetype=="pan:globalprotect" OR lower(subtype)=="vpn" ` +
    `| head ${headLimit} ` +
    `| eval gateway=coalesce(gateway, portal, dvc, host), ` +
    `tunnel=coalesce(tunnel, tunnel_type, vsys, vpn, "GlobalProtect"), ` +
    `vpn=coalesce(vpn, "GlobalProtect"), ` +
    `device=coalesce(device, dvc, host), ` +
    `action=coalesce(action, eventid, stage, status), ` +
    `reason=coalesce(reason, error, fail_reason), ` +
    `private_ip=coalesce(private_ip, virtual_ip, assigned_ip), ` +
    `public_ip=coalesce(public_ip, src_ip), ` +
    `location=coalesce(location, src_region, region), ` +
    `descr=coalesce(descr, if(isnotnull(latency_ms) OR isnotnull(tunnel_latency_ms), "latency_ms=".coalesce(latency_ms, tunnel_latency_ms), null())) ` +
    tableClause
  );
}

/**
 * Builds Overview/Matrix bounded SPL for Cisco NVM (`cisco:nvm:flowdata:v2`, TA-extracted).
 * Uses `props.conf` fields mapped onto the `remote_sase` allowlist; drops process names
 * containing paths, flags, or cmdline args and never selects `parg`/`pparg`/`ppath`/`pa`.
 */
export function buildRemoteSaseNvmSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates = [
    `index=${index}`,
    `sourcetype="cisco:nvm:flowdata:v2"`,
    ...buildFilterPredicates(options.filter, FILTER_SPEC_BY_KIND.nvm),
  ];
  const tableClause = buildAllowedFieldsClause(
    "remote_sase",
    REMOTE_SASE_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval src_ip=coalesce(src_ip, sa, sa6), ` +
    `dest_ip=coalesce(dest_ip, da, da6), ` +
    `src_port=coalesce(src_port, sp), ` +
    `dest_port=coalesce(dest_port, dp), ` +
    `bytes=coalesce(bytes, obc+ibc), ` +
    `duration=coalesce(duration, if(isnotnull(fet) AND isnotnull(fst) AND fet>=fst, fet-fst, null())), ` +
    `gateway=coalesce(gateway, dh, dest_hostname, dest_ip, host), ` +
    `tunnel=coalesce(tunnel, iid, src_interface, ds, flow_dns_suffix, "nvm-flow"), ` +
    `vpn=coalesce(vpn, "NVM"), ` +
    `device=coalesce(device, vsn, host), ` +
    `action=coalesce(action, "flow"), ` +
    `status=coalesce(status, fsg), ` +
    `descr=if(isnotnull(pn) AND pn!="" AND match(pn, "^[A-Za-z0-9._ -]{1,64}$") AND NOT match(pn, "\\\\s-"), pn, null()), ` +
    `reason=coalesce(reason, if(isnotnull(descr), "Process: " + descr, "NVM flow")), ` +
    `category="nvm_flow" ` +
    tableClause
  );
}

const DEFAULT_SASE_TUNNELS = new Set([
  "any-tunnel",
  "nvm-flow",
  "umbrella-sse",
  "z-tunnel",
  "AnyConnect",
  "GlobalProtect",
]);

const GW_FIELDS_BY_KIND: Record<RemoteSaseConcreteKind, readonly string[]> = {
  umbrella: ["gateway", "datacenter", "colo", "host"],
  zscaler: ["gateway", "datacenter", "tunnel_gateway", "connector", "host"],
  asa_vpn: ["gateway", "dvc", "host"],
  globalprotect: ["gateway", "portal", "dvc", "host"],
  nvm: ["gateway", "dh", "dest_hostname", "dest_ip", "da", "host"],
};

const TUN_FIELDS_BY_KIND: Record<RemoteSaseConcreteKind, readonly string[]> = {
  umbrella: ["tunnel", "tunnel_id", "vpn"],
  zscaler: ["tunnel", "tunneltype", "vpn"],
  asa_vpn: ["tunnel", "tunnel_group", "Group", "signature"],
  globalprotect: ["tunnel", "tunnel_type", "vsys", "vpn"],
  nvm: ["tunnel", "iid", "src_interface", "ds", "flow_dns_suffix"],
};

function buildExpansionActionReasonGate(options: {
  sourceKind: RemoteSaseConcreteKind;
  action?: string;
  reason?: string;
}): string {
  const actionVal = options.action?.trim();
  const reasonVal = options.reason?.trim();
  if (!actionVal && !reasonVal) return "";

  const whereParts: string[] = [];
  if (actionVal) {
    whereParts.push(`action=${splQuoted(actionVal, 128)}`);
  }
  if (reasonVal && reasonVal !== "Observed") {
    const hadRapid = reasonVal.endsWith(" (rapid reconnect)");
    const baseReason = hadRapid
      ? reasonVal.slice(0, -" (rapid reconnect)".length)
      : reasonVal;
    if (baseReason.endsWith("...") && baseReason.length > 3) {
      const prefix = baseReason.slice(0, -3);
      whereParts.push(
        `substr(reason, 1, ${prefix.length})=${splQuoted(prefix, 128)}`,
      );
    } else if (hadRapid && baseReason.length === 30) {
      whereParts.push(`substr(reason, 1, 30)=${splQuoted(baseReason, 128)}`);
    } else if (baseReason) {
      whereParts.push(`reason=${splQuoted(baseReason, 128)}`);
    }
  }
  if (!whereParts.length) return "";

  let evalExpr: string;
  switch (options.sourceKind) {
    case "umbrella":
      evalExpr =
        `action=coalesce(action, vendor_action, eventid, "observed"), ` +
        `reason=coalesce(reason, Categories, Policy, Rule, action)`;
      break;
    case "zscaler":
      evalExpr =
        `action=coalesce(action, vendor_action, eventid, "observed"), ` +
        `reason=coalesce(reason, threatname, rulelabel, status_reason, action)`;
      break;
    case "asa_vpn":
      evalExpr =
        `action=coalesce(action, vendor_action, case(mnemonics IN ("722022","722033","722034","722051","716001","113039","602303","713049","713120","713228","751025"), "connected", mnemonics IN ("722023","722028","722037","716002","113019","602304","713050"), "disconnected", true(), "session")), ` +
        `reason=coalesce(reason, action)`;
      break;
    case "globalprotect":
      evalExpr =
        `action=coalesce(action, vendor_action, eventid, stage, status, "observed"), ` +
        `reason=coalesce(reason, error, fail_reason, action)`;
      break;
    case "nvm":
      evalExpr =
        `descr=if(isnotnull(pn) AND pn!="" AND match(pn, "^[A-Za-z0-9._ -]{1,64}$") AND NOT match(pn, "\\\\s-"), pn, null()), ` +
        `action=coalesce(action, "flow"), ` +
        `reason=coalesce(reason, if(isnotnull(descr), "Process: " + descr, "NVM flow"))`;
      break;
  }

  return `| eval ${evalExpr} | where ${whereParts.join(" AND ")} `;
}

/**
 * Builds an explicit single-row opt-in drawer expansion SPL query that projects
 * ONLY the 4 `LENS_ROW_EXPANSION_ONLY_FIELDS.remote_sase` identity fields
 * (`user`, `user_name`, `username`, `src_user_name`) using `includeRowExpansion: true`.
 * NEVER selects `src_user`, `_raw`, `cookie`, `uri_query`, `login`, or `password`.
 */
export function buildRemoteSaseRowExpansionSearch(options: {
  index: string;
  sourceKind: RemoteSaseConcreteKind;
  gateway: string;
  tunnel?: string;
  action?: string;
  reason?: string;
  filter?: ProtocolFilter;
  includeRowExpansion: true;
  maxRows?: number;
}): string {
  if (options.includeRowExpansion !== true) {
    throw new Error(
      "remote_sase identity fields require explicit single-row expansion opt-in.",
    );
  }
  const index = literal(options.index, 80);
  const headLimit =
    Math.min(16, Math.max(1, Math.trunc(options.maxRows ?? 16))) + 1;
  const tableClause = buildAllowedFieldsClause(
    "remote_sase",
    REMOTE_SASE_EXPANSION_FIELDS,
    { includeRowExpansion: true },
  );

  const stFilter =
    options.sourceKind === "umbrella"
      ? sourcetypeOrClause(UMBRELLA_SOURCETYPES)
      : options.sourceKind === "zscaler"
        ? sourcetypeOrClause(ZSCALER_SOURCETYPES)
        : options.sourceKind === "asa_vpn"
          ? ASA_VPN_SOURCE_PREDICATE
          : options.sourceKind === "globalprotect"
            ? `(sourcetype="pan:globalprotect" OR (sourcetype="pan:system" subtype="vpn"))`
            : `sourcetype="cisco:nvm:flowdata:v2"`;

  const predicates: string[] = [`index=${index}`, stFilter];
  let scoped = false;
  if (options.gateway && options.gateway !== "unknown-gateway") {
    const gw = literal(options.gateway, 128);
    const gwFields = GW_FIELDS_BY_KIND[options.sourceKind];
    predicates.push(`(${gwFields.map((f) => `${f}="${gw}"`).join(" OR ")})`);
    scoped = true;
  }
  if (options.tunnel && !DEFAULT_SASE_TUNNELS.has(options.tunnel)) {
    const tun = literal(options.tunnel, 128);
    const tunFields = TUN_FIELDS_BY_KIND[options.sourceKind];
    predicates.push(`(${tunFields.map((f) => `${f}="${tun}"`).join(" OR ")})`);
    scoped = true;
  }
  if (!scoped) {
    throw new Error(
      "remote_sase row expansion requires a concrete gateway or tunnel key.",
    );
  }
  predicates.push(
    ...buildFilterPredicates(
      options.filter,
      FILTER_SPEC_BY_KIND[options.sourceKind],
    ),
  );

  const userEval =
    options.sourceKind === "nvm"
      ? `| eval gateway=coalesce(gateway, dh, dest_hostname, host), tunnel=coalesce(tunnel, iid, ds, "nvm-flow"), src_ip=coalesce(src_ip, sa, sa6), dest_ip=coalesce(dest_ip, da, da6), user=coalesce(user, pa) `
      : `| eval gateway=coalesce(gateway, datacenter, portal, dvc, host), tunnel=coalesce(tunnel, tunnel_group, Group, tunneltype, tunnel_type, vpn) `;

  const asaMessageGate =
    options.sourceKind === "asa_vpn" ? `${ASA_MESSAGE_GATE} ` : "";
  const actionReasonGate = buildExpansionActionReasonGate({
    sourceKind: options.sourceKind,
    action: options.action,
    reason: options.reason,
  });
  return (
    `search ${predicates.join(" ")} ` +
    asaMessageGate +
    actionReasonGate +
    `| head ${headLimit} ` +
    userEval +
    tableClause
  );
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` deep link for raw events,
 * carrying the same sourcetype, gateway, tunnel, and endpoint/port filters as the summary search.
 */
export function buildRemoteSaseRawEventsUrl(options: {
  index: string;
  sourceKind: RemoteSaseConcreteKind;
  sourcetypes: readonly string[];
  gateway: string;
  tunnel?: string;
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sts = options.sourcetypes.filter(Boolean);
  const stClause =
    options.sourceKind === "asa_vpn"
      ? ASA_VPN_SOURCE_PREDICATE
      : options.sourceKind === "globalprotect"
        ? `(sourcetype="pan:globalprotect" OR (sourcetype="pan:system" subtype="vpn"))`
        : sts.length
          ? sourcetypeOrClause(sts)
          : options.sourceKind === "umbrella"
            ? sourcetypeOrClause(UMBRELLA_SOURCETYPES)
            : options.sourceKind === "zscaler"
              ? sourcetypeOrClause(ZSCALER_SOURCETYPES)
              : `sourcetype="cisco:nvm:flowdata:v2"`;

  const predicates: string[] = [`index=${index}`, stClause];
  if (options.gateway && options.gateway !== "unknown-gateway") {
    predicates.push(
      `(${GW_FIELDS_BY_KIND[options.sourceKind]
        .map((f) => `${f}="${literal(options.gateway, 128)}"`)
        .join(" OR ")})`,
    );
  }
  const tunnel = options.tunnel;
  if (tunnel && !DEFAULT_SASE_TUNNELS.has(tunnel)) {
    predicates.push(
      `(${TUN_FIELDS_BY_KIND[options.sourceKind]
        .map((f) => `${f}="${literal(tunnel, 128)}"`)
        .join(" OR ")})`,
    );
  }
  predicates.push(
    ...buildFilterPredicates(
      options.filter,
      FILTER_SPEC_BY_KIND[options.sourceKind],
    ),
  );

  const asaGate =
    options.sourceKind === "asa_vpn" ? ` ${ASA_MESSAGE_GATE}` : "";
  const q = `search ${predicates.join(" ")}${asaGate}`;
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export type RemoteSaseOutcomeCategory = "blocked" | "flap" | "loss" | "ok";

export interface NormalizedRemoteSaseEvent {
  sourceKind: RemoteSaseConcreteKind;
  sourceLabel: string;
  sourcetype: string;
  timestamp: number;
  gateway: string;
  tunnel: string;
  vpn: string;
  device: string;
  action: string;
  outcomeCategory: RemoteSaseOutcomeCategory;
  reason: string;
  reasonKey: string;
  /** Latency in ms ONLY when telemetry reported it; undefined renders "Not covered". */
  latencyMs?: number;
  /** Flow or VPN session duration in seconds when reported. */
  sessionDurationSec?: number;
  bytes?: number;
  privateIp?: string;
  publicIp?: string;
  srcIp?: string;
  destIp?: string;
  org?: string;
  location?: string;
  processName?: string;
  mnemonics?: string;
  /** Opaque per-session correlation key (e.g. session_id), never a username. */
  sessionKey?: string;
  /** Server-side Splunk SPL boolean (`adm_rapid_reconnect=1`) when an ASA disconnect reconnected within 120s. */
  rapidReconnect?: boolean;
  nativeDetails: string[];
}

export interface RemoteSaseRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: RemoteSaseConcreteKind;
  sourceLabel: string;
  gateway: string;
  tunnel: string;
  vpn: string;
  tunnelSummary: string;
  action: string;
  reason: string;
  actionReason: string;
  blockedCount: number;
  flapCount: number;
  lossCount: number;
  eventCount: number;
  /** Max observed latency in ms; undefined means latency telemetry is Not covered. */
  maxLatencyMs?: number;
  totalBytes?: number;
  privateIp?: string;
  publicIp?: string;
  org?: string;
  location?: string;
  processNames: string[];
  sourcetypes: string[];
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface RemoteSaseIdentityEntry {
  user?: string;
  userName?: string;
  username?: string;
  srcUserName?: string;
  srcIp?: string;
  privateIp?: string;
  publicIp?: string;
  action?: string;
}

export interface RemoteSaseRowExpansionResult {
  rowId: string;
  entries: RemoteSaseIdentityEntry[];
  capped: boolean;
  outcome: ProtocolSourceOutcome;
}

export interface RemoteSaseInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: RemoteSaseRow[];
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

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const n = Number(value.trim());
    if (Number.isFinite(n)) return n;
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

/**
 * Strips any cmdline-looking process names (paths, flags, args, shell tokens).
 * Returns a clean executable basename or undefined.
 */
export function sanitizeProcessName(raw: unknown): string | undefined {
  const val = asString(raw);
  if (!val || val.length > 64) return undefined;
  if (/[\\/=;|&$`"'?<>]/.test(val)) return undefined;
  if (/\s-/.test(val)) return undefined;
  if (!/^[A-Za-z0-9._ -]+$/.test(val)) return undefined;
  return val;
}

/**
 * Strips accidental ASA/VPN inline username strings from reason/description text.
 */
function scrubInlineIdentity(text: string): string {
  return text
    .replace(/\b(?:user(?:\s*name)?|username)\s*[:=]\s*[^,\s;]+,?\s*/gi, "")
    .replace(/\b(?:Username|User)\s*=\s*[^,\s;]+,?\s*/gi, "")
    .replace(/\b(?:Username|User)\s*<[^>]+>\s*/gi, "")
    .replace(/\blogin\s+from\s*[:=]?\s*\S+/gi, "")
    .replace(/\s{2,}/g, " ")
    .trim();
}

function detectSourceKind(
  row: ProtocolRow,
  hint?: RemoteSaseConcreteKind,
): RemoteSaseConcreteKind {
  const st = asString(row.sourcetype).toLowerCase();
  if (st.startsWith("cisco:secure:access") || st.startsWith("cisco:umbrella")) {
    return "umbrella";
  }
  if (st.startsWith("zscaler:") || st.startsWith("zscalernss")) {
    return "zscaler";
  }
  if (st === "cisco:asa") return "asa_vpn";
  if (st === "pan:globalprotect" || st === "pan:system") {
    return "globalprotect";
  }
  if (st.startsWith("cisco:nvm:")) return "nvm";
  if (hint) return hint;
  if (row.pn !== undefined || row.fsg !== undefined || row.sa !== undefined) {
    return "nvm";
  }
  return "umbrella";
}

const NORMAL_ASA_DISCONNECT_REASON_RE =
  /\b(?:user\s*requested|idle\s*timeout|session\s*timeout|max\s*time\s*exceeded|normal\s*close|graceful|client\s*requested|logoff|logout|admin(?:istrator)?\s*(?:reset|disconnect))\b/i;

const ABNORMAL_ASA_DISCONNECT_REASON_RE =
  /\b(?:dpd|dead\s*peer|lost\s*carrier|peer\s*reset|reset\s*by\s*peer|connection\s*reset|keepalive|timeout|timed?\s*out|unreachable|abort|aborted|error|fail(?:ed|ure)?|stale|crypto|unexpected|dropped|network\s*loss)\b/i;

function isNormalAsaDisconnectReason(reason: string): boolean {
  return NORMAL_ASA_DISCONNECT_REASON_RE.test(reason);
}

function isAbnormalAsaDisconnectReason(reason: string): boolean {
  if (isNormalAsaDisconnectReason(reason)) return false;
  return ABNORMAL_ASA_DISCONNECT_REASON_RE.test(reason);
}

function classifyOutcome(options: {
  sourceKind: RemoteSaseConcreteKind;
  action: string;
  status: string;
  reason: string;
  mnemonics: string;
}): RemoteSaseOutcomeCategory {
  const act = options.action.toLowerCase();
  const stat = options.status.toLowerCase();
  const rsn = options.reason.toLowerCase();
  const mnem = options.mnemonics;

  if (
    stat === "loss" ||
    act === "drop" ||
    act === "dropped" ||
    /\b(?:packet\s*loss|loss)\b/i.test(rsn)
  ) {
    return "loss";
  }
  if (
    stat === "blocked" ||
    stat === "denied" ||
    stat === "failure" ||
    stat === "failed" ||
    /\b(?:block|blocked|deny|denied|reject|rejected|failed)\b/i.test(act) ||
    /auth-failed/i.test(act)
  ) {
    return "blocked";
  }
  if (options.sourceKind === "asa_vpn") {
    if (ASA_VPN_ALWAYS_FLAP_IDS.has(mnem)) {
      return "flap";
    }
    if (isNormalAsaDisconnectReason(options.reason)) {
      return "ok";
    }
    if (
      ASA_VPN_DISCONNECT_IDS.has(mnem) ||
      /\b(?:disconnect|disconnected|terminated)\b/i.test(act)
    ) {
      if (
        isAbnormalAsaDisconnectReason(options.reason) ||
        (stat === "flap" && !isNormalAsaDisconnectReason(options.reason))
      ) {
        return "flap";
      }
      return "ok";
    }
  }
  if (
    stat === "flap" ||
    /\b(?:disconnect|disconnected|terminated|tunnel-down|down|flap|stale|reset)\b/i.test(
      act,
    )
  ) {
    return "flap";
  }
  return "ok";
}

function shortenReason(
  rawReason: string,
  action: string,
  mnem: string,
): string {
  const cleaned = scrubInlineIdentity(rawReason);
  if (cleaned) {
    return cleaned.length > 48 ? `${cleaned.slice(0, 45)}...` : cleaned;
  }
  if (action) return action;
  if (mnem) return `ASA-${mnem}`;
  return "Observed";
}

/**
 * Normalizes one SASE / VPN / NVM row into an identity-free operational record.
 * NEVER reads or retains `user`, `user_name`, `username`, `src_user_name`,
 * `src_user`, `dest_user`, `login`, `password`, `cookie`, `uri_query`, `_raw`,
 * or NVM cmdline arguments (`parg`, `pparg`, `ppath`).
 */
export function normalizeRemoteSaseRow(
  row: ProtocolRow,
  hintKind?: RemoteSaseConcreteKind,
): NormalizedRemoteSaseEvent | undefined {
  const kind = detectSourceKind(row, hintKind);
  const sourcetype =
    asString(row.sourcetype) ||
    (kind === "umbrella"
      ? "cisco:secure:access"
      : kind === "zscaler"
        ? "zscaler:zscalernss"
        : kind === "asa_vpn"
          ? "cisco:asa"
          : kind === "globalprotect"
            ? "pan:globalprotect"
            : "cisco:nvm:flowdata:v2");

  const timestamp = asEpochSeconds(row._time) ?? 0;
  const mnemonics = asString(row.mnemonics ?? row.message_id);

  const gateway =
    asString(
      row.gateway ??
        row.datacenter ??
        row.portal ??
        row.dh ??
        row.dest_hostname ??
        row.dvc ??
        row.host,
    ) || "unknown-gateway";

  const tunnel =
    asString(
      row.tunnel ??
        row.tunnel_group ??
        row.Group ??
        row.tunneltype ??
        row.tunnel_type ??
        row.iid ??
        row.ds ??
        row.vpn,
    ) || (kind === "nvm" ? "nvm-flow" : "any-tunnel");

  const vpn =
    asString(row.vpn ?? row.app) ||
    (kind === "umbrella"
      ? "SSE"
      : kind === "zscaler"
        ? "ZIA"
        : kind === "asa_vpn"
          ? "AnyConnect"
          : kind === "globalprotect"
            ? "GlobalProtect"
            : "NVM");

  const device = asString(row.device ?? row.dvc ?? row.host) || gateway;

  let action = asString(row.action ?? row.vendor_action ?? row.eventid);
  if (!action && kind === "asa_vpn") {
    if (ASA_VPN_CONNECTED_IDS.has(mnemonics)) action = "connected";
    else if (
      ASA_VPN_ALWAYS_FLAP_IDS.has(mnemonics) ||
      ASA_VPN_DISCONNECT_IDS.has(mnemonics)
    ) {
      action = "disconnected";
    } else {
      action = "session";
    }
  }
  if (!action) action = kind === "nvm" ? "flow" : "observed";

  const status = asString(row.status ?? row.fsg);

  const processName =
    kind === "nvm"
      ? sanitizeProcessName(row.descr ?? row.pn ?? row.process_name)
      : undefined;

  const rawReason = asString(
    row.reason ??
      row.Categories ??
      row.Policy ??
      row.threatname ??
      row.error ??
      row.fail_reason,
  );

  const effectiveRawReason =
    rawReason ||
    (kind === "nvm"
      ? processName
        ? `Process: ${processName}`
        : "NVM flow"
      : "");

  const fullScrubbedReason = scrubInlineIdentity(effectiveRawReason);
  const reason = shortenReason(effectiveRawReason, action, mnemonics);
  const outcomeCategory = classifyOutcome({
    sourceKind: kind,
    action,
    status,
    reason: fullScrubbedReason || reason,
    mnemonics,
  });

  // Latency is only populated when the source provides request/tunnel latency (ms).
  // ASA session duration, GlobalProtect duration, and NVM flow duration (fst..fet)
  // are session durations (sec), so missing latency remains undefined -> "Not covered".
  const rawDuration = asFiniteNumber(row.duration);
  const fst = asFiniteNumber(row.fst);
  const fet = asFiniteNumber(row.fet);

  let latencyMs: number | undefined;
  let sessionDurationSec: number | undefined;
  if (kind === "asa_vpn") {
    if (rawDuration !== undefined && rawDuration >= 0) {
      sessionDurationSec = Math.round(rawDuration);
    }
  } else if (kind === "globalprotect") {
    if (rawDuration !== undefined && rawDuration >= 0) {
      sessionDurationSec = Math.round(rawDuration);
    }
    const explicitGpLatency =
      asFiniteNumber(row.latency_ms ?? row.tunnel_latency_ms) ??
      (() => {
        const m = /\blatency_ms=(\d+(?:\.\d+)?)/.exec(asString(row.descr));
        return m ? Number(m[1]) : undefined;
      })();
    if (explicitGpLatency !== undefined && explicitGpLatency >= 0) {
      latencyMs = Math.round(explicitGpLatency);
    }
  } else if (kind === "nvm") {
    if (rawDuration !== undefined && rawDuration >= 0) {
      sessionDurationSec = Math.round(rawDuration);
    } else if (fst !== undefined && fet !== undefined && fet >= fst) {
      sessionDurationSec = Math.round(fet - fst);
    }
  } else if (rawDuration !== undefined && rawDuration >= 0) {
    latencyMs = Math.round(rawDuration);
  }

  const sessionKey =
    asString(row.adm_session_key ?? row.session_id) || undefined;
  const rapidReconnect =
    row.adm_rapid_reconnect === 1 ||
    row.adm_rapid_reconnect === "1" ||
    row.adm_rapid_reconnect === true;

  const obc = asFiniteNumber(row.obc);
  const ibc = asFiniteNumber(row.ibc);
  const rawBytes = asFiniteNumber(row.bytes);
  const bytes =
    rawBytes !== undefined
      ? rawBytes
      : obc !== undefined || ibc !== undefined
        ? (obc ?? 0) + (ibc ?? 0)
        : undefined;

  const srcIp = asString(row.src_ip ?? row.sa ?? row.sa6) || undefined;
  const destIp = asString(row.dest_ip ?? row.da ?? row.da6) || undefined;
  const privateIp =
    asString(row.private_ip ?? row.assigned_ipv4 ?? row.virtual_ip) ||
    undefined;
  const publicIp = asString(row.public_ip) || undefined;
  const org = asString(row.org) || undefined;
  const location = asString(row.location) || undefined;

  const nativeDetails: string[] = [];
  if (mnemonics) nativeDetails.push(`mnemonics: ${mnemonics}`);
  if (action) nativeDetails.push(`action: ${action}`);
  if (reason) nativeDetails.push(`reason: ${reason}`);
  if (processName) nativeDetails.push(`process: ${processName}`);
  if (latencyMs !== undefined) {
    nativeDetails.push(`latency_ms: ${formatCount(latencyMs)}`);
  }
  if (sessionDurationSec !== undefined) {
    nativeDetails.push(`duration_s: ${formatCount(sessionDurationSec)}`);
  }
  if (bytes !== undefined) {
    nativeDetails.push(`bytes: ${formatCount(bytes)}`);
  }
  if (org) nativeDetails.push(`org: ${org}`);
  if (location) nativeDetails.push(`location: ${location}`);

  return {
    sourceKind: kind,
    sourceLabel: SOURCE_KIND_LABELS[kind],
    sourcetype,
    timestamp,
    gateway,
    tunnel,
    vpn,
    device,
    action,
    outcomeCategory,
    reason,
    reasonKey: compactLabelPair(action, reason, ": "),
    ...(latencyMs !== undefined ? { latencyMs } : {}),
    ...(sessionDurationSec !== undefined ? { sessionDurationSec } : {}),
    ...(bytes !== undefined ? { bytes } : {}),
    ...(privateIp ? { privateIp } : {}),
    ...(publicIp ? { publicIp } : {}),
    ...(srcIp ? { srcIp } : {}),
    ...(destIp ? { destIp } : {}),
    ...(org ? { org } : {}),
    ...(location ? { location } : {}),
    ...(processName ? { processName } : {}),
    ...(mnemonics ? { mnemonics } : {}),
    ...(sessionKey ? { sessionKey } : {}),
    ...(rapidReconnect ? { rapidReconnect: true } : {}),
    nativeDetails,
  };
}

function compactLabelPair(left: string, right: string, sep: string): string {
  if (!left) return right;
  if (!right) return left;
  if (left.toLowerCase() === right.toLowerCase()) return left;
  return `${left}${sep}${right}`;
}

function buildSparklineBuckets(
  events: readonly NormalizedRemoteSaseEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedRemoteSaseEvent) => number,
): number[] {
  const buckets = 12;
  const span = Math.max(1, latest - earliest);
  const sums = new Array<number>(buckets).fill(0);
  let hasAny = false;
  for (const ev of events) {
    const ts = ev.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    sums[idx] += extract(ev);
    hasAny = true;
  }
  return hasAny ? sums : [];
}

function isUnqualifiedNotSearchedOutcome(
  outcome: ProtocolSourceOutcome,
): boolean {
  return (
    outcome.state === "unavailable" &&
    typeof outcome.detail === "string" &&
    /^Not searched\b/i.test(outcome.detail) &&
    /unqualified until live readback/i.test(outcome.detail)
  );
}

/**
 * Pure aggregation of identity-free Remote/SASE events into Overview rows
 * (keyed by sourceKind, gateway, tunnel, and action/reason — NEVER by user),
 * KPIs, Gateway × Action/Reason HeatMatrix, SwimlaneTimeline, and verdict.
 */
export function buildRemoteSaseAnalysis(options: {
  events: readonly { event: NormalizedRemoteSaseEvent; indexName: string }[];
  thresholds: ResolvedRemoteSaseThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  unqualifiedOnly?: boolean;
}): RemoteSaseInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    unqualifiedOnly = !REMOTE_SASE_SCHEMA_QUALIFIED,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyRealUnavailable = outcomes.some(
    (o) => o.state === "unavailable" && !isUnqualifiedNotSearchedOutcome(o),
  );
  const anyUnqualifiedNotSearched = outcomes.some(
    isUnqualifiedNotSearchedOutcome,
  );
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const isCapped = capped || outcomes.some((o) => Boolean(o.capped));
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial = anyPartialOutcome || isCapped || anyDegraded;

  if (!events.length) {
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
          "Access denied for one or more SASE/VPN source indexes.",
        checkedAt: nowSec,
      };
    }
    if (anyRealUnavailable) {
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
          outcomes.find(
            (o) =>
              o.state === "unavailable" && !isUnqualifiedNotSearchedOutcome(o),
          )?.detail ?? "Configured SASE/VPN source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (capped || anyPartialOutcome) {
      return {
        verdict:
          "Search hit row cap before remote/SASE events could be confirmed.",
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
          "Search hit row cap with zero matching SASE/VPN rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (unqualifiedOnly || anyUnqualifiedNotSearched) {
      return {
        verdict:
          "Official SASE/VPN TAs are unqualified until live readback — remote access is not covered.",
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
          "Cisco Secure Access, Zscaler, ASA VPN, GlobalProtect, and NVM feeds stay fail-closed until live TA readback.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "No SASE, VPN, or NVM connectivity events observed in configured sources.",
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
        "No matching SASE policy, VPN tunnel, or NVM flow events observed in this UTC window.",
      checkedAt: nowSec,
    };
  }

  // Detect rapid ASA VPN reconnects ONLY when a per-session key (adm_session_key /
  // session_id) is present, so different users sharing (gateway, tunnel) do not false-flap.
  const asaConnectTimes = new Map<string, number[]>();
  for (const { event } of events) {
    if (
      event.sourceKind === "asa_vpn" &&
      event.sessionKey &&
      event.timestamp > 0 &&
      (ASA_VPN_CONNECTED_IDS.has(event.mnemonics ?? "") ||
        event.action.toLowerCase() === "connected")
    ) {
      const key = `${event.gateway}\0${event.tunnel}\0${event.sessionKey}`;
      const list = asaConnectTimes.get(key) ?? [];
      list.push(event.timestamp);
      asaConnectTimes.set(key, list);
    }
  }
  for (const list of asaConnectTimes.values()) {
    list.sort((a, b) => a - b);
  }

  const effectiveEvents = events.map((entry) => {
    const ev = entry.event;
    if (
      ev.sourceKind === "asa_vpn" &&
      ev.outcomeCategory === "ok" &&
      (ASA_VPN_DISCONNECT_IDS.has(ev.mnemonics ?? "") ||
        /\b(?:disconnect|disconnected|terminated)\b/i.test(ev.action))
    ) {
      const connects =
        ev.sessionKey && ev.timestamp > 0
          ? asaConnectTimes.get(`${ev.gateway}\0${ev.tunnel}\0${ev.sessionKey}`)
          : undefined;
      const rapidReconnect =
        ev.rapidReconnect === true ||
        Boolean(
          connects?.some(
            (tConn) =>
              tConn >= ev.timestamp &&
              tConn - ev.timestamp <= ASA_RECONNECT_FLAP_WINDOW_SEC,
          ),
        );
      if (rapidReconnect) {
        const nextReason =
          `${ev.reason} (rapid reconnect)`.length > 48
            ? `${ev.reason.slice(0, 30)} (rapid reconnect)`
            : `${ev.reason} (rapid reconnect)`;
        return {
          ...entry,
          event: {
            ...ev,
            outcomeCategory: "flap" as const,
            reason: nextReason,
            reasonKey: compactLabelPair(ev.action, nextReason, ": "),
            nativeDetails: [
              ...ev.nativeDetails,
              `reconnect_window_s: <=${ASA_RECONNECT_FLAP_WINDOW_SEC}`,
            ],
          },
        };
      }
    }
    return entry;
  });

  interface GroupBucket {
    id: string;
    sourceKind: RemoteSaseConcreteKind;
    sourceLabel: string;
    gateway: string;
    tunnel: string;
    vpn: string;
    action: string;
    reason: string;
    actionReason: string;
    indexName: string;
    events: NormalizedRemoteSaseEvent[];
  }

  const groups = new Map<string, GroupBucket>();
  for (const entry of effectiveEvents) {
    const ev = entry.event;
    const id = makeRemoteSaseRowId(
      ev.sourceKind,
      ev.gateway,
      ev.tunnel,
      ev.reasonKey,
      entry.indexName,
    );
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      groups.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        gateway: ev.gateway,
        tunnel: ev.tunnel,
        vpn: ev.vpn,
        action: ev.action,
        reason: ev.reason,
        actionReason: ev.reasonKey,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: RemoteSaseRow[] = [];
  for (const group of groups.values()) {
    const blockedCount = group.events.filter(
      (e) => e.outcomeCategory === "blocked",
    ).length;
    const flapCount = group.events.filter(
      (e) => e.outcomeCategory === "flap",
    ).length;
    const lossCount = group.events.filter(
      (e) => e.outcomeCategory === "loss",
    ).length;
    const eventCount = group.events.length;

    const latencies = group.events
      .map((e) => e.latencyMs)
      .filter((v): v is number => v !== undefined);
    const maxLatencyMs = latencies.length ? Math.max(...latencies) : undefined;

    const bytesList = group.events
      .map((e) => e.bytes)
      .filter((v): v is number => v !== undefined);
    const totalBytes = bytesList.length
      ? bytesList.reduce((acc, b) => acc + b, 0)
      : undefined;

    const highLatency =
      maxLatencyMs !== undefined && maxLatencyMs >= thresholds.latencyWarnMs;
    const attention =
      blockedCount >= thresholds.blockWarnCount ||
      flapCount >= thresholds.flapWarnCount ||
      lossCount > 0 ||
      highLatency;
    const isNvmFlowContext = group.sourceKind === "nvm" && !attention;
    const isUnqualifiedRow =
      unqualifiedOnly && UNQUALIFIED_SASE_KINDS.has(group.sourceKind);
    const status: ProtocolStatus = attention
      ? "attention"
      : isNvmFlowContext
        ? "not_covered"
        : anyPartial || isUnqualifiedRow
          ? "unknown"
          : "ok";

    const rowReasons: string[] = [];
    if (blockedCount >= thresholds.blockWarnCount) {
      rowReasons.push(
        `${formatCount(blockedCount)} blocked ${blockedCount === 1 ? "session" : "sessions"} on ${group.gateway}: ${group.reason}`,
      );
    }
    if (flapCount >= thresholds.flapWarnCount) {
      rowReasons.push(
        `${formatCount(flapCount)} VPN ${flapCount === 1 ? "flap" : "flaps"} on ${group.gateway} (${group.tunnel}): ${group.reason}`,
      );
    }
    if (lossCount > 0) {
      rowReasons.push(
        `${formatCount(lossCount)} gateway loss/timeout ${lossCount === 1 ? "event" : "events"} on ${group.gateway}: ${group.reason}`,
      );
    }
    if (highLatency && maxLatencyMs !== undefined) {
      rowReasons.push(
        `Latency ${formatCount(maxLatencyMs)} ms exceeded ${formatCount(thresholds.latencyWarnMs)} ms threshold.`,
      );
    }
    if (!rowReasons.length) {
      if (isNvmFlowContext) {
        rowReasons.push(
          `${formatCount(eventCount)} NVM flow ${eventCount === 1 ? "record" : "records"} observed (flow context only — gateway health not covered).`,
        );
      } else {
        rowReasons.push(
          `${formatCount(eventCount)} ${group.vpn} ${eventCount === 1 ? "event" : "events"} within thresholds.`,
        );
      }
    }

    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);
    const processNames = [
      ...new Set(
        group.events
          .map((e) => e.processName)
          .filter((p): p is string => Boolean(p)),
      ),
    ];

    const firstOrg = group.events.find((e) => e.org)?.org;
    const firstLoc = group.events.find((e) => e.location)?.location;

    rows.push({
      id: group.id,
      attention,
      sourceKind: group.sourceKind,
      sourceLabel: group.sourceLabel,
      gateway: group.gateway,
      tunnel: group.tunnel,
      vpn: group.vpn,
      tunnelSummary: compactLabelPair(group.vpn, group.tunnel, " · "),
      action: group.action,
      reason: group.reason,
      actionReason: group.actionReason,
      blockedCount,
      flapCount,
      lossCount,
      eventCount,
      ...(maxLatencyMs !== undefined ? { maxLatencyMs } : {}),
      ...(totalBytes !== undefined ? { totalBytes } : {}),
      ...(firstOrg ? { org: firstOrg } : {}),
      ...(firstLoc ? { location: firstLoc } : {}),
      processNames,
      sourcetypes,
      nativeDetails,
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    const aSev = a.blockedCount + a.flapCount + a.lossCount;
    const bSev = b.blockedCount + b.flapCount + b.lossCount;
    if (aSev !== bSev) return bSev - aSev;
    const aLat = a.maxLatencyMs ?? -1;
    const bLat = b.maxLatencyMs ?? -1;
    if (aLat !== bLat) return bLat - aLat;
    if (a.eventCount !== b.eventCount) return b.eventCount - a.eventCount;
    return (
      a.gateway.localeCompare(b.gateway) ||
      a.tunnel.localeCompare(b.tunnel) ||
      a.actionReason.localeCompare(b.actionReason)
    );
  });

  // 4 single-metric KPIs with units
  const allEvents = effectiveEvents.map((e) => e.event);
  const policySourcesPresent = allEvents.some((e) => e.sourceKind !== "nvm");
  const vpnSourcesPresent = allEvents.some(
    (e) =>
      e.sourceKind === "asa_vpn" ||
      e.sourceKind === "globalprotect" ||
      e.sourceKind === "zscaler" ||
      e.sourceKind === "umbrella",
  );
  const nvmEvents = allEvents.filter((e) => e.sourceKind === "nvm");
  const healthEvents = allEvents.filter((e) => e.sourceKind !== "nvm");
  const unqualifiedHealthOnlyEvents =
    unqualifiedOnly &&
    healthEvents.length > 0 &&
    healthEvents.every((e) => UNQUALIFIED_SASE_KINDS.has(e.sourceKind));
  const allSourcesUnqualified =
    unqualifiedOnly &&
    allEvents.length > 0 &&
    allEvents.every((e) => UNQUALIFIED_SASE_KINDS.has(e.sourceKind));

  const totalBlocked = allEvents.filter(
    (e) => e.outcomeCategory === "blocked",
  ).length;
  const totalFlaps = allEvents.filter(
    (e) => e.outcomeCategory === "flap",
  ).length;
  const gatewaysWithLoss = new Set(
    allEvents.filter((e) => e.outcomeCategory === "loss").map((e) => e.gateway),
  ).size;
  const nvmCount = nvmEvents.length;

  const blockSpark = buildSparklineBuckets(allEvents, earliest, latest, (e) =>
    e.outcomeCategory === "blocked" ? 1 : 0,
  );
  const flapSpark = buildSparklineBuckets(allEvents, earliest, latest, (e) =>
    e.outcomeCategory === "flap" ? 1 : 0,
  );
  const lossSpark = buildSparklineBuckets(allEvents, earliest, latest, (e) =>
    e.outcomeCategory === "loss" ? 1 : 0,
  );
  const nvmSpark =
    nvmCount > 0
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
          e.sourceKind === "nvm" ? 1 : 0,
        )
      : [];

  const capPrefix = isCapped ? "≥ " : "";
  const capHintSuffix = isCapped ? " (lower bound; sample capped)" : "";

  const kpis: ProtocolKpi[] = [
    {
      id: "blocked-sessions",
      label: "Blocked Sessions",
      value: policySourcesPresent
        ? `${capPrefix}${formatCount(totalBlocked)}`
        : "Not covered",
      ...(policySourcesPresent
        ? { unit: totalBlocked === 1 ? "block" : "blocks" }
        : {}),
      status: !policySourcesPresent
        ? "not_covered"
        : totalBlocked >= thresholds.blockWarnCount
          ? "attention"
          : anyPartial || unqualifiedHealthOnlyEvents
            ? "unknown"
            : "ok",
      ...(isCapped
        ? { hint: `Blocked or denied SASE/VPN sessions${capHintSuffix}` }
        : {}),
      ...(blockSpark.length && policySourcesPresent
        ? { sparkline: blockSpark }
        : {}),
    },
    {
      id: "vpn-flaps",
      label: "VPN Flaps",
      value: vpnSourcesPresent
        ? `${capPrefix}${formatCount(totalFlaps)}`
        : "Not covered",
      ...(vpnSourcesPresent
        ? { unit: totalFlaps === 1 ? "flap" : "flaps" }
        : {}),
      status: !vpnSourcesPresent
        ? "not_covered"
        : totalFlaps >= thresholds.flapWarnCount
          ? "attention"
          : anyPartial || unqualifiedHealthOnlyEvents
            ? "unknown"
            : "ok",
      ...(isCapped
        ? { hint: `Abnormal VPN disconnects and flaps${capHintSuffix}` }
        : {}),
      ...(flapSpark.length && vpnSourcesPresent
        ? { sparkline: flapSpark }
        : {}),
    },
    {
      id: "gateways-loss",
      label: "Gateways w/ Loss",
      value: vpnSourcesPresent
        ? `${capPrefix}${formatCount(gatewaysWithLoss)}`
        : "Not covered",
      ...(vpnSourcesPresent
        ? { unit: gatewaysWithLoss === 1 ? "gateway" : "gateways" }
        : {}),
      status: !vpnSourcesPresent
        ? "not_covered"
        : gatewaysWithLoss > 0
          ? "attention"
          : anyPartial || unqualifiedHealthOnlyEvents
            ? "unknown"
            : "ok",
      ...(isCapped
        ? { hint: `Gateways reporting packet loss${capHintSuffix}` }
        : {}),
      ...(lossSpark.length && vpnSourcesPresent
        ? { sparkline: lossSpark }
        : {}),
    },
    {
      id: "nvm-flows",
      label: "NVM Flows",
      value:
        nvmCount > 0 ? `${capPrefix}${formatCount(nvmCount)}` : "Not covered",
      ...(nvmCount > 0 ? { unit: nvmCount === 1 ? "flow" : "flows" } : {}),
      status:
        nvmCount > 0
          ? anyPartial || allSourcesUnqualified
            ? "unknown"
            : "ok"
          : "not_covered",
      ...(isCapped ? { hint: `Cisco NVM flow records${capHintSuffix}` } : {}),
      ...(nvmSpark.length ? { sparkline: nvmSpark } : {}),
    },
  ];

  // Matrix: Gateway × Action / Reason
  const gwOrder = new Map<string, { attention: boolean; exceptions: number }>();
  const colOrder = new Map<
    string,
    { attention: boolean; exceptions: number }
  >();

  for (const r of rows) {
    const exc = r.blockedCount + r.flapCount + r.lossCount;
    const gw = gwOrder.get(r.gateway) ?? { attention: false, exceptions: 0 };
    gw.attention = gw.attention || r.attention;
    gw.exceptions += exc;
    gwOrder.set(r.gateway, gw);

    const col = colOrder.get(r.actionReason) ?? {
      attention: false,
      exceptions: 0,
    };
    col.attention = col.attention || r.attention;
    col.exceptions += exc;
    colOrder.set(r.actionReason, col);
  }

  const matrixRows = [...gwOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].exceptions - a[1].exceptions ||
        a[0].localeCompare(b[0]),
    )
    .map(([gw]) => gw);

  const matrixCols = [...colOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].exceptions - a[1].exceptions ||
        a[0].localeCompare(b[0]),
    )
    .map(([col]) => col);

  const cellBuckets = new Map<string, RemoteSaseRow[]>();
  for (const r of rows) {
    const key = `${r.gateway}\0${r.actionReason}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }

  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellBuckets.values()) {
    const lead = groupRows[0];
    const anyAttention = groupRows.some((r) => r.attention);
    const allNotCovered = groupRows.every((r) => r.status === "not_covered");
    const anyUnknown = groupRows.some((r) => r.status === "unknown");
    const totalCount = groupRows.reduce((acc, r) => acc + r.eventCount, 0);
    matrixCells.push({
      row: lead.gateway,
      col: lead.actionReason,
      status: anyAttention
        ? "attention"
        : allNotCovered
          ? "not_covered"
          : anyPartial || anyUnknown
            ? "unknown"
            : "ok",
      value: formatCount(totalCount),
      count: totalCount,
      detail: groupRows
        .map(
          (r) =>
            `${r.tunnelSummary}: ${r.actionReason} (${formatCount(r.eventCount)})`,
        )
        .join("; "),
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline grouped by gateway
  const timelineEvents: ProtocolTimelineEvent[] = effectiveEvents
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event, indexName }, idx) => {
      const rowId = makeRemoteSaseRowId(
        event.sourceKind,
        event.gateway,
        event.tunnel,
        event.reasonKey,
        indexName,
      );
      const isBad =
        event.outcomeCategory === "blocked" ||
        event.outcomeCategory === "flap" ||
        event.outcomeCategory === "loss";
      return {
        id: `${rowId}\u001f${idx}`,
        lane: event.gateway,
        timestamp: event.timestamp,
        kind: isBad ? "attention" : event.sourceKind === "nvm" ? "info" : "ok",
        label: `${event.tunnel}: ${event.reasonKey}`,
        detail: `${event.sourceLabel} · ${event.gateway} · ${event.tunnel}`,
      };
    });

  // Single-sentence plain-language verdict above the fold
  const flaggedRows = rows.filter((r) => r.attention);
  const flaggedGateways = new Set(flaggedRows.map((r) => r.gateway)).size;
  const totalGateways = new Set(rows.map((r) => r.gateway)).size;
  const healthCoveredRows = rows.filter((r) => r.sourceKind !== "nvm");
  const coveredGateways = new Set(healthCoveredRows.map((r) => r.gateway)).size;
  const nvmOnly =
    !policySourcesPresent &&
    !vpnSourcesPresent &&
    nvmCount > 0 &&
    flaggedRows.length === 0;
  const anyUnqualified =
    unqualifiedOnly &&
    rows.some((r) => UNQUALIFIED_SASE_KINDS.has(r.sourceKind));
  const unqualifiedHealthOnly =
    unqualifiedOnly &&
    healthCoveredRows.length > 0 &&
    healthCoveredRows.every((r) => UNQUALIFIED_SASE_KINDS.has(r.sourceKind));

  let verdict: string;
  let verdictStatus: ProtocolStatus;
  if (flaggedRows.length > 0) {
    const parts: string[] = [];
    if (totalBlocked > 0) {
      parts.push(
        `${formatCount(totalBlocked)} blocked ${totalBlocked === 1 ? "session" : "sessions"}`,
      );
    }
    if (totalFlaps > 0) {
      parts.push(
        `${formatCount(totalFlaps)} VPN ${totalFlaps === 1 ? "flap" : "flaps"}`,
      );
    }
    if (gatewaysWithLoss > 0) {
      parts.push(
        `${formatCount(gatewaysWithLoss)} ${gatewaysWithLoss === 1 ? "gateway" : "gateways"} with loss`,
      );
    }
    if (!parts.length) {
      parts.push("elevated gateway latency");
    }
    verdict = `${formatCount(flaggedGateways)} of ${formatCount(totalGateways)} gateways need attention: ${parts.join(", ")}.`;
    verdictStatus = "attention";
  } else if (nvmOnly) {
    verdict = `${formatCount(nvmCount)} NVM flow ${nvmCount === 1 ? "event" : "events"} observed across ${formatCount(totalGateways)} ${totalGateways === 1 ? "destination" : "destinations"} (flow context only — gateway health is not covered).`;
    verdictStatus = anyDegraded ? "unknown" : "not_covered";
  } else {
    const gatewayCount = coveredGateways > 0 ? coveredGateways : totalGateways;
    const nvmContextNote =
      nvmCount > 0
        ? `, plus ${formatCount(nvmCount)} NVM flow ${nvmCount === 1 ? "event" : "events"} (flow context)`
        : "";
    verdict = `All ${formatCount(gatewayCount)} remote/SASE ${gatewayCount === 1 ? "gateway" : "gateways"} healthy (${formatCount(allEvents.length)} events${nvmContextNote}).`;
    verdictStatus = "ok";
  }

  if (anyUnqualified && !verdict.toLowerCase().includes("unqualified")) {
    verdict = `${verdict} Selected SASE/VPN TA schema remains unqualified pending live readback.`;
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  if (unqualifiedHealthOnly && verdictStatus === "ok") {
    verdictStatus = "unknown";
  }

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : nvmOnly
      ? "not_covered"
      : unqualifiedHealthOnly
        ? "unknown"
        : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    !anyPartial && nvmOnly
      ? "Not covered"
      : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); remote/SASE visibility is incomplete.`
    : anyRealUnavailable
      ? `One or more sources failed (${outcomes.find((o) => o.state === "unavailable" && !isUnqualifiedNotSearchedOutcome(o))?.detail ?? "search unavailable"}); remote/SASE visibility is incomplete.`
      : anyUnqualifiedNotSearched
        ? `One or more profiles were not searched (${unavailableDetail ?? "unqualified source"}); remote/SASE visibility is incomplete.`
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
    capped: isCapped,
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateRemoteSaseOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

export function resolveSourcesForProfile(
  thresholds: ResolvedRemoteSaseThresholds,
): RemoteSaseConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  return REMOTE_SASE_SCHEMA_QUALIFIED ? [...REMOTE_SASE_CONCRETE_KINDS] : [];
}

export function buildSearchForKind(options: {
  kind: RemoteSaseConcreteKind;
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  switch (options.kind) {
    case "umbrella":
      return buildRemoteSaseUmbrellaSearch(options);
    case "zscaler":
      return buildRemoteSaseZscalerSearch(options);
    case "asa_vpn":
      return buildRemoteSaseAsaVpnSearch(options);
    case "globalprotect":
      return buildRemoteSaseGlobalProtectSearch(options);
    case "nvm":
      return buildRemoteSaseNvmSearch(options);
  }
}

/**
 * Executes the on-demand Remote Access & SASE investigation across configured
 * `remote_sase` profiles, strictly excluding identity fields from Overview/Matrix.
 */
export async function investigateRemoteSase(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateRemoteSaseOptions = {},
): Promise<RemoteSaseInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "remote_sase",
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
      bannerReason: `No remote_sase profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedRemoteSaseEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    const primaryThresholds = resolveRemoteSaseThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveRemoteSaseThresholds(profile);
      const kinds = resolveSourcesForProfile(thresholds);
      if (kinds.length === 0) {
        outcomes.push({
          source: "protocol_remote_sase",
          profile: profile.id,
          state: "unavailable",
          detail:
            "Not searched — official SASE/VPN TAs are unqualified until live readback (remote access is not covered).",
        });
        continue;
      }

      const perKindResults = await Promise.all(
        kinds.map(async (kind) => {
          signal.throwIfAborted();
          const spl = buildSearchForKind({
            kind,
            index: profile.index,
            filter: request.filter,
            maxRows: 256,
          });
          const res = await runBoundedProtocolSearch(client, {
            lens: "remote_sase",
            profile,
            spl,
            earliest: profileRequest.earliest,
            latest: profileRequest.latest,
            signal,
            keySuffix: kind,
          });
          return { kind, res };
        }),
      );

      for (const { kind, res } of perKindResults) {
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeRemoteSaseRow(row, kind);
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildRemoteSaseAnalysis({
      events: collected,
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    remote_sase: validateRemoteSaseExtra,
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
 * Explicit opt-in single-row identity expansion for the Detail Drawer.
 * Never called automatically during Overview or Matrix loads.
 */
export async function fetchRemoteSaseRowExpansion(
  client: SearchClient,
  options: {
    profile: BaseProtocolProfile;
    row: Pick<RemoteSaseRow, "id" | "sourceKind" | "gateway" | "tunnel"> &
      Partial<Pick<RemoteSaseRow, "action" | "reason">>;
    filter?: ProtocolFilter;
    earliest: number;
    latest: number;
    signal: AbortSignal;
  },
): Promise<RemoteSaseRowExpansionResult> {
  const spl = buildRemoteSaseRowExpansionSearch({
    index: options.profile.index,
    sourceKind: options.row.sourceKind,
    gateway: options.row.gateway,
    tunnel: options.row.tunnel,
    action: options.row.action,
    reason: options.row.reason,
    filter: options.filter,
    includeRowExpansion: true,
    maxRows: 16,
  });
  const res = await runBoundedProtocolSearch(client, {
    lens: "remote_sase",
    profile: options.profile,
    spl,
    earliest: options.earliest,
    latest: options.latest,
    maxRows: 16,
    includeRowExpansion: true,
    signal: options.signal,
    keySuffix: `rowexp:${options.row.id}`,
  });

  const seen = new Set<string>();
  const entries: RemoteSaseIdentityEntry[] = [];
  for (const r of res.rows) {
    const user = asString(r.user) || undefined;
    const userName = asString(r.user_name) || undefined;
    const username = asString(r.username) || undefined;
    const srcUserName = asString(r.src_user_name) || undefined;
    const srcIp = asString(r.src_ip) || undefined;
    const privateIp = asString(r.private_ip) || undefined;
    const publicIp = asString(r.public_ip) || undefined;
    const action = asString(r.action) || undefined;
    if (!user && !userName && !username && !srcUserName) {
      continue;
    }
    const dedup = `${user ?? ""}|${userName ?? ""}|${username ?? ""}|${srcUserName ?? ""}|${srcIp ?? ""}`;
    if (seen.has(dedup)) continue;
    seen.add(dedup);
    entries.push({
      ...(user ? { user } : {}),
      ...(userName ? { userName } : {}),
      ...(username ? { username } : {}),
      ...(srcUserName ? { srcUserName } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(privateIp ? { privateIp } : {}),
      ...(publicIp ? { publicIp } : {}),
      ...(action ? { action } : {}),
    });
    if (entries.length >= 16) break;
  }

  return {
    rowId: options.row.id,
    entries,
    capped: res.capped,
    outcome: res.outcome,
  };
}

/**
 * Hub "Check all" summary runner for `remote_sase`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeRemoteSase(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateRemoteSaseOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateRemoteSase(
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
    lens: "remote_sase",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
