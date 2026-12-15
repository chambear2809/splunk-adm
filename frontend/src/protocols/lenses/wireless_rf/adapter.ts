import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
import type { SearchClient } from "../../../data/searchClient";
import {
  buildSyslogStateSearch,
  CONFIG_CHANGE_MNEMONICS,
  EXCLUDED_AUTH_CATEGORIES,
  normalizeSyslogRow,
} from "../../shared/adapters/nxosSyslog";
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
  DEFAULT_WIRELESS_RF_THRESHOLDS,
  validateWirelessRfExtra,
  type ResolvedWirelessRfThresholds,
  type WirelessRfExtraConfig,
  type WirelessRfSourceKind,
} from "./validate";

export {
  DEFAULT_WIRELESS_RF_THRESHOLDS,
  validateWirelessRfExtra,
  type ResolvedWirelessRfThresholds,
  type WirelessRfExtraConfig,
  type WirelessRfSourceKind,
};

export type WirelessRfConcreteKind = Exclude<WirelessRfSourceKind, "auto">;

export type WirelessRfIssueCategory =
  | "AP Health"
  | "Packet Loss"
  | "RF Signal"
  | "DFS / RRM"
  | "Roaming"
  | "Interference"
  | "Rogue AP";

export const SOURCE_KIND_LABELS: Record<WirelessRfConcreteKind, string> = {
  meraki_wireless: "Meraki Wireless",
  dnac_client: "Catalyst Center",
  wlc_syslog: "9800 WLC Syslog",
  aruba_rf: "Aruba RF (Unqualified)",
};

export const MERAKI_WIRELESS_SOURCETYPES = [
  "meraki:wirelessdevicespacketlossbydevice",
  "meraki:airmarshal",
  "meraki:wirelesscontrolleravailabilitieschangehistory",
  "meraki:wirelesscontrollerdevicesinterfacesusagehistorybyinterval",
  "meraki:wirelesscontrollerdevicesinterfacespacketsoverviewbydevice",
  "meraki:wirelessdeviceswirelesscontrollersbydevice",
] as const;

export const DNAC_WIRELESS_SOURCETYPES = [
  "cisco:dnac:clienthealth",
  "cisco:dnac:ap:position",
] as const;

/**
 * Operational Catalyst 9800 WLC syslog categories (AP join/disjoin, radio DFS,
 * RRM, roaming/CleanAir). Explicitly excludes AAA, AUTH, DOT1X, SEC_LOGIN, SSH.
 */
export const WLC_OPERATIONAL_CATEGORIES = [
  "CAPWAP",
  "CAPWAPAC_SMGR_TRACE_MESSAGE",
  "LWAPP",
  "DOT11",
  "RRM",
  "RRM_MGR",
  "RADIO",
  "DFS",
  "CLEANAIR",
  "EWLC",
  "EWLC_INFRA",
  "WLC",
  "WNCD",
] as const;

const WLC_OPERATIONAL_CATEGORY_SET = new Set<string>(
  WLC_OPERATIONAL_CATEGORIES,
);

const WLC_AAA_AUTH_EXCLUDE_RE =
  /\b(?:AAA|AUTH|AUTHPRIV|SEC_LOGIN|LOGIN|LOGON|PASSWORD|DOT1X_AUTH|EAP_USER|TACACS|RADIUS_AUTH)\b/i;

const ARUBA_WAN_SLA_EXCLUDE_RE =
  /\b(?:wan|uplink|ipsec|vpn|sdwan|tunnel|ike|latency_ms|loss_pct|jitter_ms|tloc)\b/i;

const ARUBA_RF_INCLUDE_RE =
  /\b(?:rssi|snr|ssid|wlan|dot11|802\.11|airtime|co-channel|rogue|dfs|radar|roam|4-way|ap_down|ap_disjoin|ap_assoc|arm|wifi|interference|sticky|channel)\b/i;

export const DEFAULT_SNR_WARN_DB = 20;

export const WIRELESS_RF_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "category",
  "severity_id",
  "mnemonics",
  "dn",
  "descr",
  "syslog_msg",
  "interface",
  "neighbor_ip",
  "vrf",
  "device",
  "ap",
  "ap_name",
  "wlc",
  "ssid",
  "radio",
  "band",
  "channel",
  "rssi",
  "snr",
  "client_count",
  "packet_loss",
  "retry_pct",
  "airtime",
  "rogue",
  "interference",
  "status",
  "serial",
  "mac",
] as const;

export function resolveWirelessRfThresholds(
  profile?: BaseProtocolProfile,
): ResolvedWirelessRfThresholds {
  const extra = profile?.extra as WirelessRfExtraConfig | undefined;
  const sourceKind: WirelessRfSourceKind =
    extra?.sourceKind === "meraki_wireless" ||
    extra?.sourceKind === "dnac_client" ||
    extra?.sourceKind === "wlc_syslog" ||
    extra?.sourceKind === "aruba_rf" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_WIRELESS_RF_THRESHOLDS.sourceKind;

  const parseIntRange = (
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
    ...(typeof extra?.sourcetype === "string" && extra.sourcetype.trim()
      ? { sourcetype: extra.sourcetype.trim() }
      : {}),
    rssiWarnDbm: parseIntRange(
      extra?.rssiWarnDbm,
      DEFAULT_WIRELESS_RF_THRESHOLDS.rssiWarnDbm,
      -110,
      -20,
    ),
    lossWarnPct: parseIntRange(
      extra?.lossWarnPct,
      DEFAULT_WIRELESS_RF_THRESHOLDS.lossWarnPct,
      1,
      100,
    ),
    retryWarnPct: parseIntRange(
      extra?.retryWarnPct,
      DEFAULT_WIRELESS_RF_THRESHOLDS.retryWarnPct,
      1,
      100,
    ),
  };
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeWirelessRfRowId(
  sourceKind: WirelessRfConcreteKind,
  wlcOrSite: string,
  apName: string,
  issueCategory: string,
  indexName?: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const parts = [
    sourceKind,
    ...(indexName ? [cleanPart(indexName)] : []),
    cleanPart(wlcOrSite),
    cleanPart(apName),
    cleanPart(issueCategory),
  ];
  const sanitized = parts.join("__");
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `rf_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

function buildDeviceAndIfacePredicates(
  filter: ProtocolFilter | undefined,
  deviceFields: readonly string[],
  ifaceFields: readonly string[],
): string[] {
  const out: string[] = [];
  if (filter?.device) {
    const dev = literal(filter.device, 128);
    if (deviceFields.length) {
      out.push(`(${deviceFields.map((f) => `${f}="${dev}"`).join(" OR ")})`);
    }
  }
  if (filter?.iface) {
    const iface = literal(filter.iface, 128);
    if (ifaceFields.length) {
      out.push(`(${ifaceFields.map((f) => `${f}="${iface}"`).join(" OR ")})`);
    }
  }
  return out;
}

/**
 * Meraki Wireless TA (3.5.0) search — strictly isolated to Meraki wireless &
 * WLC sourcetypes (`KV_MODE=JSON`), mapping nested JSON keys onto allowlisted
 * `wireless_rf` fields.
 */
export function buildWirelessRfMerakiSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(${MERAKI_WIRELESS_SOURCETYPES.map((s) => `sourcetype="${s}"`).join(" OR ")})`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      [
        "serial",
        "name",
        "device.name",
        "device.serial",
        "network.name",
        "host",
      ],
      ["ssid", "channels{}", "channel", "band", "radio", "interfaces{}.name"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "wireless_rf",
    WIRELESS_RF_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval serial=coalesce(serial, 'device.serial', mvindex('bssids{}.detectedBy{}.device', 0)), ` +
    `wlc=coalesce(wlc, 'controller.serial', mvindex('controllers{}.serial', 0), 'network.name', if(match(sourcetype, "^meraki:wirelesscontroller"), coalesce(name, serial, host), null())), ` +
    `ap_name=coalesce(ap_name, name, 'device.name', serial, host), ` +
    `ap=coalesce(ap, ap_name, serial, host), ` +
    `device=coalesce(device, ap_name, serial, host), ` +
    `channel=coalesce(channel, mvindex('channels{}', 0), mvindex(channels, 0)), ` +
    `mac=coalesce(mac, bssid, mvindex('bssids{}.bssid', 0)), ` +
    `rssi=if(sourcetype=="meraki:airmarshal", null(), rssi), ` +
    `packet_loss=coalesce(packet_loss, if(isnotnull('downstream.total') AND isnotnull('upstream.total') AND ('downstream.total'+'upstream.total')>0 AND (isnotnull('downstream.lost') OR isnotnull('upstream.lost')), round(((coalesce('downstream.lost', 0)+coalesce('upstream.lost', 0))/('downstream.total'+'upstream.total'))*100, 2), if(isnotnull('downstream.lossPercentage') AND isnotnull('upstream.lossPercentage'), max('downstream.lossPercentage', 'upstream.lossPercentage'), coalesce('downstream.lossPercentage', 'upstream.lossPercentage', if(isnotnull('downstream.total') AND 'downstream.total'>0 AND isnotnull('downstream.lost'), round(('downstream.lost'/'downstream.total')*100, 2), if(isnotnull('upstream.total') AND 'upstream.total'>0 AND isnotnull('upstream.lost'), round(('upstream.lost'/'upstream.total')*100, 2), null())))))), ` +
    `rogue=coalesce(rogue, if(sourcetype=="meraki:airmarshal", if(mvcount('bssids{}.wiredMacs{}')>0 OR mvcount(wiredMacs)>0 OR mvcount('wiredMacs{}')>0, "wired_lan_rogue", "advisory"), null())), ` +
    `interface=coalesce(interface, mvindex('interfaces{}.name', 0)), ` +
    `status=coalesce(status, mvindex('changes{}.status', 0), if(sourcetype=="meraki:airmarshal", if(mvindex('bssids{}.contained', 0)=="true" OR contained=="true", "contained", if(mvcount('bssids{}.wiredMacs{}')>0 OR mvcount(wiredMacs)>0 OR mvcount('wiredMacs{}')>0, "wired_rogue", "advisory")), null())), ` +
    `descr=coalesce(descr, if(sourcetype=="meraki:wirelessdevicespacketlossbydevice" AND (isnotnull('downstream.lossPercentage') OR isnotnull('upstream.lossPercentage')), "downstream_loss=".coalesce(tostring('downstream.lossPercentage'), "n/a")."% upstream_loss=".coalesce(tostring('upstream.lossPercentage'), "n/a")."%", if(sourcetype=="meraki:airmarshal", "airmarshal ssid=".coalesce(ssid, "hidden")." bssid=".coalesce(mac, "unknown").if(isnotnull('bssids{}.detectedBy{}.rssi'), " detector_rssi=".tostring(mvindex('bssids{}.detectedBy{}.rssi', 0))."dBm", ""), null()))) ` +
    tableClause
  );
}

/**
 * Catalyst Center TA (4.0.60) wireless search — strictly isolated to
 * `cisco:dnac:clienthealth` (non-wired) and `cisco:dnac:ap:position`.
 */
export function buildWirelessRfDnacSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `(sourcetype="cisco:dnac:ap:position" OR (sourcetype="cisco:dnac:clienthealth" clientType!="WIRED"))`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      [
        "ap_name",
        "siteId",
        "site_hierarchy",
        "floor_name",
        "cisco_catalyst_host",
        "host",
      ],
      ["radios{}.bands{}", "radios{}.channel", "radios{}.slotId", "clientType"],
    ),
  ];
  const tableClause = buildAllowedFieldsClause(
    "wireless_rf",
    WIRELESS_RF_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval wlc=coalesce(wlc, cisco_catalyst_host, host), ` +
    `ap_name=coalesce(ap_name, site_hierarchy, floor_name, siteId, host), ` +
    `ap=coalesce(ap, ap_name, ap_id, siteId, host), ` +
    `device=coalesce(device, ap_name, siteId, cisco_catalyst_host, host), ` +
    `mac=coalesce(mac, ap_mac_address), ` +
    `radio=coalesce(radio, mvindex('radios{}.slotId', 0), clientType), ` +
    `band=coalesce(band, mvindex('radios{}.bands{}', 0), mvindex('radios{}.frequency', 0)), ` +
    `channel=coalesce(channel, mvindex('radios{}.channel', 0), mvindex('radios{}.channelNumber', 0)), ` +
    `client_count=coalesce(client_count, clientCount, clientUniqueCount), ` +
    `status=coalesce(status, if(sourcetype=="cisco:dnac:clienthealth", scoreType, position_type)), ` +
    `descr=coalesce(descr, if(sourcetype=="cisco:dnac:clienthealth", "clientType=".coalesce(clientType, "WIRELESS")." scoreType=".coalesce(scoreType, "ALL")." scoreValue=".coalesce(tostring(scoreValue), "n/a"), "ap_model=".coalesce(ap_model, "unknown")." floor=".coalesce(floor_name, site_hierarchy, "unknown"))) ` +
    tableClause
  );
}

/**
 * Catalyst 9800 WLC via SC4S `cisco:ios` — delegates to `buildSyslogStateSearch`
 * with explicit operational wireless categories only (`CAPWAP`, `DOT11`, `RRM`,
 * `DFS`, `CLEANAIR`, `EWLC`, `WLC`, `WNCD`), excluding AAA/auth/login and
 * config-change mnemonics.
 */
export function buildWirelessRfWlcSyslogSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  if (!options.sourcetype || options.sourcetype === "cisco:ios") {
    return buildSyslogStateSearch({
      index: options.index,
      device: options.filter?.device,
      sourcetypes: ["cisco:ios"],
      categories: WLC_OPERATIONAL_CATEGORIES,
      maxRows: options.maxRows,
    });
  }
  const index = literal(options.index, 80);
  const st = literal(options.sourcetype, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const hostClause = options.filter?.device
    ? ` host="${literal(options.filter.device, 128)}"`
    : "";
  const excludedMnemonics = CONFIG_CHANGE_MNEMONICS.map((m) => `"${m}"`).join(
    ", ",
  );
  const excludedCategories = EXCLUDED_AUTH_CATEGORIES.map((c) => `"${c}"`).join(
    ", ",
  );
  const allowedCats = WLC_OPERATIONAL_CATEGORIES.map((c) => `"${c}"`).join(
    ", ",
  );
  const tableClause = buildAllowedFieldsClause("wireless_rf", [
    "_time",
    "host",
    "sourcetype",
    "category",
    "severity_id",
    "mnemonics",
    "dn",
    "descr",
    "syslog_msg",
    "interface",
    "neighbor_ip",
    "vrf",
  ]);
  return (
    `search index=${index} sourcetype="${st}"${hostClause} ` +
    `| rex "%(?<sc4s_cat>[A-Za-z0-9_]+)(?:-[A-Za-z0-9_]+)?-(?<sc4s_sev>[0-7])-(?<sc4s_mnem>[A-Za-z0-9_]+):\\s*(?<sc4s_msg>.+)" ` +
    `| eval category=coalesce(category, facility, sc4s_cat), severity_id=coalesce(severity_id, severity, sc4s_sev), mnemonics=coalesce(mnemonics, mnemonic, code, sc4s_mnem), syslog_msg=coalesce(syslog_msg, descr, sc4s_msg) ` +
    `| where isnotnull(mnemonics) AND NOT in(upper(mnemonics), ${excludedMnemonics}) AND (isnull(category) OR NOT in(upper(category), ${excludedCategories})) AND in(upper(category), ${allowedCats}) ` +
    `| head ${headLimit} ` +
    tableClause
  );
}

/**
 * HPE Aruba Networks Add-on (Splunkbase 4668) opt-in Wi-Fi RF path — UNQUALIFIED.
 * Strictly isolated from `wan_tunnels` `aruba_wan`: requires Wi-Fi RF signals
 * and excludes WAN/uplink/VPN tunnel SLA events and AAA/auth logs.
 */
export function buildWirelessRfArubaSearch(options: {
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause = options.sourcetype
    ? `sourcetype="${literal(options.sourcetype, 80)}"`
    : `sourcetype="aruba:syslog"`;
  const predicates: string[] = [
    `index=${index}`,
    stClause,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      ["ap_name", "ap", "wlc", "device", "host"],
      ["ssid", "radio", "band", "channel", "interface"],
    ),
  ];
  const excludedCategories = EXCLUDED_AUTH_CATEGORIES.map((c) => `"${c}"`).join(
    ", ",
  );
  const rfMatch =
    `(isnotnull(ap) OR isnotnull(ap_name) OR isnotnull(ssid) OR isnotnull(rssi) OR isnotnull(snr) OR ` +
    `isnotnull(channel) OR isnotnull(radio) OR isnotnull(rogue) OR isnotnull(interference) OR ` +
    `match(lower(coalesce(category, mnemonics, syslog_msg, descr, "")), "(?:rssi|snr|ssid|wlan|dot11|802\\\\.11|airtime|co-channel|rogue|dfs|radar|roam|4-way|ap_down|ap_disjoin|ap_assoc|arm|wifi|sticky)"))`;
  const noWanSla = `NOT match(lower(coalesce(category, mnemonics, syslog_msg, descr, "")), "(?:wan|uplink|ipsec|vpn|sdwan|tunnel|ike|latency_ms|loss_pct|jitter_ms|tloc)")`;
  const tableClause = buildAllowedFieldsClause(
    "wireless_rf",
    WIRELESS_RF_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| where ${rfMatch} AND ${noWanSla} AND (isnull(category) OR NOT in(upper(category), ${excludedCategories})) ` +
    `| head ${headLimit} ` +
    `| eval wlc=coalesce(wlc, host), ` +
    `ap_name=coalesce(ap_name, ap, device, host), ` +
    `ap=coalesce(ap, ap_name, device, host), ` +
    `device=coalesce(device, ap_name, host) ` +
    tableClause
  );
}

export function buildSearchForKind(options: {
  kind: WirelessRfConcreteKind;
  index: string;
  sourcetype?: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  switch (options.kind) {
    case "meraki_wireless":
      return buildWirelessRfMerakiSearch(options);
    case "dnac_client":
      return buildWirelessRfDnacSearch(options);
    case "wlc_syslog":
      return buildWirelessRfWlcSyslogSearch(options);
    case "aruba_rf":
      return buildWirelessRfArubaSearch(options);
  }
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` link for raw
 * wireless RF events, strictly scoped to the selected row's sourceKind domain.
 */
export function buildWirelessRfRawEventsUrl(options: {
  index: string;
  sourceKind: WirelessRfConcreteKind;
  sourcetypes: readonly string[];
  apName: string;
  wlc?: string;
  serial?: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const ap = literal(options.apName, 128);
  const sts = options.sourcetypes.filter(Boolean);

  let stFilter: string;
  if (sts.length) {
    stFilter = `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")}) `;
  } else if (options.sourceKind === "meraki_wireless") {
    stFilter = `(${MERAKI_WIRELESS_SOURCETYPES.map((s) => `sourcetype="${s}"`).join(" OR ")}) `;
  } else if (options.sourceKind === "dnac_client") {
    stFilter = `(sourcetype="cisco:dnac:clienthealth" OR sourcetype="cisco:dnac:ap:position") `;
  } else if (options.sourceKind === "wlc_syslog") {
    stFilter = `sourcetype="cisco:ios" `;
  } else {
    stFilter = `sourcetype="aruba:syslog" `;
  }

  let devFilter: string;
  if (options.sourceKind === "meraki_wireless") {
    const ser = options.serial ? literal(options.serial, 128) : ap;
    devFilter = `(serial="${ser}" OR name="${ap}" OR host="${ap}")`;
  } else if (options.sourceKind === "dnac_client") {
    devFilter = `(ap_name="${ap}" OR siteId="${ap}" OR site_hierarchy="${ap}" OR host="${ap}")`;
  } else if (options.sourceKind === "wlc_syslog") {
    const wlcHost = options.wlc ? literal(options.wlc, 128) : ap;
    devFilter = `(host="${wlcHost}" OR dn="${ap}")`;
  } else {
    devFilter = `(ap_name="${ap}" OR ap="${ap}" OR host="${ap}")`;
  }

  const q = `search index=${index} ${stFilter}${devFilter}`;
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedWirelessRfEvent {
  sourceKind: WirelessRfConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  sourcetype: string;
  timestamp: number;
  wlc: string;
  apName: string;
  serial?: string;
  mac?: string;
  neighborIp?: string;
  ssid?: string;
  radio?: string;
  band?: string;
  channel?: string;
  rssiDbm?: number;
  snrDb?: number;
  packetLossPct?: number;
  retryPct?: number;
  airtimePct?: number;
  clientCount?: number;
  poorClientCount?: number;
  apDownObserved: boolean;
  apIsDown: boolean;
  rogueObserved: boolean;
  rogueDetected: boolean;
  dfsRadar: boolean;
  roamingFailure: boolean;
  interferenceFlag: boolean;
  stickyFlag: boolean;
  hasRfTelemetry: boolean;
  flagged: boolean;
  issueCategory: WirelessRfIssueCategory;
  issueLabel: string;
  rfSeverityScore: number;
  nativeDetails: string[];
}

export interface WirelessRfRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: WirelessRfConcreteKind;
  sourceLabel: string;
  unqualified: boolean;
  wlc: string;
  apName: string;
  serial?: string;
  mac?: string;
  neighborIp?: string;
  ssid?: string;
  bandChannel?: string;
  issueCategory: WirelessRfIssueCategory;
  issueLabel: string;
  rssiDbm?: number;
  snrDb?: number;
  packetLossPct?: number;
  retryPct?: number;
  airtimePct?: number;
  clientCount?: number;
  apIsDown: boolean;
  rogueDetected: boolean;
  hasRfTelemetry: boolean;
  rfSeverityScore: number;
  eventCount: number;
  sourcetypes: string[];
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface WirelessRfInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: WirelessRfRow[];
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

function asFirstString(value: unknown): string {
  if (Array.isArray(value)) {
    for (const item of value) {
      const s = asString(item);
      if (s) return s;
    }
    return "";
  }
  return asString(value);
}

function asFiniteNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim()) {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

function asNonNegNumber(value: unknown): number | undefined {
  const n = asFiniteNumber(value);
  return n !== undefined ? Math.max(0, n) : undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) {
    return num > 1_000_000_000_000 ? Math.floor(num / 1000) : Math.floor(num);
  }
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

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function detectSourceKind(
  row: ProtocolRow,
  hint?: WirelessRfConcreteKind,
): WirelessRfConcreteKind {
  const st = asString(row.sourcetype).toLowerCase();
  if (st.startsWith("meraki:")) return "meraki_wireless";
  if (st.startsWith("cisco:dnac:") || st.startsWith("cisco:catalyst:")) {
    return "dnac_client";
  }
  if (st === "cisco:ios") return "wlc_syslog";
  if (st.startsWith("aruba:")) return "aruba_rf";
  if (hint) return hint;
  if (
    row.downstream !== undefined ||
    row.upstream !== undefined ||
    row.bssids !== undefined
  ) {
    return "meraki_wireless";
  }
  if (
    row.scoreType !== undefined ||
    row.siteId !== undefined ||
    row.ap_mac_address !== undefined
  ) {
    return "dnac_client";
  }
  if (row.mnemonics !== undefined || row.syslog_msg !== undefined) {
    return "wlc_syslog";
  }
  return "meraki_wireless";
}

function isIpLiteral(value: string): boolean {
  return /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]*)$/.test(
    value,
  );
}

function formatBandChannel(
  band?: string,
  channel?: string,
): string | undefined {
  if (band && channel) return `${band} · Ch ${channel}`;
  if (channel) return `Ch ${channel}`;
  if (band) return band;
  return undefined;
}

/**
 * Normalizes one Meraki Wireless, Catalyst Center (DNAC), Catalyst 9800 WLC
 * syslog, or opt-in Aruba RF event into strict allowlisted wireless RF state
 * without fabricating 0 for missing RSSI, SNR, loss, or retry counters.
 */
export function normalizeWirelessRfRow(
  row: ProtocolRow,
  hintKind?: WirelessRfConcreteKind,
  thresholds: ResolvedWirelessRfThresholds = DEFAULT_WIRELESS_RF_THRESHOLDS,
): NormalizedWirelessRfEvent | undefined {
  const kind = detectSourceKind(row, hintKind);
  const sourcetype = asString(row.sourcetype) || kind;
  const host = asString(row.host);
  const neighborRaw = asString(row.neighbor_ip);
  const neighborIp =
    neighborRaw && isIpLiteral(neighborRaw) ? neighborRaw : undefined;

  if (kind === "meraki_wireless") {
    const timestamp =
      asEpochSeconds(row._time) ?? asEpochSeconds(row.lastSeen) ?? 0;
    const network = asObject(row.network);
    const deviceObj = asObject(row.device);
    const controllerObj = asObject(row.controller);
    const downstream = asObject(row.downstream);
    const upstream = asObject(row.upstream);
    const bssids = asArray(row.bssids);
    const firstBssid = asObject(bssids[0]);
    const detectedBy = asArray(firstBssid?.detectedBy);
    const firstDetector = asObject(detectedBy[0]);
    const changes = asArray(row.changes);
    const firstChange = asObject(changes[0]);
    const interfaces = asArray(row.interfaces);
    const firstIface = asObject(interfaces[0]);
    const intervals = asArray(row.intervals);
    const firstInterval = asObject(intervals[0]);
    const overallUsage = asObject(asObject(firstInterval?.overall)?.usage);

    const serial =
      asString(row.serial) ||
      asString(deviceObj?.serial) ||
      asString(firstDetector?.device) ||
      undefined;
    const wlc =
      asString(row.wlc) ||
      asString(controllerObj?.serial) ||
      asString(network?.name) ||
      (sourcetype.startsWith("meraki:wirelesscontroller")
        ? asString(row.name) || serial || host
        : "") ||
      "meraki-org";
    const apName =
      asString(row.ap_name) ||
      asString(row.ap) ||
      asString(row.name) ||
      asString(deviceObj?.name) ||
      serial ||
      host ||
      "unknown";
    const mac =
      asString(row.mac) ||
      asString(row.bssid) ||
      asString(firstBssid?.bssid) ||
      undefined;
    const ssid = asString(row.ssid) || undefined;
    const channel =
      asFirstString(row.channel ?? row.channels ?? row["channels{}"]) ||
      undefined;
    const band = asString(row.band) || undefined;
    const radio =
      asString(row.radio) ||
      asString(row.interface) ||
      asString(firstIface?.name) ||
      undefined;

    const isAirMarshal =
      sourcetype === "meraki:airmarshal" || Boolean(asString(row.rogue));

    // Meraki Air Marshal detectedBy[].rssi is the detector's view of a foreign SSID,
    // NOT AP signal health — never store it in rssiDbm.
    const rssiDbm = isAirMarshal ? undefined : asFiniteNumber(row.rssi);
    const detectorRssiDbm = isAirMarshal
      ? asFiniteNumber(firstDetector?.rssi)
      : undefined;
    const snrDb = asFiniteNumber(row.snr);

    const downLossPct = asNonNegNumber(
      downstream?.lossPercentage ?? row["downstream.lossPercentage"],
    );
    const upLossPct = asNonNegNumber(
      upstream?.lossPercentage ?? row["upstream.lossPercentage"],
    );
    const downTotal = asNonNegNumber(
      downstream?.total ?? row["downstream.total"],
    );
    const downLost = asNonNegNumber(downstream?.lost ?? row["downstream.lost"]);
    const upTotal = asNonNegNumber(upstream?.total ?? row["upstream.total"]);
    const upLost = asNonNegNumber(upstream?.lost ?? row["upstream.lost"]);

    let packetLossPct = asNonNegNumber(row.packet_loss);
    if (packetLossPct === undefined) {
      if (
        downTotal !== undefined &&
        upTotal !== undefined &&
        downTotal + upTotal > 0 &&
        (downLost !== undefined || upLost !== undefined)
      ) {
        packetLossPct = Number(
          (
            (((downLost ?? 0) + (upLost ?? 0)) / (downTotal + upTotal)) *
            100
          ).toFixed(2),
        );
      } else if (downLossPct !== undefined && upLossPct !== undefined) {
        packetLossPct = Math.max(downLossPct, upLossPct);
      } else if (downLossPct !== undefined || upLossPct !== undefined) {
        packetLossPct = downLossPct ?? upLossPct;
      } else if (
        downTotal !== undefined &&
        downTotal > 0 &&
        downLost !== undefined
      ) {
        packetLossPct = Number(((downLost / downTotal) * 100).toFixed(2));
      } else if (upTotal !== undefined && upTotal > 0 && upLost !== undefined) {
        packetLossPct = Number(((upLost / upTotal) * 100).toFixed(2));
      }
    }

    const retryPct = asNonNegNumber(row.retry_pct);
    const airtimePct = asNonNegNumber(row.airtime);
    const statusRaw =
      asString(row.status) || asString(firstChange?.status) || "";
    const statusLower = statusRaw.toLowerCase();

    const wiredMacsField = row.wiredMacs ?? row["wiredMacs{}"];
    const wiredMacsNested = row["bssids{}.wiredMacs{}"];
    const hasWiredMacs =
      bssids.some((b) => {
        const bObj = asObject(b);
        return Array.isArray(bObj?.wiredMacs) && bObj.wiredMacs.length > 0;
      }) ||
      (Array.isArray(wiredMacsField)
        ? wiredMacsField.length > 0
        : Boolean(asString(wiredMacsField))) ||
      (Array.isArray(wiredMacsNested)
        ? wiredMacsNested.length > 0
        : Boolean(asString(wiredMacsNested))) ||
      asString(row.rogue) === "wired_lan_rogue" ||
      statusLower === "wired_rogue";
    const contained =
      firstBssid?.contained === true ||
      asString(firstBssid?.contained).toLowerCase() === "true" ||
      statusLower === "contained";
    // Air Marshal lists every neighbouring foreign SSID; treat as rogue only when
    // seen on the wired LAN (wiredMacs non-empty). Without wiredMacs verification,
    // treat Air Marshal entries as advisory / not_covered rather than attention.
    const rogueObserved = isAirMarshal && hasWiredMacs;
    const rogueDetected = rogueObserved && !contained;

    const isAvailHistory =
      sourcetype === "meraki:wirelesscontrolleravailabilitieschangehistory";
    const isApControllerMap =
      sourcetype === "meraki:wirelessdeviceswirelesscontrollersbydevice";
    const apDownObserved = isAvailHistory;
    const apIsDown =
      isAvailHistory &&
      /\b(offline|down|dormant|disconnected|alerting)\b/i.test(statusLower);

    const hasHighLoss =
      packetLossPct !== undefined && packetLossPct >= thresholds.lossWarnPct;
    const hasPoorRssi =
      rssiDbm !== undefined && rssiDbm <= thresholds.rssiWarnDbm;
    const hasPoorSnr = snrDb !== undefined && snrDb < DEFAULT_SNR_WARN_DB;
    const hasHighRetry =
      retryPct !== undefined && retryPct >= thresholds.retryWarnPct;

    const hasRfTelemetry =
      packetLossPct !== undefined ||
      rssiDbm !== undefined ||
      snrDb !== undefined ||
      retryPct !== undefined ||
      airtimePct !== undefined ||
      rogueObserved ||
      isAvailHistory;

    const flagged =
      apIsDown ||
      hasHighLoss ||
      rogueDetected ||
      hasPoorRssi ||
      hasPoorSnr ||
      hasHighRetry;

    let issueCategory: WirelessRfIssueCategory = "RF Signal";
    let issueLabel = "Not covered";
    if (apIsDown) {
      issueCategory = "AP Health";
      issueLabel = `WLC ${statusRaw || "offline"}`;
    } else if (isAvailHistory) {
      issueCategory = "AP Health";
      issueLabel = `WLC ${statusRaw || "online"}`;
    } else if (rogueDetected || rogueObserved) {
      issueCategory = "Rogue AP";
      issueLabel = contained ? "Rogue contained" : "Rogue on wired LAN";
    } else if (isAirMarshal) {
      issueCategory = "Rogue AP";
      issueLabel = "Advisory (wired LAN unverified)";
    } else if (hasHighLoss) {
      issueCategory = "Packet Loss";
      issueLabel = "High packet loss";
    } else if (packetLossPct !== undefined) {
      issueCategory = "Packet Loss";
      issueLabel = "Packet loss OK";
    } else if (hasPoorRssi || hasPoorSnr || hasHighRetry) {
      issueCategory = "RF Signal";
      issueLabel = "Poor RF signal";
    } else if (isApControllerMap || !hasRfTelemetry) {
      issueCategory = "AP Health";
      issueLabel = "Not covered";
    }

    const rfSeverityScore =
      (apIsDown ? 1000 : 0) +
      (packetLossPct ?? 0) * 10 +
      (rogueDetected ? 120 : 0) +
      (snrDb !== undefined ? Math.max(0, (30 - snrDb) * 5) : 0) +
      (rssiDbm !== undefined ? Math.max(0, -rssiDbm - 50) : 0) +
      (retryPct ?? 0) * 2;

    const nativeDetails: string[] = [`sourcetype: ${sourcetype}`];
    if (serial) nativeDetails.push(`serial: ${serial}`);
    if (ssid) nativeDetails.push(`ssid: ${ssid}`);
    if (mac) nativeDetails.push(`bssid/mac: ${mac}`);
    if (channel) nativeDetails.push(`channel: ${channel}`);
    if (detectorRssiDbm !== undefined) {
      nativeDetails.push(`detector_rssi: ${detectorRssiDbm} dBm`);
    }
    if (statusRaw) nativeDetails.push(`status: ${statusRaw}`);
    if (downLossPct !== undefined) {
      nativeDetails.push(`downstream_loss: ${downLossPct}%`);
    }
    if (upLossPct !== undefined) {
      nativeDetails.push(`upstream_loss: ${upLossPct}%`);
    }
    if (overallUsage?.total !== undefined) {
      nativeDetails.push(`usage_bytes: ${asString(overallUsage.total)}`);
    }
    const descr = asString(row.descr);
    if (descr) nativeDetails.push(`descr: ${descr}`);

    return {
      sourceKind: "meraki_wireless",
      sourceLabel: SOURCE_KIND_LABELS.meraki_wireless,
      unqualified: false,
      sourcetype,
      timestamp,
      wlc,
      apName,
      ...(serial ? { serial } : {}),
      ...(mac ? { mac } : {}),
      ...(neighborIp ? { neighborIp } : {}),
      ...(ssid ? { ssid } : {}),
      ...(radio ? { radio } : {}),
      ...(band ? { band } : {}),
      ...(channel ? { channel } : {}),
      ...(rssiDbm !== undefined ? { rssiDbm } : {}),
      ...(snrDb !== undefined ? { snrDb } : {}),
      ...(packetLossPct !== undefined ? { packetLossPct } : {}),
      ...(retryPct !== undefined ? { retryPct } : {}),
      ...(airtimePct !== undefined ? { airtimePct } : {}),
      apDownObserved,
      apIsDown,
      rogueObserved,
      rogueDetected,
      dfsRadar: false,
      roamingFailure: false,
      interferenceFlag: false,
      stickyFlag: hasPoorRssi || hasPoorSnr || hasHighRetry,
      hasRfTelemetry,
      flagged,
      issueCategory,
      issueLabel,
      rfSeverityScore,
      nativeDetails,
    };
  }

  if (kind === "dnac_client") {
    const clientType = asString(row.clientType).toUpperCase();
    // Strictly exclude WIRED client-health rows from wireless_rf.
    if (sourcetype.includes("clienthealth") && clientType === "WIRED") {
      return undefined;
    }

    const timestamp =
      asEpochSeconds(row._time) ??
      asEpochSeconds(row.endtime) ??
      asEpochSeconds(row.collection_time) ??
      0;
    const wlc =
      asString(row.wlc) ||
      asString(row.cisco_catalyst_host) ||
      host ||
      "catalyst-center";
    const isClientHealth =
      sourcetype.includes("clienthealth") || row.scoreType !== undefined;

    if (isClientHealth) {
      const siteId =
        asString(row.siteId) ||
        asString(row.ap_name) ||
        asString(row.ap) ||
        host ||
        "unknown-site";
      const scoreType =
        asString(row.scoreType).toUpperCase() ||
        asString(row.status).toUpperCase();
      const scoreValue = asFiniteNumber(row.scoreValue);
      const clientCount = asNonNegNumber(
        row.client_count ?? row.clientCount ?? row.clientUniqueCount,
      );
      const isPoorScore =
        scoreType === "POOR" && (clientCount === undefined || clientCount > 0);
      const poorClientCount = isPoorScore ? (clientCount ?? 1) : undefined;
      const descr = asString(row.descr);

      const nativeDetails: string[] = [
        `sourcetype: ${sourcetype}`,
        `siteId: ${siteId}`,
      ];
      if (clientType) nativeDetails.push(`clientType: ${clientType}`);
      if (scoreType) nativeDetails.push(`scoreType: ${scoreType}`);
      if (scoreValue !== undefined) {
        nativeDetails.push(`scoreValue: ${scoreValue}`);
      }
      if (clientCount !== undefined) {
        nativeDetails.push(`clientCount: ${clientCount}`);
      }
      if (descr) nativeDetails.push(`descr: ${descr}`);

      return {
        sourceKind: "dnac_client",
        sourceLabel: SOURCE_KIND_LABELS.dnac_client,
        unqualified: false,
        sourcetype,
        timestamp,
        wlc,
        apName: siteId,
        ...(neighborIp ? { neighborIp } : {}),
        ...(clientType ? { radio: clientType } : {}),
        ...(clientCount !== undefined ? { clientCount } : {}),
        ...(poorClientCount !== undefined ? { poorClientCount } : {}),
        apDownObserved: false,
        apIsDown: false,
        rogueObserved: false,
        rogueDetected: false,
        dfsRadar: false,
        roamingFailure: false,
        interferenceFlag: false,
        stickyFlag: isPoorScore,
        hasRfTelemetry: true,
        flagged: isPoorScore,
        issueCategory: "RF Signal",
        issueLabel: isPoorScore
          ? `Poor client health (${clientCount ?? 1})`
          : `Client health ${scoreType || "OK"}`,
        rfSeverityScore: isPoorScore ? 150 + (clientCount ?? 1) * 5 : 0,
        nativeDetails,
      };
    }

    // cisco:dnac:ap:position
    const radios = asArray(row.radios);
    const firstRadio = asObject(radios[0]);
    const apName =
      asString(row.ap_name) ||
      asString(row.ap) ||
      asString(row.site_hierarchy) ||
      asString(row.floor_name) ||
      host ||
      "unknown";
    const mac = asString(row.mac) || asString(row.ap_mac_address) || undefined;
    const band =
      asFirstString(row.band ?? firstRadio?.bands ?? firstRadio?.frequency) ||
      undefined;
    const channel =
      asString(
        row.channel ?? firstRadio?.channel ?? firstRadio?.channelNumber,
      ) || undefined;
    const radio = asString(row.radio ?? firstRadio?.slotId) || undefined;
    const positionType =
      asString(row.status) || asString(row.position_type) || "deployed";
    const apModel = asString(row.ap_model);
    const floorName = asString(row.floor_name) || asString(row.site_hierarchy);

    const nativeDetails: string[] = [`sourcetype: ${sourcetype}`];
    if (apModel) nativeDetails.push(`ap_model: ${apModel}`);
    if (floorName) nativeDetails.push(`floor: ${floorName}`);
    if (mac) nativeDetails.push(`ap_mac_address: ${mac}`);
    if (positionType) nativeDetails.push(`position_type: ${positionType}`);
    const descr = asString(row.descr);
    if (descr) nativeDetails.push(`descr: ${descr}`);

    // AP floor-position snapshot has no live RF SNR/RSSI/loss counters -> not_covered
    return {
      sourceKind: "dnac_client",
      sourceLabel: SOURCE_KIND_LABELS.dnac_client,
      unqualified: false,
      sourcetype,
      timestamp,
      wlc,
      apName,
      ...(mac ? { mac } : {}),
      ...(neighborIp ? { neighborIp } : {}),
      ...(radio ? { radio } : {}),
      ...(band ? { band } : {}),
      ...(channel ? { channel } : {}),
      apDownObserved: false,
      apIsDown: false,
      rogueObserved: false,
      rogueDetected: false,
      dfsRadar: false,
      roamingFailure: false,
      interferenceFlag: false,
      stickyFlag: false,
      hasRfTelemetry: false,
      flagged: false,
      issueCategory: "AP Health",
      issueLabel: "Not covered",
      rfSeverityScore: 0,
      nativeDetails,
    };
  }

  if (kind === "wlc_syslog") {
    const rawCat = asString(row.category || row.facility).toUpperCase();
    const rawMnem = asString(row.mnemonics || row.mnemonic).toUpperCase();
    const rawMsg = asString(row.syslog_msg || row.descr);
    if (
      (rawCat && !WLC_OPERATIONAL_CATEGORY_SET.has(rawCat)) ||
      WLC_AAA_AUTH_EXCLUDE_RE.test(rawCat) ||
      WLC_AAA_AUTH_EXCLUDE_RE.test(rawMnem)
    ) {
      return undefined;
    }
    const base = normalizeSyslogRow(row, 0);
    if (!base) return undefined;
    if (!WLC_OPERATIONAL_CATEGORY_SET.has(base.category)) {
      return undefined;
    }
    if (
      WLC_AAA_AUTH_EXCLUDE_RE.test(base.category) ||
      WLC_AAA_AUTH_EXCLUDE_RE.test(base.mnemonic)
    ) {
      return undefined;
    }

    const upperCategory = base.category.toUpperCase();
    const upperMnemonic = base.mnemonic.toUpperCase();
    const upperSummary = base.summary.toUpperCase();
    const combined = `${upperCategory} ${upperMnemonic} ${upperSummary}`;
    const apName =
      asString(row.ap_name) ||
      asString(row.ap) ||
      asString(row.dn) ||
      base.interface ||
      base.host;
    const wlc = asString(row.wlc) || base.host;

    const isApCapwapCategory =
      /^(?:CAPWAP|CAPWAPAC_SMGR_TRACE_MESSAGE|LWAPP|EWLC|EWLC_INFRA|WLC|WNCD)$/.test(
        upperCategory,
      );
    const apDownEvent =
      /\b(?:AP_DISJOIN|AP_DOWN|CAPWAP_DOWN|DTLS_DOWN|LWAPP_DISJOIN|LWAPP_DOWN|CAPWAP_AP_DISJOIN|AP_HEARTBEAT_TIMEOUT)\b/.test(
        upperMnemonic,
      ) ||
      (isApCapwapCategory &&
        (/\bHEARTBEAT_TIMEOUT\b/.test(upperMnemonic) ||
          /\bAP\b[^.\n]{0,40}\b(?:DISJOIN(?:ED)?|WENT\s+DOWN|DISCONNECTED)\b/.test(
            upperSummary,
          )));
    const apJoinEvent =
      /\b(?:AP_JOIN|AP_JOINED|AP_UP|CAPWAP_UP|LWAPP_JOIN)\b/.test(
        upperMnemonic,
      ) ||
      (isApCapwapCategory &&
        /\bAP\b[^.\n]{0,40}\b(?:JOIN(?:ED)?|REJOINED|CAME\s+UP)\b/.test(
          upperSummary,
        ));
    const apDownObserved = apDownEvent || apJoinEvent;
    const apIsDown = apDownEvent;

    const dfsRadar =
      /\b(?:DFS|RADAR|DFS_RADAR_DETECTED|DFS_SWITCH|RADAR_DETECTED)\b/.test(
        upperMnemonic,
      ) || /\b(?:DFS|RADAR)\b/.test(upperSummary);
    const isChannelChange = /\bCHANNEL_CHANGE\b/.test(upperMnemonic);

    const hasSuccessWord =
      /\b(?:SUCCEED|SUCCEEDED|SUCCESS|COMPLETE|COMPLETED|CACHED)\b/.test(
        combined,
      );
    const hasFailureWord =
      /\b(?:FAIL|FAILED|FAILURE|TIMEOUT|TIMED_OUT|REJECT|REJECTED|ABORT|DENIED|ERROR|INVALID)\b/.test(
        combined,
      );
    const roamingFailure =
      /\b(?:ROAM_4WAY_FAIL|ROAM_FAIL|FT_ROAM_FAIL|HANDSHAKE_FAIL|HANDSHAKE_TIMEOUT|EAPOL_FAIL|KEY_EXCHANGE_FAIL|PMKSA_FAIL|DOT11_ROAM_FAIL)\b/.test(
        upperMnemonic,
      ) ||
      (/\b(?:ROAM|802\.?11R|FT_|4-WAY|4WAY|HANDSHAKE|EAPOL|PMKSA)\b/.test(
        combined,
      ) &&
        hasFailureWord &&
        !hasSuccessWord);
    const interferenceFlag =
      /\b(CO_CHANNEL|CO-CHANNEL|INTERFERENCE|CLEANAIR|HIGH_UTIL|UTILIZATION|NOISE|AIRTIME)\b/.test(
        combined,
      );
    const rogueDetected = /\bROGUE\b/.test(combined);
    const stickyFlag = /\b(STICKY|LOW_RSSI|LOW_SNR|POOR_SNR|RETRY)\b/.test(
      combined,
    );

    const rssiDbm = asFiniteNumber(row.rssi);
    const snrDb = asFiniteNumber(row.snr);
    const packetLossPct = asNonNegNumber(row.packet_loss);
    const retryPct = asNonNegNumber(row.retry_pct);
    const airtimePct = asNonNegNumber(row.airtime);

    let channel = asString(row.channel) || undefined;
    if (!channel) {
      const chMatch = /\bchannel\s+(\d{1,3})\b/i.exec(base.summary || rawMsg);
      if (chMatch) channel = chMatch[1];
    }
    let band = asString(row.band) || undefined;
    if (!band) {
      const bandMatch = /\b(2\.4\s*GHz|5\s*GHz|6\s*GHz)\b/i.exec(
        base.summary || rawMsg,
      );
      if (bandMatch) band = bandMatch[1].replace(/\s+/g, "");
    }

    let issueCategory: WirelessRfIssueCategory = "AP Health";
    let issueLabel = base.mnemonic;
    if (apIsDown) {
      issueCategory = "AP Health";
      issueLabel = "AP disconnect";
    } else if (apJoinEvent) {
      issueCategory = "AP Health";
      issueLabel = "AP joined";
    } else if (dfsRadar) {
      issueCategory = "DFS / RRM";
      issueLabel = "DFS radar switch";
    } else if (isChannelChange) {
      issueCategory = "DFS / RRM";
      issueLabel = "RRM channel change";
    } else if (roamingFailure) {
      issueCategory = "Roaming";
      issueLabel = "802.11r / 4-way fail";
    } else if (interferenceFlag) {
      issueCategory = "Interference";
      issueLabel = "Co-channel / util";
    } else if (rogueDetected) {
      issueCategory = "Rogue AP";
      issueLabel = "Rogue AP";
    } else if (stickyFlag) {
      issueCategory = "RF Signal";
      issueLabel = "Sticky / poor RF";
    }

    const flagged =
      apIsDown ||
      dfsRadar ||
      roamingFailure ||
      interferenceFlag ||
      rogueDetected ||
      stickyFlag ||
      base.severity <= 4;

    const rfSeverityScore =
      (apIsDown ? 1000 : 0) +
      (roamingFailure ? 200 : 0) +
      (dfsRadar ? 180 : 0) +
      (rogueDetected ? 150 : 0) +
      (interferenceFlag ? 120 : 0) +
      (stickyFlag ? 100 : 0) +
      (7 - base.severity) * 10;

    const nativeDetails: string[] = [
      `sourcetype: ${sourcetype}`,
      `category: ${base.category}`,
      `mnemonic: ${base.mnemonic} (sev ${base.severity})`,
    ];
    if (base.interface) nativeDetails.push(`interface: ${base.interface}`);
    if (base.neighborIp) nativeDetails.push(`neighbor_ip: ${base.neighborIp}`);
    if (base.summary) nativeDetails.push(`syslog: ${base.summary}`);

    return {
      sourceKind: "wlc_syslog",
      sourceLabel: SOURCE_KIND_LABELS.wlc_syslog,
      unqualified: false,
      sourcetype,
      timestamp: base.timestamp,
      wlc,
      apName,
      ...(base.neighborIp ? { neighborIp: base.neighborIp } : {}),
      ...(base.interface ? { radio: base.interface } : {}),
      ...(band ? { band } : {}),
      ...(channel ? { channel } : {}),
      ...(rssiDbm !== undefined ? { rssiDbm } : {}),
      ...(snrDb !== undefined ? { snrDb } : {}),
      ...(packetLossPct !== undefined ? { packetLossPct } : {}),
      ...(retryPct !== undefined ? { retryPct } : {}),
      ...(airtimePct !== undefined ? { airtimePct } : {}),
      apDownObserved,
      apIsDown,
      rogueObserved: rogueDetected,
      rogueDetected,
      dfsRadar,
      roamingFailure,
      interferenceFlag,
      stickyFlag,
      hasRfTelemetry: true,
      flagged,
      issueCategory,
      issueLabel,
      rfSeverityScore,
      nativeDetails,
    };
  }

  // HPE Aruba (4668) — UNQUALIFIED RF-only path, isolated from WAN tunnel SLA
  if (
    row.tunnel_name !== undefined ||
    row.tunnel !== undefined ||
    row.uplink !== undefined ||
    row.latency_ms !== undefined ||
    row.jitter_ms !== undefined ||
    row.loss_pct !== undefined
  ) {
    return undefined;
  }

  const textHay = [
    asString(row.category),
    asString(row.mnemonics),
    asString(row.syslog_msg),
    asString(row.descr),
  ]
    .filter(Boolean)
    .join(" ");

  if (
    WLC_AAA_AUTH_EXCLUDE_RE.test(asString(row.category)) ||
    WLC_AAA_AUTH_EXCLUDE_RE.test(asString(row.mnemonics))
  ) {
    return undefined;
  }

  const hasRfField =
    row.ap !== undefined ||
    row.ap_name !== undefined ||
    row.ssid !== undefined ||
    row.rssi !== undefined ||
    row.snr !== undefined ||
    row.channel !== undefined ||
    row.radio !== undefined ||
    row.rogue !== undefined ||
    row.interference !== undefined;

  if (ARUBA_WAN_SLA_EXCLUDE_RE.test(textHay) && !hasRfField) {
    return undefined;
  }
  if (!hasRfField && !ARUBA_RF_INCLUDE_RE.test(textHay)) {
    return undefined;
  }

  const timestamp = asEpochSeconds(row._time) ?? 0;
  const wlc = asString(row.wlc) || host || "aruba-wlc";
  const apName =
    asString(row.ap_name) ||
    asString(row.ap) ||
    asString(row.device) ||
    host ||
    "unknown";
  const ssid = asString(row.ssid) || undefined;
  const radio = asString(row.radio) || asString(row.interface) || undefined;
  const band = asString(row.band) || undefined;
  const channel = asString(row.channel) || undefined;
  const rssiDbm = asFiniteNumber(row.rssi);
  const snrDb = asFiniteNumber(row.snr);
  const packetLossPct = asNonNegNumber(row.packet_loss);
  const retryPct = asNonNegNumber(row.retry_pct);
  const airtimePct = asNonNegNumber(row.airtime);
  const statusRaw = asString(row.status);
  const rogueRaw = asString(row.rogue);
  const interferenceRaw = asString(row.interference);

  const apDownObserved =
    /\b(ap_down|ap_disjoin|down|offline|up|joined)\b/i.test(
      `${statusRaw} ${textHay}`,
    );
  const apIsDown = /\b(ap_down|ap_disjoin|down|offline|disconnected)\b/i.test(
    `${statusRaw} ${textHay}`,
  );
  const rogueObserved = Boolean(rogueRaw) || /\brogue\b/i.test(textHay);
  const rogueDetected = rogueObserved;
  const dfsRadar = /\b(dfs|radar)\b/i.test(textHay);
  const roamingFailure = /\b(roam|802\.11r|4-way|handshake)\b/i.test(textHay);
  const interferenceFlag =
    Boolean(interferenceRaw) ||
    /\b(co-channel|interference)\b/i.test(textHay) ||
    (airtimePct !== undefined && airtimePct >= 75);
  const hasPoorRssi =
    rssiDbm !== undefined && rssiDbm <= thresholds.rssiWarnDbm;
  const hasPoorSnr = snrDb !== undefined && snrDb < DEFAULT_SNR_WARN_DB;
  const hasHighRetry =
    retryPct !== undefined && retryPct >= thresholds.retryWarnPct;
  const hasHighLoss =
    packetLossPct !== undefined && packetLossPct >= thresholds.lossWarnPct;
  const stickyFlag = hasPoorRssi || hasPoorSnr || hasHighRetry;

  const hasRfTelemetry =
    rssiDbm !== undefined ||
    snrDb !== undefined ||
    packetLossPct !== undefined ||
    retryPct !== undefined ||
    airtimePct !== undefined ||
    interferenceFlag ||
    dfsRadar ||
    roamingFailure ||
    rogueDetected ||
    apDownObserved;

  const flagged =
    apIsDown ||
    hasHighLoss ||
    stickyFlag ||
    interferenceFlag ||
    dfsRadar ||
    roamingFailure ||
    rogueDetected;

  let issueCategory: WirelessRfIssueCategory = "RF Signal";
  let issueLabel = "Not covered";
  if (apIsDown) {
    issueCategory = "AP Health";
    issueLabel = "AP disconnect";
  } else if (rogueDetected) {
    issueCategory = "Rogue AP";
    issueLabel = "Rogue AP";
  } else if (dfsRadar) {
    issueCategory = "DFS / RRM";
    issueLabel = "DFS radar switch";
  } else if (roamingFailure) {
    issueCategory = "Roaming";
    issueLabel = "Roaming failure";
  } else if (stickyFlag) {
    issueCategory = "RF Signal";
    issueLabel = hasPoorSnr ? "Sticky / poor SNR" : "Poor RSSI / retries";
  } else if (interferenceFlag) {
    issueCategory = "Interference";
    issueLabel = "Co-channel interference";
  } else if (hasHighLoss) {
    issueCategory = "Packet Loss";
    issueLabel = "High packet loss";
  } else if (hasRfTelemetry) {
    issueLabel = "Within bounds";
  }

  const rfSeverityScore =
    (apIsDown ? 1000 : 0) +
    (packetLossPct ?? 0) * 10 +
    (snrDb !== undefined ? Math.max(0, (30 - snrDb) * 5) : 0) +
    (rssiDbm !== undefined ? Math.max(0, -rssiDbm - 50) : 0) +
    (retryPct ?? 0) * 2 +
    (interferenceFlag || dfsRadar || roamingFailure ? 80 : 0);

  const nativeDetails: string[] = [
    `sourcetype: ${sourcetype}`,
    "qualification: Unqualified (Splunkbase 4668 archive pending)",
  ];
  if (ssid) nativeDetails.push(`ssid: ${ssid}`);
  if (channel) nativeDetails.push(`channel: ${channel}`);
  if (airtimePct !== undefined) nativeDetails.push(`airtime: ${airtimePct}%`);
  if (interferenceRaw) nativeDetails.push(`interference: ${interferenceRaw}`);
  if (textHay) nativeDetails.push(`detail: ${textHay.slice(0, 180)}`);

  return {
    sourceKind: "aruba_rf",
    sourceLabel: SOURCE_KIND_LABELS.aruba_rf,
    unqualified: true,
    sourcetype,
    timestamp,
    wlc,
    apName,
    ...(neighborIp ? { neighborIp } : {}),
    ...(ssid ? { ssid } : {}),
    ...(radio ? { radio } : {}),
    ...(band ? { band } : {}),
    ...(channel ? { channel } : {}),
    ...(rssiDbm !== undefined ? { rssiDbm } : {}),
    ...(snrDb !== undefined ? { snrDb } : {}),
    ...(packetLossPct !== undefined ? { packetLossPct } : {}),
    ...(retryPct !== undefined ? { retryPct } : {}),
    ...(airtimePct !== undefined ? { airtimePct } : {}),
    apDownObserved,
    apIsDown,
    rogueObserved,
    rogueDetected,
    dfsRadar,
    roamingFailure,
    interferenceFlag,
    stickyFlag,
    hasRfTelemetry,
    flagged,
    issueCategory,
    issueLabel,
    rfSeverityScore,
    nativeDetails,
  };
}

function buildSparklineBuckets(
  events: readonly NormalizedWirelessRfEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedWirelessRfEvent) => number | undefined,
): number[] {
  const buckets = 12;
  const span = Math.max(1, latest - earliest);
  const sums = new Array<number>(buckets).fill(0);
  let hasAny = false;
  for (const ev of events) {
    const val = extract(ev);
    if (val === undefined) continue;
    const ts = ev.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    sums[idx] += val;
    hasAny = true;
  }
  return hasAny ? sums : [];
}

function maxDefined(
  values: readonly (number | undefined)[],
): number | undefined {
  let max: number | undefined;
  for (const v of values) {
    if (v !== undefined && (max === undefined || v > max)) max = v;
  }
  return max;
}

function minDefined(
  values: readonly (number | undefined)[],
): number | undefined {
  let min: number | undefined;
  for (const v of values) {
    if (v !== undefined && (min === undefined || v < min)) min = v;
  }
  return min;
}

/**
 * Pure aggregation of isolated-domain wireless RF events into 4 KPIs
 * (APs down, High loss, Poor SNR, Rogues), AP × Issue HeatMatrix,
 * SwimlaneTimeline, and single-sentence verdict above the fold.
 */
export function buildWirelessRfAnalysis(options: {
  events: readonly {
    event: NormalizedWirelessRfEvent;
    indexName: string;
  }[];
  thresholds: ResolvedWirelessRfThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
}): WirelessRfInvestigationResult {
  const { events, thresholds, earliest, latest, outcomes, capped } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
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
          "Search hit row cap before wireless RF events could be confirmed.",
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
          "Search hit row cap with zero matching wireless RF rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict: "No wireless RF exceptions observed in configured sources.",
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
        "No matching wireless packet loss, Air Marshal, Catalyst wireless, WLC RF, or Aruba RF events observed in this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    id: string;
    sourceKind: WirelessRfConcreteKind;
    sourceLabel: string;
    unqualified: boolean;
    wlc: string;
    apName: string;
    issueCategory: WirelessRfIssueCategory;
    indexName: string;
    events: NormalizedWirelessRfEvent[];
  }

  const groups = new Map<string, GroupBucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeWirelessRfRowId(
      ev.sourceKind,
      ev.wlc,
      ev.apName,
      ev.issueCategory,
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
        unqualified: ev.unqualified,
        wlc: ev.wlc,
        apName: ev.apName,
        issueCategory: ev.issueCategory,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const allEvents = events.map((e) => e.event);
  // Determine each AP's latest join/disjoin availability state in chronological order
  // so an AP that rejoined after an earlier disjoin is not counted as currently down.
  const latestApStateByEntity = new Map<
    string,
    { timestamp: number; apIsDown: boolean }
  >();
  for (const ev of allEvents) {
    if (
      !ev.apDownObserved ||
      ev.sourcetype === "meraki:wirelessdeviceswirelesscontrollersbydevice"
    ) {
      continue;
    }
    const entityKey = `${ev.wlc}\0${ev.apName}`;
    const prev = latestApStateByEntity.get(entityKey);
    if (!prev || ev.timestamp >= prev.timestamp) {
      latestApStateByEntity.set(entityKey, {
        timestamp: ev.timestamp,
        apIsDown: ev.apIsDown,
      });
    }
  }

  const rows: WirelessRfRow[] = [];
  for (const group of groups.values()) {
    const rssiDbm = minDefined(group.events.map((e) => e.rssiDbm));
    const snrDb = minDefined(group.events.map((e) => e.snrDb));
    const packetLossPct = maxDefined(group.events.map((e) => e.packetLossPct));
    const retryPct = maxDefined(group.events.map((e) => e.retryPct));
    const airtimePct = maxDefined(group.events.map((e) => e.airtimePct));
    const clientCount = maxDefined(group.events.map((e) => e.clientCount));
    const groupAvailEvents = [...group.events]
      .filter((e) => e.apDownObserved)
      .sort((a, b) => a.timestamp - b.timestamp);
    const latestGroupAvail = groupAvailEvents.length
      ? groupAvailEvents[groupAvailEvents.length - 1]
      : undefined;
    const apIsDown = latestGroupAvail ? latestGroupAvail.apIsDown : false;
    const rogueDetected = group.events.some((e) => e.rogueDetected);
    const hasRfTelemetry = group.events.some((e) => e.hasRfTelemetry);
    const isEffectiveFlagged = (e: NormalizedWirelessRfEvent) => {
      if (e.apDownObserved && e.apIsDown && !apIsDown) {
        return (
          e.dfsRadar ||
          e.roamingFailure ||
          e.interferenceFlag ||
          e.rogueDetected ||
          e.stickyFlag ||
          (e.packetLossPct !== undefined &&
            e.packetLossPct >= thresholds.lossWarnPct) ||
          (e.rssiDbm !== undefined && e.rssiDbm <= thresholds.rssiWarnDbm) ||
          (e.snrDb !== undefined && e.snrDb < DEFAULT_SNR_WARN_DB) ||
          (e.retryPct !== undefined && e.retryPct >= thresholds.retryWarnPct) ||
          (e.poorClientCount ?? 0) > 0
        );
      }
      return e.flagged;
    };
    const anyFlagged = group.events.some(isEffectiveFlagged);

    const status: ProtocolStatus = !hasRfTelemetry
      ? "not_covered"
      : anyFlagged
        ? "attention"
        : anyPartial || group.unqualified
          ? "unknown"
          : "ok";

    const leadEvent =
      group.events.find(isEffectiveFlagged) ??
      (latestGroupAvail && !apIsDown ? latestGroupAvail : undefined) ??
      group.events.find((e) => e.hasRfTelemetry) ??
      group.events[0];

    const rowReasons: string[] = [];
    if (!hasRfTelemetry) {
      if (
        group.sourceKind === "meraki_wireless" &&
        group.issueCategory === "Rogue AP"
      ) {
        rowReasons.push(
          "Meraki Air Marshal advisory: foreign SSID sighting without verified wired-LAN presence (wiredMacs); not flagged as an active rogue.",
        );
      } else {
        rowReasons.push(
          `${group.sourceLabel}: snapshot does not report RSSI, SNR, packet loss, or RF fault telemetry.`,
        );
      }
    } else if (anyFlagged) {
      if (apIsDown) {
        rowReasons.push(
          `AP/WLC disconnect or offline state observed on ${group.apName}.`,
        );
      }
      if (
        packetLossPct !== undefined &&
        packetLossPct >= thresholds.lossWarnPct
      ) {
        rowReasons.push(
          `Packet loss ${packetLossPct.toFixed(1)}% >= warn threshold (${thresholds.lossWarnPct}%).`,
        );
      }
      if (rssiDbm !== undefined && rssiDbm <= thresholds.rssiWarnDbm) {
        rowReasons.push(
          `RSSI ${rssiDbm} dBm <= warn threshold (${thresholds.rssiWarnDbm} dBm).`,
        );
      }
      if (snrDb !== undefined && snrDb < DEFAULT_SNR_WARN_DB) {
        rowReasons.push(
          `SNR ${snrDb} dB < ${DEFAULT_SNR_WARN_DB} dB threshold.`,
        );
      }
      if (retryPct !== undefined && retryPct >= thresholds.retryWarnPct) {
        rowReasons.push(
          `Retry rate ${retryPct.toFixed(0)}% >= warn threshold (${thresholds.retryWarnPct}%).`,
        );
      }
      if (rogueDetected) {
        rowReasons.push(
          `Uncontained rogue AP detected on ${leadEvent.ssid || group.apName}.`,
        );
      }
      if (group.events.some((e) => e.dfsRadar)) {
        rowReasons.push(`DFS radar event triggered channel switch.`);
      }
      if (group.events.some((e) => e.roamingFailure)) {
        rowReasons.push(`802.11r / 4-way handshake roaming failure observed.`);
      }
      if (group.events.some((e) => e.interferenceFlag)) {
        rowReasons.push(
          `Co-channel interference or high channel utilization observed.`,
        );
      }
      if (group.events.some((e) => (e.poorClientCount ?? 0) > 0)) {
        const poorCount = maxDefined(
          group.events.map((e) => e.poorClientCount),
        );
        rowReasons.push(
          `Catalyst Center reported ${formatCount(poorCount)} poor-health wireless clients.`,
        );
      }
      if (!rowReasons.length) {
        rowReasons.push(`${group.sourceLabel}: ${leadEvent.issueLabel}.`);
      }
    } else {
      rowReasons.push(
        `${group.sourceLabel}: ${leadEvent.issueLabel} within configured thresholds.`,
      );
    }

    if (group.unqualified) {
      rowReasons.push(
        "Unqualified source: Splunkbase Aruba Add-on (4668) archive is pending verification.",
      );
    }

    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);

    const band = group.events.find((e) => e.band)?.band;
    const channel = group.events.find((e) => e.channel)?.channel;
    const bandChannel = formatBandChannel(band, channel);
    const serial = group.events.find((e) => e.serial)?.serial;
    const mac = group.events.find((e) => e.mac)?.mac;
    const neighborIp = group.events.find((e) => e.neighborIp)?.neighborIp;
    const ssid = group.events.find((e) => e.ssid)?.ssid;
    const rfSeverityScore =
      maxDefined(group.events.map((e) => e.rfSeverityScore)) ?? 0;

    rows.push({
      id: group.id,
      attention: status === "attention",
      sourceKind: group.sourceKind,
      sourceLabel: group.sourceLabel,
      unqualified: group.unqualified,
      wlc: group.wlc,
      apName: group.apName,
      ...(serial ? { serial } : {}),
      ...(mac ? { mac } : {}),
      ...(neighborIp ? { neighborIp } : {}),
      ...(ssid ? { ssid } : {}),
      ...(bandChannel ? { bandChannel } : {}),
      issueCategory: group.issueCategory,
      issueLabel: leadEvent.issueLabel,
      ...(rssiDbm !== undefined ? { rssiDbm } : {}),
      ...(snrDb !== undefined ? { snrDb } : {}),
      ...(packetLossPct !== undefined ? { packetLossPct } : {}),
      ...(retryPct !== undefined ? { retryPct } : {}),
      ...(airtimePct !== undefined ? { airtimePct } : {}),
      ...(clientCount !== undefined ? { clientCount } : {}),
      apIsDown,
      rogueDetected,
      hasRfTelemetry,
      rfSeverityScore,
      eventCount: group.events.length,
      sourcetypes,
      nativeDetails,
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  const statusRank: Record<ProtocolStatus, number> = {
    attention: 0,
    unknown: 1,
    not_covered: 2,
    ok: 3,
    none_observed: 4,
  };

  // Overview sorts worst RF first (loss, SNR, disconnects)
  rows.sort((a, b) => {
    const sr = statusRank[a.status] - statusRank[b.status];
    if (sr !== 0) return sr;
    const sevDiff = b.rfSeverityScore - a.rfSeverityScore;
    if (sevDiff !== 0) return sevDiff;
    const lossDiff = (b.packetLossPct ?? -1) - (a.packetLossPct ?? -1);
    if (lossDiff !== 0) return lossDiff;
    const snrDiff = (a.snrDb ?? 999) - (b.snrDb ?? 999);
    if (snrDiff !== 0) return snrDiff;
    return (
      a.apName.localeCompare(b.apName) ||
      a.wlc.localeCompare(b.wlc) ||
      a.issueCategory.localeCompare(b.issueCategory)
    );
  });

  // 4 single-metric KPIs with units — missing telemetry renders "Not covered" (never 0)
  const apAvailObserved = allEvents.some((e) => e.apDownObserved);
  const apDownCount = apAvailObserved
    ? [...latestApStateByEntity.values()].filter((s) => s.apIsDown).length
    : undefined;

  const lossObserved = allEvents.some((e) => e.packetLossPct !== undefined);
  const highLossSet = new Set(
    allEvents
      .filter(
        (e) =>
          e.packetLossPct !== undefined &&
          e.packetLossPct >= thresholds.lossWarnPct,
      )
      .map((e) => `${e.wlc}::${e.apName}`),
  );
  const highLossCount = lossObserved ? highLossSet.size : undefined;

  const snrObserved = allEvents.some((e) => e.snrDb !== undefined);
  const poorSnrSet = new Set(
    allEvents
      .filter((e) => e.snrDb !== undefined && e.snrDb < DEFAULT_SNR_WARN_DB)
      .map((e) => `${e.wlc}::${e.apName}`),
  );
  const poorSnrCount = snrObserved ? poorSnrSet.size : undefined;

  const rogueObserved = allEvents.some((e) => e.rogueObserved);
  const rogueCount = rogueObserved
    ? allEvents.filter((e) => e.rogueDetected).length
    : undefined;

  const apDownSpark = apAvailObserved
    ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
        e.apDownObserved ? (e.apIsDown ? 1 : 0) : undefined,
      )
    : [];
  const lossSpark = lossObserved
    ? buildSparklineBuckets(allEvents, earliest, latest, (e) => e.packetLossPct)
    : [];
  const snrSpark = snrObserved
    ? buildSparklineBuckets(allEvents, earliest, latest, (e) => e.snrDb)
    : [];
  const rogueSpark = rogueObserved
    ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
        e.rogueObserved ? (e.rogueDetected ? 1 : 0) : undefined,
      )
    : [];

  const capPrefix = isCapped ? "≥ " : "";
  const capHintSuffix = isCapped ? " (lower bound; sample capped)" : "";
  const apAvailAllUnqualified =
    apAvailObserved &&
    allEvents.filter((e) => e.apDownObserved).every((e) => e.unqualified);
  const lossAllUnqualified =
    lossObserved &&
    allEvents
      .filter((e) => e.packetLossPct !== undefined)
      .every((e) => e.unqualified);
  const snrAllUnqualified =
    snrObserved &&
    allEvents.filter((e) => e.snrDb !== undefined).every((e) => e.unqualified);
  const rogueAllUnqualified =
    rogueObserved &&
    allEvents.filter((e) => e.rogueObserved).every((e) => e.unqualified);

  const kpis: ProtocolKpi[] = [
    {
      id: "aps-down",
      label: "APs down",
      value:
        apDownCount !== undefined
          ? `${capPrefix}${formatCount(apDownCount)}`
          : "Not covered",
      ...(apDownCount !== undefined
        ? { unit: apDownCount === 1 ? "AP" : "APs" }
        : {}),
      status:
        apDownCount === undefined
          ? "not_covered"
          : apDownCount > 0
            ? "attention"
            : anyPartial || apAvailAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped
        ? {
            hint: `APs whose latest join/disjoin state is down${capHintSuffix}`,
          }
        : {}),
      ...(apDownSpark.length ? { sparkline: apDownSpark } : {}),
    },
    {
      id: "high-loss",
      label: "High loss",
      value:
        highLossCount !== undefined
          ? `${capPrefix}${formatCount(highLossCount)}`
          : "Not covered",
      ...(highLossCount !== undefined
        ? { unit: highLossCount === 1 ? "AP" : "APs" }
        : {}),
      status:
        highLossCount === undefined
          ? "not_covered"
          : highLossCount > 0
            ? "attention"
            : anyPartial || lossAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped
        ? {
            hint: `APs with pooled packet loss ≥ ${thresholds.lossWarnPct}%${capHintSuffix}`,
          }
        : {}),
      ...(lossSpark.length ? { sparkline: lossSpark } : {}),
    },
    {
      id: "poor-snr",
      label: "Poor SNR",
      value:
        poorSnrCount !== undefined
          ? `${capPrefix}${formatCount(poorSnrCount)}`
          : "Not covered",
      ...(poorSnrCount !== undefined
        ? { unit: poorSnrCount === 1 ? "AP" : "APs" }
        : {}),
      status:
        poorSnrCount === undefined
          ? "not_covered"
          : poorSnrCount > 0
            ? "attention"
            : anyPartial || snrAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped
        ? {
            hint: `APs with SNR < ${DEFAULT_SNR_WARN_DB} dB${capHintSuffix}`,
          }
        : {}),
      ...(snrSpark.length ? { sparkline: snrSpark } : {}),
    },
    {
      id: "rogues",
      label: "Rogues",
      value:
        rogueCount !== undefined
          ? `${capPrefix}${formatCount(rogueCount)}`
          : "Not covered",
      ...(rogueCount !== undefined
        ? { unit: rogueCount === 1 ? "alert" : "alerts" }
        : {}),
      status:
        rogueCount === undefined
          ? "not_covered"
          : rogueCount > 0
            ? "attention"
            : anyPartial || rogueAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped
        ? {
            hint: `Uncontained wired-LAN rogue AP alerts${capHintSuffix}`,
          }
        : {}),
      ...(rogueSpark.length ? { sparkline: rogueSpark } : {}),
    },
  ];

  // HeatMatrix: AP / Site × Issue
  const rowOrder = new Map<
    string,
    { attention: boolean; rank: number; score: number }
  >();
  const colSet = new Set<string>();
  const rowLabelFor = (r: WirelessRfRow) =>
    r.wlc && r.wlc !== r.apName ? `${r.apName} (${r.wlc})` : r.apName;

  for (const r of rows) {
    const label = rowLabelFor(r);
    const prev = rowOrder.get(label) ?? { attention: false, rank: 4, score: 0 };
    prev.attention = prev.attention || r.attention;
    prev.rank = Math.min(prev.rank, statusRank[r.status]);
    prev.score = Math.max(prev.score, r.rfSeverityScore);
    rowOrder.set(label, prev);
    colSet.add(r.issueCategory);
  }
  const matrixRows = [...rowOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        a[1].rank - b[1].rank ||
        b[1].score - a[1].score ||
        a[0].localeCompare(b[0]),
    )
    .map(([label]) => label);
  const matrixCols = [...colSet].sort((a, b) => a.localeCompare(b));

  const cellBuckets = new Map<string, WirelessRfRow[]>();
  for (const r of rows) {
    const key = `${rowLabelFor(r)}\0${r.issueCategory}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }
  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellBuckets.values()) {
    const lead = groupRows[0];
    const rowStatus: ProtocolStatus = groupRows.some(
      (r) => r.status === "attention",
    )
      ? "attention"
      : groupRows.some((r) => r.status === "unknown") ||
          (anyPartial && groupRows.some((r) => r.status === "ok"))
        ? "unknown"
        : groupRows.some((r) => r.status === "ok")
          ? "ok"
          : "not_covered";

    let cellValue = lead.issueLabel;
    if (rowStatus === "not_covered") {
      cellValue = "Not covered";
    } else if (lead.packetLossPct !== undefined) {
      cellValue = `${lead.packetLossPct.toFixed(1)}%`;
    } else if (lead.snrDb !== undefined) {
      cellValue = `${lead.snrDb} dB`;
    } else if (lead.rssiDbm !== undefined) {
      cellValue = `${lead.rssiDbm} dBm`;
    }

    matrixCells.push({
      row: rowLabelFor(lead),
      col: lead.issueCategory,
      status: rowStatus,
      value: cellValue,
      count: groupRows.reduce((sum, r) => sum + r.eventCount, 0),
      detail: groupRows
        .map((r) => `${r.sourceLabel}: ${r.reasons[0] ?? r.issueLabel}`)
        .join("; "),
      itemId: lead.id,
    });
  }

  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event, indexName }, idx) => {
      const rowId = makeWirelessRfRowId(
        event.sourceKind,
        event.wlc,
        event.apName,
        event.issueCategory,
        indexName,
      );
      const kind: ProtocolTimelineEvent["kind"] = !event.hasRfTelemetry
        ? "info"
        : event.flagged
          ? "attention"
          : "ok";
      return {
        id: `${rowId}\u001f${idx}`,
        lane: event.apName,
        timestamp: event.timestamp,
        kind,
        label: `${event.issueCategory}: ${event.issueLabel}`,
        detail: `${event.sourceLabel} · ${event.wlc} · ${event.apName}`,
      };
    });

  // Single-sentence plain-language verdict above the fold
  const flaggedRows = rows.filter((r) => r.status === "attention");
  const notCoveredRows = rows.filter((r) => r.status === "not_covered");
  const coveredRows = rows.filter((r) => r.hasRfTelemetry);
  const anyUnqualified = rows.some((r) => r.unqualified);

  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (flaggedRows.length > 0) {
    const lead = flaggedRows[0];
    const apWord = flaggedRows.length === 1 ? "RF issue" : "RF issues";
    const verb = flaggedRows.length === 1 ? "needs" : "need";
    verdict = `${flaggedRows.length} ${apWord} ${verb} attention (${lead.apName}: ${lead.issueLabel}).`;
    verdictStatus = "attention";
  } else if (coveredRows.length > 0) {
    const uncovNote =
      notCoveredRows.length > 0
        ? ` (${notCoveredRows.length} without RF metrics)`
        : "";
    verdict = `All ${coveredRows.length} covered wireless AP/site groups are within RF bounds${uncovNote}.`;
    verdictStatus = notCoveredRows.length > 0 ? "attention" : "ok";
  } else {
    verdict = `${rows.length} wireless ${rows.length === 1 ? "entity" : "entities"} reported without RSSI, SNR, packet loss, or RF fault telemetry.`;
    verdictStatus = "not_covered";
  }

  if (anyUnqualified && verdictStatus === "ok") {
    verdict = `${verdict} Aruba RF remains unqualified.`;
    verdictStatus = rows.every((r) => r.unqualified) ? "unknown" : "attention";
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const allUnqualified = rows.length > 0 && rows.every((r) => r.unqualified);
  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : coveredRows.length === 0
      ? "not_covered"
      : allUnqualified
        ? "unknown"
        : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    coveredRows.length === 0 && !anyPartial
      ? "Not covered"
      : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); wireless RF visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); wireless RF visibility is incomplete.`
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

export interface InvestigateWirelessRfOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

/**
 * Resolves isolated source builders for a `wireless_rf` profile.
 * `auto` dispatches Meraki + DNAC + 9800 WLC syslog in isolation.
 * `aruba_rf` is strictly opt-in only (UNQUALIFIED) and never included in `auto`.
 */
export function resolveSourcesForProfile(
  thresholds: ResolvedWirelessRfThresholds,
): WirelessRfConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  if (thresholds.sourcetype) {
    const st = thresholds.sourcetype.toLowerCase();
    if (st.startsWith("meraki:")) return ["meraki_wireless"];
    if (st.startsWith("cisco:dnac:") || st.startsWith("cisco:catalyst:")) {
      return ["dnac_client"];
    }
    if (st === "cisco:ios") return ["wlc_syslog"];
    throw new Error(
      `wireless_rf extra.sourcetype "${thresholds.sourcetype}" requires an explicit concrete extra.sourceKind instead of "auto".`,
    );
  }
  return ["meraki_wireless", "dnac_client", "wlc_syslog"];
}

/**
 * Executes the on-demand Wireless RF investigation across configured
 * `wireless_rf` profiles, running each isolated domain as its own bounded
 * search without cross-joins and rechecking `adm_protocol_profiles` fingerprint.
 */
export async function investigateWirelessRf(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateWirelessRfOptions = {},
): Promise<WirelessRfInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "wireless_rf",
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
      bannerReason: `No wireless_rf profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedWirelessRfEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    const primaryThresholds = resolveWirelessRfThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveWirelessRfThresholds(profile);
      const kinds = resolveSourcesForProfile(thresholds);

      const perKindResults = await Promise.all(
        kinds.map(async (kind) => {
          signal.throwIfAborted();
          const spl = buildSearchForKind({
            kind,
            index: profile.index,
            sourcetype: thresholds.sourcetype,
            filter: request.filter,
            maxRows: 256,
          });
          const res = await runBoundedProtocolSearch(client, {
            lens: "wireless_rf",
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
          const norm = normalizeWirelessRfRow(row, kind, thresholds);
          if (norm) collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildWirelessRfAnalysis({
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
    wireless_rf: validateWirelessRfExtra,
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
 * Hub "Check all" summary runner for `wireless_rf`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeWirelessRf(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateWirelessRfOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateWirelessRf(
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
    lens: "wireless_rf",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
