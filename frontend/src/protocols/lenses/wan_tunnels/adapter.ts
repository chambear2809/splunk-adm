import {
  LEADING_COLON_IPV6,
  literal,
  normalizeIp,
} from "../../../data/evidence";
import type { SearchClient } from "../../../data/searchClient";
import {
  FORTIGATE_OPERATIONAL_LOGID_PREFIXES,
  buildFortigateEventSearch,
  buildPanSystemSearch,
  normalizeMultiVendorSyslogRow,
} from "../../shared/adapters/multiVendorSyslog";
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
import { formatBytes, formatCount } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  qualifyVerdictForDegradedSources,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
} from "../../shared/runner";
import {
  DEFAULT_WAN_TUNNELS_THRESHOLDS,
  validateWanTunnelsExtra,
  type ResolvedWanTunnelsThresholds,
  type WanTunnelsExtraConfig,
  type WanTunnelsSourceKind,
} from "./validate";

export {
  DEFAULT_WAN_TUNNELS_THRESHOLDS,
  validateWanTunnelsExtra,
  type ResolvedWanTunnelsThresholds,
  type WanTunnelsExtraConfig,
  type WanTunnelsSourceKind,
};

export type WanTunnelsSourceFamily =
  | "catalyst_sdwan"
  | "meraki"
  | "pan_vpn"
  | "fortigate_sdwan"
  | "aruba_edgeconnect"
  | "aruba_wan";

export const SOURCE_FAMILY_LABELS: Record<WanTunnelsSourceFamily, string> = {
  catalyst_sdwan: "Catalyst SD-WAN",
  meraki: "Meraki",
  pan_vpn: "PAN-OS VPN",
  fortigate_sdwan: "FortiGate SD-WAN",
  aruba_edgeconnect: "Aruba EdgeConnect (Unqualified)",
  aruba_wan: "Aruba WAN (Unqualified)",
};

/**
 * Only operational WAN/VPN FortiGate logids (01010371 = IPsec tunnel state,
 * 01130229 = SD-WAN SLA health-check) are allowed in `wan_tunnels`.
 */
export const FORTIGATE_WAN_LOGID_PREFIXES =
  FORTIGATE_OPERATIONAL_LOGID_PREFIXES.filter(
    (p) => p === "01010371" || p === "01130229",
  );

export const CATALYST_SDWAN_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "site",
  "site_id",
  "vdevice_name",
  "vdevice_host_name",
  "local_system_ip",
  "remote_system_ip",
  "color",
  "transport",
  "tunnel_name",
  "state",
  "status",
  "loss_percentage",
  "loss_pct",
  "latency",
  "latency_ms",
  "jitter",
  "jitter_ms",
  "flaps",
  "flap_count",
  "bytes",
  "packets",
  "interface",
  "ip",
  "device",
] as const;

export const MERAKI_WAN_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "site",
  "networkId",
  "serial",
  "device",
  "uplink",
  "transport",
  "tunnel_name",
  "local_system_ip",
  "peer",
  "ip",
  "status",
  "state",
  "lossPercent",
  "latencyMs",
  "jitter_ms",
  "bytes",
  "packets",
] as const;

export const FORTIGATE_WAN_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "category",
  "severity_id",
  "code",
  "mnemonics",
  "syslog_msg",
  "interface",
  "neighbor_ip",
  "vrf",
  "subtype",
  "logid",
  "logdesc",
  "vd",
  "tunnelip",
] as const;

export const ARUBA_EDGECONNECT_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "site",
  "site_id",
  "device",
  "serial",
  "ip",
  "local_system_ip",
  "remote_system_ip",
  "peer",
  "transport",
  "uplink",
  "tunnel",
  "tunnel_name",
  "interface",
  "state",
  "status",
  "loss_pct",
  "loss_percentage",
  "latency_ms",
  "latency",
  "jitter_ms",
  "jitter",
  "flaps",
  "flap_count",
  "bytes",
  "packets",
  "descr",
] as const;

export const ARUBA_WAN_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "site",
  "device",
  "interface",
  "uplink",
  "transport",
  "tunnel",
  "tunnel_name",
  "peer",
  "neighbor_ip",
  "tunnelip",
  "vrf",
  "state",
  "status",
  "subtype",
  "category",
  "severity_id",
  "mnemonics",
  "eventid",
  "logdesc",
  "syslog_msg",
  "descr",
  "flaps",
  "flap_count",
] as const;

export function resolveWanTunnelsThresholds(
  profile?: BaseProtocolProfile,
): ResolvedWanTunnelsThresholds {
  const extra = profile?.extra as WanTunnelsExtraConfig | undefined;
  const sourceKind: WanTunnelsSourceKind =
    extra?.sourceKind === "catalyst_sdwan" ||
    extra?.sourceKind === "meraki" ||
    extra?.sourceKind === "pan_vpn" ||
    extra?.sourceKind === "fortigate_sdwan" ||
    extra?.sourceKind === "aruba_edgeconnect" ||
    extra?.sourceKind === "aruba_wan" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_WAN_TUNNELS_THRESHOLDS.sourceKind;
  return {
    sourceKind,
    lossWarnPct:
      typeof extra?.lossWarnPct === "number" &&
      Number.isFinite(extra.lossWarnPct) &&
      extra.lossWarnPct > 0 &&
      extra.lossWarnPct <= 100
        ? extra.lossWarnPct
        : DEFAULT_WAN_TUNNELS_THRESHOLDS.lossWarnPct,
    latencyWarnMs:
      typeof extra?.latencyWarnMs === "number" &&
      Number.isFinite(extra.latencyWarnMs) &&
      extra.latencyWarnMs > 0 &&
      extra.latencyWarnMs <= 60_000
        ? extra.latencyWarnMs
        : DEFAULT_WAN_TUNNELS_THRESHOLDS.latencyWarnMs,
    jitterWarnMs:
      typeof extra?.jitterWarnMs === "number" &&
      Number.isFinite(extra.jitterWarnMs) &&
      extra.jitterWarnMs > 0 &&
      extra.jitterWarnMs <= 10_000
        ? extra.jitterWarnMs
        : DEFAULT_WAN_TUNNELS_THRESHOLDS.jitterWarnMs,
    flapWarnCount:
      typeof extra?.flapWarnCount === "number" &&
      Number.isInteger(extra.flapWarnCount) &&
      extra.flapWarnCount >= 1
        ? extra.flapWarnCount
        : DEFAULT_WAN_TUNNELS_THRESHOLDS.flapWarnCount,
  };
}

/**
 * Preserves IPv4/IPv6 addresses verbatim and strips only DNS domain suffixes.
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
export function makeWanTunnelRowId(
  site: string,
  transport: string,
  tunnelKey: string,
  sourceFamily: WanTunnelsSourceFamily,
  indexName?: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const parts = [cleanPart(site), cleanPart(transport)];
  if (tunnelKey && cleanPart(tunnelKey) !== cleanPart(transport)) {
    parts.push(cleanPart(tunnelKey));
  }
  parts.push(sourceFamily);
  if (indexName) {
    parts.push(cleanPart(indexName));
  }
  const sanitized = parts.join("__");
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `w_${sanitized}`;
  if (base.length <= 128) return base;
  let hash = 2166136261;
  for (let i = 0; i < base.length; i += 1) {
    hash = Math.imul(hash ^ base.charCodeAt(i), 16777619);
  }
  const suffix = `__${(hash >>> 0).toString(36)}`;
  return `${base.slice(0, 128 - suffix.length)}${suffix}`;
}

export function buildCatalystSdwanSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause =
    `(sourcetype="cisco:sdwan:tunnelhealth" OR ` +
    `sourcetype="cisco:sdwan:linkhealth" OR ` +
    `sourcetype="cisco:sdwan:sitehealth" OR ` +
    `sourcetype="cisco:sdwan:ssetunnelhealth" OR ` +
    `sourcetype="cisco:sdwan:ssetunnels")`;
  const predicates: string[] = [`index=${index}`, stClause];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["local_system_ip", "ip"],
      dstFields: ["remote_system_ip"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(vdevice_host_name="${dev}" OR vdevice_name="${dev}" OR device="${dev}" OR host="${dev}" OR site_id="${dev}" OR site="${dev}")`,
    );
  }
  if (options.filter?.iface) {
    const iface = literal(options.filter.iface, 64);
    predicates.push(
      `(interface="${iface}" OR ifname="${iface}" OR color="${iface}" OR transport="${iface}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "wan_tunnels",
    CATALYST_SDWAN_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval site=coalesce(site, site_id, 'site-id'), ` +
    `site_id=coalesce(site_id, 'site-id'), ` +
    `vdevice_name=coalesce(vdevice_name, 'vdevice-name', host), ` +
    `vdevice_host_name=coalesce(vdevice_host_name, 'vdevice-host-name', device), ` +
    `local_system_ip=coalesce(local_system_ip, 'local-system-ip'), ` +
    `remote_system_ip=coalesce(remote_system_ip, 'remote-system-ip'), ` +
    `color=coalesce(color, local_color, 'local-color'), ` +
    `transport=coalesce(transport, color, local_color, 'local-color', interface, ifname), ` +
    `tunnel_name=coalesce(tunnel_name, tunnel, name), ` +
    `state=coalesce(state, status), ` +
    `loss_percentage=coalesce(loss_percentage, loss_pct), ` +
    `latency=coalesce(latency, latency_ms), ` +
    `jitter=coalesce(jitter, jitter_ms), ` +
    `flaps=coalesce(flaps, flap_count), ` +
    `interface=coalesce(interface, ifname), ` +
    `ip=coalesce(ip, 'ip-address'), ` +
    `bytes=coalesce(bytes, if(isnotnull(tx_octets) OR isnotnull(rx_octets), coalesce(tx_octets, 0) + coalesce(rx_octets, 0), null())), ` +
    `packets=coalesce(packets, if(isnotnull('tx-packets') OR isnotnull('rx-packets'), coalesce('tx-packets', 0) + coalesce('rx-packets', 0), if(isnotnull('device-packets-in') OR isnotnull('device-packets-out'), coalesce('device-packets-in', 0) + coalesce('device-packets-out', 0), null()))) ` +
    tableClause
  );
}

export function buildMerakiWanSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const stClause =
    `(sourcetype="meraki:devicesuplinkslossandlatency" OR ` +
    `sourcetype="meraki:appliancesdwanstatistics" OR ` +
    `sourcetype="meraki:appliancesdwanstatuses")`;
  const predicates: string[] = [`index=${index}`, stClause];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ['"uplinks{}.publicIp"', "local_system_ip"],
      dstFields: [
        "ip",
        '"merakiVpnPeers{}.networkName"',
        '"merakiVpnPeers{}.networkId"',
      ],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(networkId="${dev}" OR networkName="${dev}" OR serial="${dev}" OR deviceSerial="${dev}" OR deviceName="${dev}" OR host="${dev}")`,
    );
  }
  if (options.filter?.iface) {
    const iface = literal(options.filter.iface, 64);
    predicates.push(
      `(uplink="${iface}" OR "uplinks{}.interface"="${iface}" OR "merakiVpnPeers{}.jitterSummaries{}.senderUplink"="${iface}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "wan_tunnels",
    MERAKI_WAN_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval site=coalesce(site, networkName, networkId), ` +
    `serial=coalesce(serial, deviceSerial), ` +
    `device=coalesce(device, deviceName, serial, host), ` +
    `transport=coalesce(transport, uplink, mvindex('uplinks{}.interface', 0), mvindex('merakiVpnPeers{}.jitterSummaries{}.senderUplink', 0)), ` +
    `local_system_ip=coalesce(local_system_ip, mvindex('uplinks{}.publicIp', 0)), ` +
    `peer=coalesce(peer, mvindex('merakiVpnPeers{}.networkName', 0), mvindex('merakiVpnPeers{}.networkId', 0)), ` +
    `status=coalesce(status, deviceStatus, mvindex('uplinks{}.status', 0)), ` +
    `lossPercent=coalesce(lossPercent, mvindex('timeSeries{}.lossPercent', -1), mvindex('merakiVpnPeers{}.lossPercentageSummaries{}.avgLossPercentage', 0)), ` +
    `latencyMs=coalesce(latencyMs, mvindex('timeSeries{}.latencyMs', -1), mvindex('merakiVpnPeers{}.latencySummaries{}.avgLatencyMs', 0)), ` +
    `jitter_ms=coalesce(jitter_ms, jitter, mvindex('merakiVpnPeers{}.jitterSummaries{}.avgJitter', 0)) ` +
    tableClause
  );
}

/**
 * Reuses `buildPanSystemSearch` from `multiVendorSyslog.ts`, tightened to
 * `subtype="vpn"` (`lower(subtype) IN ("vpn")`) so PAN routing/HA syslog
 * events are never miscounted as WAN tunnel flaps.
 */
export function buildPanVpnSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const spl = buildPanSystemSearch({
    index: options.index,
    device: options.filter?.device,
    maxRows: options.maxRows,
  });
  const tableClause = buildAllowedFieldsClause("wan_tunnels", [
    "_time",
    "host",
    "sourcetype",
    "category",
    "severity_id",
    "mnemonics",
    "syslog_msg",
    "interface",
    "neighbor_ip",
    "vrf",
  ]);
  return spl
    .replace(
      '(subtype="routing" OR subtype="ha" OR subtype="vpn")',
      'subtype="vpn"',
    )
    .replace(
      'lower(subtype) IN ("routing", "ha", "vpn")',
      'lower(subtype) IN ("vpn")',
    )
    .replace(/\|\s*table\s+.*$/, tableClause);
}

/**
 * Reuses `buildFortigateEventSearch` from `multiVendorSyslog.ts`, tightened to
 * IPsec (`01010371`) and SD-WAN SLA (`01130229`) logids and strictly dropping
 * `msg` so usernames in free-form FortiGate messages can never be projected.
 */
export function buildFortigateSdwanSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const base = buildFortigateEventSearch({
    index: options.index,
    device: options.filter?.device,
    maxRows: options.maxRows,
  });
  const fullLogidPred = FORTIGATE_OPERATIONAL_LOGID_PREFIXES.map(
    (p) => `like(logid, "${p}%")`,
  ).join(" OR ");
  const wanLogidPred = FORTIGATE_WAN_LOGID_PREFIXES.map(
    (p) => `like(logid, "${p}%")`,
  ).join(" OR ");
  const tableClause = buildAllowedFieldsClause(
    "wan_tunnels",
    FORTIGATE_WAN_PROJECTED_FIELDS,
  );
  return base
    .replace(fullLogidPred, wanLogidPred)
    .replace("syslog_msg=coalesce(logdesc, msg)", "syslog_msg=logdesc")
    .replace(/\|\s*table\s+.*$/, tableClause);
}

/**
 * HPE Aruba EdgeConnect SD-WAN (Splunkbase 6302) search — UNQUALIFIED (archive
 * pending authenticated download). Conservative single sourcetype (`aruba:sdwan:tunnel`),
 * strictly isolated from Catalyst, Meraki, PAN, and FortiGate sourcetypes.
 * Missing SLA metrics stay null/unset rather than coalescing to 0.
 */
export function buildArubaEdgeconnectSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="aruba:sdwan:tunnel"`,
  ];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["local_system_ip", "ip"],
      dstFields: ["remote_system_ip", "peer"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(device="${dev}" OR site="${dev}" OR site_id="${dev}" OR host="${dev}" OR serial="${dev}")`,
    );
  }
  if (options.filter?.iface) {
    const iface = literal(options.filter.iface, 64);
    predicates.push(
      `(interface="${iface}" OR transport="${iface}" OR uplink="${iface}" OR tunnel_name="${iface}" OR tunnel="${iface}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause(
    "wan_tunnels",
    ARUBA_EDGECONNECT_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval site=coalesce(site, site_id, host), ` +
    `device=coalesce(device, host), ` +
    `tunnel_name=coalesce(tunnel_name, tunnel), ` +
    `transport=coalesce(transport, uplink, interface), ` +
    `local_system_ip=coalesce(local_system_ip, ip), ` +
    `remote_system_ip=coalesce(remote_system_ip, peer, tunnelip), ` +
    `state=coalesce(state, status), ` +
    `loss_pct=coalesce(loss_pct, loss_percentage, lossPercent), ` +
    `latency_ms=coalesce(latency_ms, latency, latencyMs), ` +
    `jitter_ms=coalesce(jitter_ms, jitter), ` +
    `flaps=coalesce(flaps, flap_count) ` +
    tableClause
  );
}

/**
 * HPE Aruba Networks Add-on (Splunkbase 4668) opt-in WAN/uplink stub — UNQUALIFIED.
 * Strictly filters for WAN/uplink/VPN/tunnel events and excludes Wi-Fi RF telemetry
 * (RSSI/SNR/SSID/802.11 belong to `wireless_rf`). Never included in `auto` mode.
 */
export function buildArubaWanSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const predicates: string[] = [`index=${index}`, `sourcetype="aruba:syslog"`];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: [],
      dstFields: ["tunnelip", "neighbor_ip", "peer"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(device="${dev}" OR site="${dev}" OR host="${dev}")`);
  }
  if (options.filter?.iface) {
    const iface = literal(options.filter.iface, 64);
    predicates.push(
      `(interface="${iface}" OR uplink="${iface}" OR transport="${iface}" OR tunnel_name="${iface}" OR tunnel="${iface}")`,
    );
  }
  const wanMatch =
    `(isnotnull(tunnel) OR isnotnull(tunnel_name) OR isnotnull(uplink) OR ` +
    `match(lower(coalesce(subtype, category, mnemonics, logdesc, syslog_msg, descr, "")), "(?:wan|uplink|ipsec|vpn|tunnel|ike|sdwan)"))`;
  const noWifiRf = `NOT match(lower(coalesce(subtype, category, mnemonics, logdesc, syslog_msg, descr, "")), "(?:rssi|snr|ssid|wlan|dot11|802\\\\.11|airtime|co-channel|rogue|ap_assoc|wifi)")`;
  const tableClause = buildAllowedFieldsClause(
    "wan_tunnels",
    ARUBA_WAN_PROJECTED_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    `| where ${wanMatch} AND ${noWifiRf} AND isnull(rssi) AND isnull(snr) AND isnull(ssid) ` +
    `| head ${headLimit} ` +
    `| eval site=coalesce(site, vrf, host), ` +
    `device=coalesce(device, host), ` +
    `tunnel_name=coalesce(tunnel_name, tunnel, interface, uplink), ` +
    `transport=coalesce(transport, uplink, interface, "wan"), ` +
    `state=coalesce(state, status), ` +
    `flaps=coalesce(flaps, flap_count) ` +
    tableClause
  );
}

function rawFieldEquals(field: string, valueLit: string): string {
  const name = /^[A-Za-z0-9_]+$/.test(field) ? field : `"${field}"`;
  return `${name}="${valueLit}"`;
}

function rawFieldsOrClause(
  fields: readonly string[],
  valueLit: string,
): string {
  if (fields.length === 1) return rawFieldEquals(fields[0], valueLit);
  return `(${fields.map((f) => rawFieldEquals(f, valueLit)).join(" OR ")})`;
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` link for raw WAN tunnel events.
 */
export function buildWanTunnelsRawEventsUrl(options: {
  index: string;
  sourceFamily: WanTunnelsSourceFamily;
  sourcetypes: readonly string[];
  site: string;
  transport: string;
  localSystemIp?: string;
  remoteSystemIp?: string;
  device?: string;
  siteFields?: readonly string[];
  transportFields?: readonly string[];
  localIpFields?: readonly string[];
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sts = options.sourcetypes.filter(Boolean);
  const stClause = sts.length
    ? sts.length === 1
      ? `sourcetype="${literal(sts[0], 80)}"`
      : `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")})`
    : "";
  const parts: string[] = [`index=${index}`];
  if (stClause) parts.push(stClause);

  if (options.sourceFamily === "catalyst_sdwan") {
    if (options.localSystemIp) {
      const ipLit = literal(options.localSystemIp, 128);
      if (options.localIpFields !== undefined) {
        if (options.localIpFields.length > 0) {
          parts.push(rawFieldsOrClause(options.localIpFields, ipLit));
        }
      } else {
        parts.push(`local_system_ip="${ipLit}"`);
      }
    }
    if (options.remoteSystemIp) {
      parts.push(`remote_system_ip="${literal(options.remoteSystemIp, 128)}"`);
    }
    if (!options.localSystemIp && options.device) {
      parts.push(`host="${literal(options.device, 128)}"`);
    }
  } else if (options.sourceFamily === "meraki") {
    if (options.site) {
      const siteLit = literal(options.site, 128);
      if (options.siteFields !== undefined) {
        if (options.siteFields.length > 0) {
          parts.push(rawFieldsOrClause(options.siteFields, siteLit));
        }
      } else {
        parts.push(`(networkName="${siteLit}" OR networkId="${siteLit}")`);
      }
    }
    if (options.transport) {
      const transLit = literal(options.transport, 64);
      if (options.transportFields !== undefined) {
        if (options.transportFields.length > 0) {
          parts.push(rawFieldsOrClause(options.transportFields, transLit));
        }
      } else if (options.transport !== "wan") {
        parts.push(`uplink="${transLit}"`);
      }
    }
  } else if (options.sourceFamily === "pan_vpn") {
    parts.push(`subtype IN ("vpn")`);
    if (options.device) {
      parts.push(`host="${literal(options.device, 128)}"`);
    }
  } else if (options.sourceFamily === "aruba_edgeconnect") {
    if (options.localSystemIp) {
      const ipLit = literal(options.localSystemIp, 128);
      if (options.localIpFields !== undefined) {
        if (options.localIpFields.length > 0) {
          parts.push(rawFieldsOrClause(options.localIpFields, ipLit));
        }
      } else {
        parts.push(`local_system_ip="${ipLit}"`);
      }
    }
    if (options.remoteSystemIp) {
      parts.push(`remote_system_ip="${literal(options.remoteSystemIp, 128)}"`);
    }
    if (!options.localSystemIp && options.device) {
      parts.push(`host="${literal(options.device, 128)}"`);
    }
  } else if (options.sourceFamily === "aruba_wan") {
    if (options.device) {
      parts.push(`host="${literal(options.device, 128)}"`);
    }
    if (options.transport && options.transport !== "wan") {
      parts.push(`interface="${literal(options.transport, 64)}"`);
    }
  } else {
    parts.push(`(logid="01010371*" OR logid="01130229*")`);
    if (options.device) {
      parts.push(`host="${literal(options.device, 128)}"`);
    }
  }

  const params = new URLSearchParams({
    q: `search ${parts.join(" ")}`,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export interface NormalizedWanTunnelEvent {
  sourceFamily: WanTunnelsSourceFamily;
  sourceLabel: string;
  sourcetype: string;
  timestamp: number;
  site: string;
  transport: string;
  tunnelName: string;
  device: string;
  localSystemIp?: string;
  remoteSystemIp?: string;
  peerLabel?: string;
  state?: string;
  lossPct?: number;
  latencyMs?: number;
  jitterMs?: number;
  flaps?: number;
  /** Cumulative flap counter from polled telemetry (per-entity max-min delta). */
  flapCounter?: number;
  /** True for discrete syslog state-change logs (vs periodic state polls). */
  isSyslogStateEvent?: boolean;
  /** All SPL-matched identity tokens so client-side re-filter aligns with SPL. */
  deviceAliases?: string[];
  ifaceAliases?: string[];
  srcAliases?: string[];
  dstAliases?: string[];
  /** Raw field names that produced `site`, `transport`, and `localSystemIp` (for raw-events drill-in). */
  siteFields?: string[];
  transportFields?: string[];
  localIpFields?: string[];
  isStateChangeEvent: boolean;
  stateChangeKind: "attention" | "ok" | "info";
  bytes?: number;
  packets?: number;
  nativeReason?: string;
  nativeDetails: string[];
}

export interface WanTunnelRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  site: string;
  transport: string;
  tunnelName: string;
  sourceFamily: WanTunnelsSourceFamily;
  sourceLabel: string;
  lossPct?: number;
  latencyMs?: number;
  jitterMs?: number;
  flapCount?: number;
  status: ProtocolStatus;
  reasons: string[];
  devices: string[];
  localSystemIps: string[];
  remoteSystemIps: string[];
  siteFields?: string[];
  transportFields?: string[];
  localIpFields?: string[];
  sourcetypes: string[];
  nativeDetails: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface WanTunnelsInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: WanTunnelRow[];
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
    const cleaned = value.trim().replace(/%$/, "");
    const num = Number(cleaned);
    if (Number.isFinite(num)) return num;
  }
  return undefined;
}

function asNonNegativeNumber(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  return num !== undefined && num >= 0 ? num : undefined;
}

function asEpochSeconds(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) {
    return num > 1e12 ? Math.floor(num / 1000) : Math.floor(num);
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

function isIpLiteral(value: string): boolean {
  return (
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) ||
    LEADING_COLON_IPV6.test(value) ||
    (value.includes(":") && /^[0-9a-fA-F:]+$/.test(value))
  );
}

function normalizeWanIp(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!trimmed || !isIpLiteral(trimmed)) return undefined;
  try {
    return normalizeIp(trimmed);
  } catch {
    return trimmed;
  }
}

function collectUniqueStrings(
  values: readonly (unknown | readonly unknown[])[],
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (val: unknown) => {
    if (Array.isArray(val)) {
      for (const item of val) add(item);
      return;
    }
    const s = asString(val);
    if (!s || seen.has(s)) return;
    seen.add(s);
    out.push(s);
  };
  for (const v of values) add(v);
  return out;
}

function sanitizeOperationalText(text: string): string {
  return text.replace(
    /\b(?:user(?:name)?|login)\s*=\s*\S+/gi,
    "user=[redacted]",
  );
}

const DOWN_OR_DEGRADED_STATE_RE =
  /\b(down|offline|failed|fail|unreachable|degraded|error|timeout|breach|lost|invalid|dormant)\b/i;
const UP_OR_RECOVERY_STATE_RE =
  /\b(up|online|active|ready|established|restored|recovered|succ|pass|passed|ok)\b/i;

function detectSourceFamily(
  row: ProtocolRow,
  hint?: WanTunnelsSourceFamily,
): WanTunnelsSourceFamily {
  const st = asString(row.sourcetype).toLowerCase();
  if (st.startsWith("cisco:sdwan:")) return "catalyst_sdwan";
  if (st.startsWith("meraki:")) return "meraki";
  if (st === "pan:system") return "pan_vpn";
  if (st === "fortigate_event" || st === "fgt_event") return "fortigate_sdwan";
  if (st === "aruba:sdwan:tunnel") return "aruba_edgeconnect";
  if (st === "aruba:syslog" || st === "aruba:wan:tunnel") return "aruba_wan";
  if (hint) return hint;
  if (
    row.local_system_ip !== undefined ||
    row.remote_system_ip !== undefined ||
    row.loss_percentage !== undefined ||
    row.vdevice_name !== undefined
  ) {
    return "catalyst_sdwan";
  }
  if (
    row.lossPercent !== undefined ||
    row.latencyMs !== undefined ||
    row.uplink !== undefined ||
    row.networkId !== undefined ||
    row.merakiVpnPeers !== undefined
  ) {
    return "meraki";
  }
  if (
    row.logid !== undefined ||
    row.logdesc !== undefined ||
    row.vd !== undefined
  ) {
    return "fortigate_sdwan";
  }
  return "pan_vpn";
}

const ARUBA_WAN_KEYWORD_RE = /\b(?:wan|uplink|ipsec|vpn|tunnel|ike|sdwan)\b/i;
const ARUBA_WIFI_RF_EXCLUDE_RE =
  /\b(?:rssi|snr|ssid|wlan|dot11|802\.11|airtime|co-channel|rogue|ap_assoc|wifi)\b/i;

/**
 * Normalizes a WAN tunnel or SLA event from Catalyst SD-WAN, Meraki, PAN-OS VPN,
 * FortiGate IPsec/SD-WAN, HPE Aruba EdgeConnect (6302, unqualified), or Aruba
 * WAN syslog (4668, unqualified). Never fabricates 0% loss or 0 ms latency when
 * primary SLA metrics are absent. Preserves strict vendor authority boundaries.
 */
export function normalizeWanTunnelsRow(
  row: ProtocolRow,
  hintFamily?: WanTunnelsSourceFamily,
): NormalizedWanTunnelEvent | undefined {
  const family = detectSourceFamily(row, hintFamily);
  if (hintFamily && family !== hintFamily) return undefined;
  const sourcetype = asString(row.sourcetype).toLowerCase();
  const host = asString(row.host);
  const timestamp = asEpochSeconds(row._time) ?? 0;

  if (family === "catalyst_sdwan") {
    const site =
      asString(row.site) ||
      asString(row.site_id) ||
      asString(row["site-id"]) ||
      asString(row.vdevice_host_name) ||
      asString(row.vdevice_name) ||
      host;
    if (!site) return undefined;

    const rawLocalUnderscore = asString(row.local_system_ip);
    const rawLocalDash = asString(row["local-system-ip"]);
    const rawIpPlain = asString(row.ip);
    const rawIpDash = asString(row["ip-address"]);
    const localIp = rawLocalUnderscore || rawLocalDash;
    const remoteIp = asString(row.remote_system_ip ?? row["remote-system-ip"]);
    const ipFallback = rawIpPlain || rawIpDash;
    const normLocalIp = normalizeWanIp(localIp);
    const normIpFallback = normalizeWanIp(ipFallback);
    const localSystemIp =
      normLocalIp ?? (localIp || undefined) ?? normIpFallback;
    const remoteSystemIp = normalizeWanIp(remoteIp) ?? (remoteIp || undefined);
    const localIpFields: string[] | undefined = localSystemIp
      ? (normLocalIp ?? (localIp || undefined))
        ? rawLocalUnderscore
          ? ["local_system_ip"]
          : ["local-system-ip"]
        : rawIpPlain
          ? ["ip", "ip-address"]
          : ["ip-address"]
      : undefined;

    const color = asString(row.color ?? row.local_color ?? row["local-color"]);
    const transport =
      asString(row.transport) ||
      color ||
      asString(row.interface ?? row.ifname) ||
      (sourcetype === "cisco:sdwan:sitehealth" ? "site-health" : "overlay");
    const tunnelName =
      asString(row.tunnel_name ?? row.tunnel ?? row.name) ||
      (remoteSystemIp ? `${transport} (${remoteSystemIp})` : transport);

    const device =
      asString(row.vdevice_host_name ?? row["vdevice-host-name"]) ||
      asString(row.vdevice_name ?? row["vdevice-name"]) ||
      asString(row.device) ||
      host ||
      site;

    const stateRaw = asString(row.state ?? row.status);
    const lossPct = asNonNegativeNumber(row.loss_percentage ?? row.loss_pct);
    const latencyMs = asNonNegativeNumber(row.latency ?? row.latency_ms);
    const jitterMs = asNonNegativeNumber(row.jitter ?? row.jitter_ms);
    const explicitFlaps = asNonNegativeNumber(row.flaps ?? row.flap_count);

    const txOctets = asNonNegativeNumber(row.tx_octets);
    const rxOctets = asNonNegativeNumber(row.rx_octets);
    const bytes =
      asNonNegativeNumber(row.bytes) ??
      (txOctets !== undefined || rxOctets !== undefined
        ? (txOctets ?? 0) + (rxOctets ?? 0)
        : undefined);
    const packets = asNonNegativeNumber(row.packets);

    const stateDown = Boolean(
      stateRaw && DOWN_OR_DEGRADED_STATE_RE.test(stateRaw),
    );
    const isStateChangeEvent = Boolean(stateDown);

    const deviceAliases = collectUniqueStrings([
      row.vdevice_host_name,
      row["vdevice-host-name"],
      row.vdevice_name,
      row["vdevice-name"],
      row.device,
      row.host,
      row.site_id,
      row["site-id"],
      row.site,
      site,
      device,
    ]);
    const ifaceAliases = collectUniqueStrings([
      row.interface,
      row.ifname,
      row.color,
      row.local_color,
      row["local-color"],
      row.transport,
      row.tunnel_name,
      row.tunnel,
      row.name,
      transport,
      tunnelName,
    ]);
    const srcAliases = collectUniqueStrings([
      localSystemIp,
      normLocalIp,
      normIpFallback,
    ]);
    const dstAliases = collectUniqueStrings([remoteSystemIp]);

    const nativeDetails: string[] = [];
    if (sourcetype) nativeDetails.push(`sourcetype: ${sourcetype}`);
    if (stateRaw) nativeDetails.push(`state: ${stateRaw}`);
    if (color) nativeDetails.push(`color: ${color}`);
    if (bytes !== undefined)
      nativeDetails.push(`volume: ${formatBytes(bytes)}`);
    if (packets !== undefined)
      nativeDetails.push(`packets: ${formatCount(packets)}`);

    return {
      sourceFamily: "catalyst_sdwan",
      sourceLabel: SOURCE_FAMILY_LABELS.catalyst_sdwan,
      sourcetype: sourcetype || "cisco:sdwan:tunnelhealth",
      timestamp,
      site,
      transport,
      tunnelName,
      device,
      ...(localSystemIp ? { localSystemIp } : {}),
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      ...(stateRaw ? { state: stateRaw.toLowerCase() } : {}),
      ...(lossPct !== undefined ? { lossPct } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      ...(jitterMs !== undefined ? { jitterMs } : {}),
      ...(explicitFlaps !== undefined ? { flapCounter: explicitFlaps } : {}),
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(srcAliases.length ? { srcAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      ...(localIpFields ? { localIpFields } : {}),
      isStateChangeEvent,
      stateChangeKind: stateDown ? "attention" : "info",
      ...(bytes !== undefined ? { bytes } : {}),
      ...(packets !== undefined ? { packets } : {}),
      ...(stateDown ? { nativeReason: `Tunnel state ${stateRaw}` } : {}),
      nativeDetails,
    };
  }

  if (family === "meraki") {
    let lossPct = asNonNegativeNumber(
      row.lossPercent ?? row.loss_percentage ?? row.loss_pct,
    );
    let latencyMs = asNonNegativeNumber(
      row.latencyMs ?? row.latency ?? row.latency_ms,
    );
    let jitterMs = asNonNegativeNumber(row.jitter_ms ?? row.jitter);
    let sampleTs = timestamp;

    if (Array.isArray(row.timeSeries) && row.timeSeries.length > 0) {
      for (let i = row.timeSeries.length - 1; i >= 0; i -= 1) {
        const entry = asObject(row.timeSeries[i]);
        if (!entry) continue;
        const tsLoss = asNonNegativeNumber(entry.lossPercent);
        const tsLat = asNonNegativeNumber(entry.latencyMs);
        if (tsLoss !== undefined || tsLat !== undefined) {
          if (lossPct === undefined) lossPct = tsLoss;
          if (latencyMs === undefined) latencyMs = tsLat;
          const entryEpoch = asEpochSeconds(entry.ts);
          if (entryEpoch && !sampleTs) sampleTs = entryEpoch;
          break;
        }
      }
    }

    let peer = asString(row.peer);
    let peerUplink = "";
    if (Array.isArray(row.merakiVpnPeers) && row.merakiVpnPeers.length > 0) {
      const firstPeer = asObject(row.merakiVpnPeers[0]);
      if (firstPeer) {
        if (!peer) {
          peer = asString(firstPeer.networkName ?? firstPeer.networkId);
        }
        if (
          Array.isArray(firstPeer.lossPercentageSummaries) &&
          lossPct === undefined
        ) {
          const ls = asObject(firstPeer.lossPercentageSummaries[0]);
          if (ls) lossPct = asNonNegativeNumber(ls.avgLossPercentage);
        }
        if (
          Array.isArray(firstPeer.latencySummaries) &&
          latencyMs === undefined
        ) {
          const lat = asObject(firstPeer.latencySummaries[0]);
          if (lat) latencyMs = asNonNegativeNumber(lat.avgLatencyMs);
        }
        if (Array.isArray(firstPeer.jitterSummaries)) {
          const jit = asObject(firstPeer.jitterSummaries[0]);
          if (jit) {
            if (jitterMs === undefined)
              jitterMs = asNonNegativeNumber(jit.avgJitter);
            peerUplink = asString(jit.senderUplink);
          }
        }
      }
    }

    let uplinkStatus = "";
    let firstUplinkName = "";
    let firstUplinkPublicIp = "";
    const uplinkNames: string[] = [];
    const uplinkPublicIps: string[] = [];
    if (Array.isArray(row.uplinks) && row.uplinks.length > 0) {
      for (const item of row.uplinks) {
        const uObj = asObject(item);
        const uName = asString(uObj?.interface);
        if (uName) uplinkNames.push(uName);
        const uPub = asString(uObj?.publicIp);
        if (uPub) uplinkPublicIps.push(uPub);
      }
      const firstUplink = asObject(row.uplinks[0]);
      if (firstUplink) {
        firstUplinkName = asString(firstUplink.interface);
        uplinkStatus = asString(firstUplink.status);
        firstUplinkPublicIp = asString(firstUplink.publicIp);
      }
    }

    const rawSite = asString(row.site);
    const rawNetworkName = asString(row.networkName);
    const rawNetworkId = asString(row.networkId);
    const site = rawSite || rawNetworkName || rawNetworkId || host;
    if (!site) return undefined;
    const siteFields: string[] = rawNetworkName
      ? ["networkName"]
      : rawSite
        ? rawSite === rawNetworkId
          ? ["networkId"]
          : ["site", "networkName", "networkId"]
        : rawNetworkId
          ? ["networkId"]
          : ["host"];

    const serial = asString(row.serial ?? row.deviceSerial);
    const device =
      asString(row.device ?? row.deviceName) || serial || host || site;
    const flatPeerUplink = asString(
      row["merakiVpnPeers{}.jitterSummaries{}.senderUplink"],
    );
    const flatUplinkName = asString(row["uplinks{}.interface"]);
    if (!firstUplinkName && flatUplinkName) {
      firstUplinkName = flatUplinkName;
    }
    if (!peerUplink && flatPeerUplink) {
      peerUplink = flatPeerUplink;
    }
    const rawUplink = asString(row.uplink);
    const rawTransport = asString(row.transport);
    const uplink =
      rawUplink || rawTransport || firstUplinkName || peerUplink || "wan";
    const transportFields: string[] = rawUplink
      ? ["uplink"]
      : firstUplinkName ||
          (rawTransport && sourcetype === "meraki:appliancesdwanstatuses")
        ? ["uplinks{}.interface"]
        : peerUplink ||
            (rawTransport && sourcetype === "meraki:appliancesdwanstatistics")
          ? ["merakiVpnPeers{}.jitterSummaries{}.senderUplink"]
          : rawTransport
            ? ["transport"]
            : [];
    const tunnelName =
      asString(row.tunnel_name ?? row.tunnel) ||
      (peer ? `${uplink} · ${peer}` : `${device} ${uplink}`);
    // Per Meraki API v1 getOrganizationDevicesUplinksLossAndLatency, `ip` is the
    // probe destination IP, while local uplink public IP lives on uplinks[].publicIp.
    const ipRaw = asString(row.ip);
    const localIpRaw =
      asString(row.local_system_ip ?? row.publicIp) ||
      firstUplinkPublicIp ||
      asString(row["uplinks{}.publicIp"]);
    const localSystemIp = normalizeWanIp(localIpRaw);
    const remoteSystemIp = normalizeWanIp(peer) ?? normalizeWanIp(ipRaw);
    const stateRaw =
      asString(row.status ?? row.state ?? row.deviceStatus) || uplinkStatus;
    const stateDown = Boolean(
      stateRaw && DOWN_OR_DEGRADED_STATE_RE.test(stateRaw),
    );
    const explicitFlaps = asNonNegativeNumber(row.flaps ?? row.flap_count);
    const isStateChangeEvent = Boolean(stateDown);

    const deviceAliases = collectUniqueStrings([
      row.networkId,
      row.networkName,
      row.serial,
      row.deviceSerial,
      row.deviceName,
      row.device,
      row.host,
      row.site,
      site,
      device,
      serial,
    ]);
    const ifaceAliases = collectUniqueStrings([
      row.uplink,
      row["uplinks{}.interface"],
      row.transport,
      row.tunnel_name,
      row.tunnel,
      uplink,
      tunnelName,
      uplinkNames,
    ]);
    const srcAliases = collectUniqueStrings([
      localSystemIp,
      localIpRaw,
      uplinkPublicIps,
    ]);
    const dstAliases = collectUniqueStrings([
      remoteSystemIp,
      normalizeWanIp(ipRaw),
      ipRaw,
      peer,
    ]);

    const nativeDetails: string[] = [];
    if (sourcetype) nativeDetails.push(`sourcetype: ${sourcetype}`);
    if (serial) nativeDetails.push(`serial: ${serial}`);
    if (uplink) nativeDetails.push(`uplink: ${uplink}`);
    if (peer) nativeDetails.push(`peer: ${peer}`);
    if (stateRaw) nativeDetails.push(`status: ${stateRaw}`);

    return {
      sourceFamily: "meraki",
      sourceLabel: SOURCE_FAMILY_LABELS.meraki,
      sourcetype: sourcetype || "meraki:devicesuplinkslossandlatency",
      timestamp: sampleTs,
      site,
      transport: uplink,
      tunnelName,
      device,
      ...(localSystemIp ? { localSystemIp } : {}),
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      ...(peer ? { peerLabel: peer } : {}),
      ...(stateRaw ? { state: stateRaw.toLowerCase() } : {}),
      ...(lossPct !== undefined ? { lossPct } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      ...(jitterMs !== undefined ? { jitterMs } : {}),
      ...(explicitFlaps !== undefined ? { flapCounter: explicitFlaps } : {}),
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(srcAliases.length ? { srcAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      siteFields,
      transportFields,
      isStateChangeEvent,
      stateChangeKind: stateDown ? "attention" : "info",
      ...(stateDown ? { nativeReason: `Uplink status ${stateRaw}` } : {}),
      nativeDetails,
    };
  }

  if (family === "aruba_edgeconnect") {
    if (sourcetype && sourcetype !== "aruba:sdwan:tunnel") {
      return undefined;
    }
    const site =
      asString(row.site) ||
      asString(row.site_id) ||
      asString(row.device) ||
      host;
    if (!site) return undefined;

    const localIp = asString(row.local_system_ip ?? row.ip);
    const remoteIp = asString(row.remote_system_ip ?? row.peer ?? row.tunnelip);
    const localSystemIp = normalizeWanIp(localIp);
    const remoteSystemIp = normalizeWanIp(remoteIp);
    const localIpFields = localSystemIp
      ? [asString(row.local_system_ip) ? "local_system_ip" : "ip"]
      : undefined;

    const transport =
      asString(row.transport) ||
      asString(row.uplink) ||
      asString(row.interface) ||
      "sdwan";
    const tunnelName =
      asString(row.tunnel_name ?? row.tunnel) ||
      (remoteSystemIp ? `${transport} (${remoteSystemIp})` : transport);
    const device = asString(row.device) || host || site;
    const serial = asString(row.serial);

    const stateRaw = asString(row.state ?? row.status);
    const lossPct = asNonNegativeNumber(
      row.loss_pct ?? row.loss_percentage ?? row.lossPercent,
    );
    const latencyMs = asNonNegativeNumber(
      row.latency_ms ?? row.latency ?? row.latencyMs,
    );
    const jitterMs = asNonNegativeNumber(row.jitter_ms ?? row.jitter);
    const explicitFlaps = asNonNegativeNumber(row.flaps ?? row.flap_count);
    const bytes = asNonNegativeNumber(row.bytes);
    const packets = asNonNegativeNumber(row.packets);
    const descr = sanitizeOperationalText(asString(row.descr));

    const stateDown = Boolean(
      stateRaw && DOWN_OR_DEGRADED_STATE_RE.test(stateRaw),
    );
    const isStateChangeEvent = Boolean(stateDown);

    const deviceAliases = collectUniqueStrings([
      row.device,
      row.site,
      row.site_id,
      row.host,
      row.serial,
      site,
      device,
      serial,
    ]);
    const ifaceAliases = collectUniqueStrings([
      row.interface,
      row.transport,
      row.uplink,
      row.tunnel_name,
      row.tunnel,
      transport,
      tunnelName,
    ]);
    const srcAliases = collectUniqueStrings([
      localSystemIp,
      normalizeWanIp(asString(row.local_system_ip)),
      normalizeWanIp(asString(row.ip)),
    ]);
    const dstAliases = collectUniqueStrings([
      remoteSystemIp,
      normalizeWanIp(asString(row.remote_system_ip)),
      normalizeWanIp(asString(row.peer)),
    ]);

    const nativeDetails: string[] = [
      `sourcetype: ${sourcetype || "aruba:sdwan:tunnel"}`,
      "qualification: unqualified (Splunkbase 6302)",
    ];
    if (serial) nativeDetails.push(`serial: ${serial}`);
    if (stateRaw) nativeDetails.push(`state: ${stateRaw}`);
    if (bytes !== undefined)
      nativeDetails.push(`volume: ${formatBytes(bytes)}`);
    if (packets !== undefined)
      nativeDetails.push(`packets: ${formatCount(packets)}`);
    if (descr) nativeDetails.push(`detail: ${descr}`);

    return {
      sourceFamily: "aruba_edgeconnect",
      sourceLabel: SOURCE_FAMILY_LABELS.aruba_edgeconnect,
      sourcetype: sourcetype || "aruba:sdwan:tunnel",
      timestamp,
      site,
      transport,
      tunnelName,
      device,
      ...(localSystemIp ? { localSystemIp } : {}),
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      ...(stateRaw ? { state: stateRaw.toLowerCase() } : {}),
      ...(lossPct !== undefined ? { lossPct } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      ...(jitterMs !== undefined ? { jitterMs } : {}),
      ...(explicitFlaps !== undefined ? { flapCounter: explicitFlaps } : {}),
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(srcAliases.length ? { srcAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      ...(localIpFields ? { localIpFields } : {}),
      isStateChangeEvent,
      stateChangeKind: stateDown ? "attention" : "info",
      ...(bytes !== undefined ? { bytes } : {}),
      ...(packets !== undefined ? { packets } : {}),
      ...(stateDown ? { nativeReason: `Tunnel state ${stateRaw}` } : {}),
      nativeDetails,
    };
  }

  if (family === "aruba_wan") {
    if (
      sourcetype &&
      sourcetype !== "aruba:syslog" &&
      sourcetype !== "aruba:wan:tunnel"
    ) {
      return undefined;
    }
    // Strictly exclude Wi-Fi RF telemetry (belongs to wireless_rf).
    if (
      row.rssi !== undefined ||
      row.snr !== undefined ||
      row.ssid !== undefined ||
      row.radio !== undefined ||
      row.channel !== undefined ||
      row.ap !== undefined ||
      row.ap_name !== undefined ||
      row.client_count !== undefined
    ) {
      return undefined;
    }
    const textHay = [
      asString(row.subtype),
      asString(row.category),
      asString(row.mnemonics),
      asString(row.eventid),
      asString(row.logdesc),
      asString(row.syslog_msg),
      asString(row.descr),
    ]
      .filter(Boolean)
      .join(" ");
    if (ARUBA_WIFI_RF_EXCLUDE_RE.test(textHay)) {
      return undefined;
    }
    const hasWanField = Boolean(
      asString(row.tunnel) || asString(row.tunnel_name) || asString(row.uplink),
    );
    if (!hasWanField && !ARUBA_WAN_KEYWORD_RE.test(textHay)) {
      return undefined;
    }

    const device = asString(row.device) || host;
    if (!device) return undefined;
    const vrf = asString(row.vrf);
    const site = asString(row.site) || vrf || shortenDeviceLabel(device);
    const iface = asString(row.interface);
    const uplink = asString(row.uplink);
    const transport = asString(row.transport) || uplink || iface || "wan";
    const tunnelName =
      asString(row.tunnel_name ?? row.tunnel) ||
      uplink ||
      iface ||
      asString(row.mnemonics ?? row.eventid) ||
      "wan-uplink";
    const remoteIpRaw = asString(row.tunnelip ?? row.neighbor_ip ?? row.peer);
    const remoteSystemIp = normalizeWanIp(remoteIpRaw);
    const stateRaw = asString(row.state ?? row.status);
    const summary = sanitizeOperationalText(
      asString(row.logdesc) ||
        asString(row.syslog_msg) ||
        asString(row.descr) ||
        asString(row.mnemonics) ||
        asString(row.eventid),
    );
    const isDown = Boolean(
      (stateRaw && DOWN_OR_DEGRADED_STATE_RE.test(stateRaw)) ||
      (summary && DOWN_OR_DEGRADED_STATE_RE.test(summary)),
    );
    const isUp =
      !isDown &&
      Boolean(
        (stateRaw && UP_OR_RECOVERY_STATE_RE.test(stateRaw)) ||
        (summary && UP_OR_RECOVERY_STATE_RE.test(summary)),
      );
    const explicitFlaps = asNonNegativeNumber(row.flaps ?? row.flap_count);
    const isStateChangeEvent = isDown || isUp;

    const deviceAliases = collectUniqueStrings([
      row.device,
      row.site,
      row.host,
      row.vrf,
      site,
      device,
    ]);
    const ifaceAliases = collectUniqueStrings([
      row.interface,
      row.uplink,
      row.transport,
      row.tunnel_name,
      row.tunnel,
      transport,
      tunnelName,
    ]);
    const dstAliases = collectUniqueStrings([
      remoteSystemIp,
      normalizeWanIp(asString(row.tunnelip)),
      normalizeWanIp(asString(row.neighbor_ip)),
      normalizeWanIp(asString(row.peer)),
    ]);

    const nativeDetails: string[] = [
      `sourcetype: ${sourcetype || "aruba:syslog"}`,
      "qualification: unqualified (Splunkbase 4668)",
    ];
    const subOrCat = asString(row.subtype) || asString(row.category);
    if (subOrCat) nativeDetails.push(`subtype: ${subOrCat}`);
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (remoteSystemIp) nativeDetails.push(`peer: ${remoteSystemIp}`);
    if (stateRaw) nativeDetails.push(`state: ${stateRaw}`);
    if (summary) nativeDetails.push(`summary: ${summary}`);

    return {
      sourceFamily: "aruba_wan",
      sourceLabel: SOURCE_FAMILY_LABELS.aruba_wan,
      sourcetype: sourcetype || "aruba:syslog",
      timestamp,
      site,
      transport,
      tunnelName,
      device,
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      state: isDown ? "down" : isUp ? "up" : stateRaw.toLowerCase() || "event",
      ...(isDown ? { flaps: 1 } : isUp ? { flaps: 0 } : {}),
      ...(explicitFlaps !== undefined ? { flapCounter: explicitFlaps } : {}),
      isSyslogStateEvent: true,
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      isStateChangeEvent,
      stateChangeKind: isDown ? "attention" : isUp ? "ok" : "info",
      ...(isDown
        ? { nativeReason: summary || `Tunnel state ${stateRaw}` }
        : {}),
      nativeDetails,
    };
  }

  // PAN-OS `pan:system` and FortiGate `fortigate_event`/`fgt_event`
  // Strictly delegated through `normalizeMultiVendorSyslogRow` to enforce
  // operational-only subtype/logid allowlists and exclude AAA/config/usernames.
  const syslogInput: ProtocolRow =
    sourcetype === "fortigate_event" || sourcetype === "fgt_event"
      ? {
          _time: row._time,
          host: row.host,
          sourcetype: row.sourcetype,
          category: row.category,
          severity_id: row.severity_id,
          severity: row.severity,
          subtype: row.subtype,
          code: row.code ?? row.logid,
          mnemonics: row.mnemonics ?? row.logdesc ?? row.logid,
          syslog_msg: row.syslog_msg ?? row.logdesc,
          interface: row.interface,
          neighbor_ip: row.neighbor_ip,
          vrf: row.vrf,
        }
      : row;
  const normalized = normalizeMultiVendorSyslogRow(syslogInput, 0);
  if (!normalized) return undefined;

  if (normalized.sourceKind === "sc4s_pan_system") {
    if (normalized.category.toUpperCase() !== "VPN") {
      return undefined;
    }
    const safeSummary = sanitizeOperationalText(normalized.summary);
    const iface = normalized.interface || asString(row.interface) || "vpn";
    const site = normalized.vrf || shortenDeviceLabel(normalized.host);
    const transport = "ipsec-vpn";
    const tunnelName = iface !== "vpn" ? iface : normalized.mnemonic;
    const isDown =
      DOWN_OR_DEGRADED_STATE_RE.test(normalized.mnemonic) ||
      DOWN_OR_DEGRADED_STATE_RE.test(safeSummary);
    const isUp =
      !isDown &&
      (UP_OR_RECOVERY_STATE_RE.test(normalized.mnemonic) ||
        UP_OR_RECOVERY_STATE_RE.test(safeSummary));
    const flaps = isDown ? 1 : 0;
    const remoteSystemIp = normalizeWanIp(normalized.neighborIp);
    const deviceAliases = collectUniqueStrings([
      normalized.host,
      row.host,
      row.device,
      site,
    ]);
    const ifaceAliases = collectUniqueStrings([iface, transport, tunnelName]);
    const dstAliases = collectUniqueStrings([remoteSystemIp]);

    const nativeDetails: string[] = [
      `sourcetype: ${sourcetype || "pan:system"}`,
      `subtype: ${normalized.category}`,
      `eventid: ${normalized.mnemonic}`,
    ];
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (normalized.neighborIp)
      nativeDetails.push(`neighbor_ip: ${normalized.neighborIp}`);
    if (normalized.vrf) nativeDetails.push(`vrf: ${normalized.vrf}`);
    if (safeSummary) nativeDetails.push(`summary: ${safeSummary}`);

    return {
      sourceFamily: "pan_vpn",
      sourceLabel: SOURCE_FAMILY_LABELS.pan_vpn,
      sourcetype: sourcetype || "pan:system",
      timestamp: normalized.timestamp,
      site,
      transport,
      tunnelName,
      device: normalized.host,
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      state: isDown ? "down" : isUp ? "up" : "event",
      flaps,
      isSyslogStateEvent: true,
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      isStateChangeEvent: true,
      stateChangeKind: isDown ? "attention" : isUp ? "ok" : "info",
      nativeReason: safeSummary || normalized.mnemonic,
      nativeDetails,
    };
  }

  if (normalized.sourceKind === "sc4s_fortigate_event") {
    const logid = asString(row.logid ?? row.code);
    if (!FORTIGATE_WAN_LOGID_PREFIXES.some((p) => logid.startsWith(p))) {
      return undefined;
    }
    // Never read `row.msg` for FortiGate — strictly use `logdesc` / sanitized summary.
    const logdesc = sanitizeOperationalText(
      asString(row.logdesc) ||
        asString(row.mnemonics) ||
        asString(row.syslog_msg) ||
        normalized.mnemonic,
    );
    const iface = normalized.interface || asString(row.interface) || "sdwan";
    const vd = asString(row.vd) || normalized.vrf;
    const site = vd && vd !== "root" ? vd : shortenDeviceLabel(normalized.host);
    const transport = logid.startsWith("01130229") ? "sdwan-sla" : "ipsec";
    const tunnelIpRaw = asString(row.tunnelip);
    const remoteSystemIp =
      normalizeWanIp(tunnelIpRaw) ?? normalizeWanIp(normalized.neighborIp);
    const isDown = DOWN_OR_DEGRADED_STATE_RE.test(logdesc);
    const isUp = !isDown && UP_OR_RECOVERY_STATE_RE.test(logdesc);
    const flaps = isDown ? 1 : 0;
    const deviceAliases = collectUniqueStrings([
      normalized.host,
      row.host,
      row.device,
      vd,
      site,
    ]);
    const ifaceAliases = collectUniqueStrings([iface, transport]);
    const dstAliases = collectUniqueStrings([
      remoteSystemIp,
      normalizeWanIp(tunnelIpRaw),
      normalizeWanIp(normalized.neighborIp),
    ]);

    const nativeDetails: string[] = [
      `sourcetype: ${sourcetype || "fortigate_event"}`,
      `logid: ${logid}`,
      `logdesc: ${logdesc}`,
    ];
    if (iface) nativeDetails.push(`interface: ${iface}`);
    if (vd) nativeDetails.push(`vd: ${vd}`);
    if (remoteSystemIp) nativeDetails.push(`tunnelip: ${remoteSystemIp}`);

    return {
      sourceFamily: "fortigate_sdwan",
      sourceLabel: SOURCE_FAMILY_LABELS.fortigate_sdwan,
      sourcetype: sourcetype || "fortigate_event",
      timestamp: normalized.timestamp,
      site,
      transport,
      tunnelName: iface,
      device: normalized.host,
      ...(remoteSystemIp ? { remoteSystemIp } : {}),
      state: isDown ? "down" : isUp ? "up" : "sla-event",
      flaps,
      isSyslogStateEvent: true,
      ...(deviceAliases.length ? { deviceAliases } : {}),
      ...(ifaceAliases.length ? { ifaceAliases } : {}),
      ...(dstAliases.length ? { dstAliases } : {}),
      isStateChangeEvent: true,
      stateChangeKind: isDown ? "attention" : isUp ? "ok" : "info",
      nativeReason: logdesc,
      nativeDetails,
    };
  }

  return undefined;
}

export function formatSlaValue(value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) return "Not covered";
  return value < 10 && value % 1 !== 0
    ? value.toFixed(1)
    : String(Math.round(value * 10) / 10);
}

function buildSparklineBuckets(
  events: readonly NormalizedWanTunnelEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedWanTunnelEvent) => number | undefined,
  mode: "max" | "sum",
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const vals = new Array<number>(buckets).fill(0);
  const seen = new Array<boolean>(buckets).fill(false);
  for (const ev of events) {
    const val = extract(ev);
    if (val === undefined) continue;
    const ts = ev.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    if (mode === "max") {
      vals[idx] = seen[idx] ? Math.max(vals[idx], val) : val;
    } else {
      vals[idx] += val;
    }
    seen[idx] = true;
  }
  const activeBuckets = seen.filter(Boolean).length;
  return activeBuckets >= 2 ? vals : [];
}

const UNSUPPORTED_SRC_FILTER_FAMILIES = new Set<WanTunnelsSourceFamily>([
  "pan_vpn",
  "fortigate_sdwan",
  "aruba_wan",
]);

const UNQUALIFIED_WAN_FAMILIES = new Set<WanTunnelsSourceFamily>([
  "aruba_edgeconnect",
  "aruba_wan",
]);

const SRC_UNSUPPORTED_DETAIL_MARKER = "local IP (src) filtering is not covered";

function isSrcUnsupportedOutcome(outcome: ProtocolSourceOutcome): boolean {
  return (
    outcome.state === "partial" &&
    !outcome.capped &&
    Boolean(outcome.detail?.includes(SRC_UNSUPPORTED_DETAIL_MARKER))
  );
}

function buildSparklineFromSamples(
  samples: readonly { timestamp: number; value: number }[],
  earliest: number,
  latest: number,
  mode: "max" | "sum",
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const vals = new Array<number>(buckets).fill(0);
  const seen = new Array<boolean>(buckets).fill(false);
  for (const sample of samples) {
    const ts = sample.timestamp || earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    if (mode === "max") {
      vals[idx] = seen[idx] ? Math.max(vals[idx], sample.value) : sample.value;
    } else {
      vals[idx] += sample.value;
    }
    seen[idx] = true;
  }
  const activeBuckets = seen.filter(Boolean).length;
  return activeBuckets >= 2 ? vals : [];
}

/**
 * Pure aggregation of normalized WAN tunnel / SLA events into Overview rows,
 * KPI tiles, Site × Transport HeatMatrix, SwimlaneTimeline, and plain-language verdict.
 */
export function buildWanTunnelsAnalysis(options: {
  events: readonly { event: NormalizedWanTunnelEvent; indexName: string }[];
  thresholds: ResolvedWanTunnelsThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  unsearchedSrcFamilies?: readonly WanTunnelsSourceFamily[];
}): WanTunnelsInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    unsearchedSrcFamilies = [],
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const srcUnsupportedOutcomes = outcomes.filter(isSrcUnsupportedOutcome);
  const anySrcUnsupported =
    unsearchedSrcFamilies.length > 0 || srcUnsupportedOutcomes.length > 0;
  const isCapped = capped || outcomes.some((o) => Boolean(o.capped));
  const anyCappedOutcome =
    isCapped ||
    outcomes.some((o) => o.state === "partial" && !isSrcUnsupportedOutcome(o));
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial = anyPartialOutcome || isCapped || anyDegraded;
  const allUnqualified =
    events.length > 0 &&
    events.every(({ event }) =>
      UNQUALIFIED_WAN_FAMILIES.has(event.sourceFamily),
    );

  const unsearchedSrcLabels = [
    ...new Set(unsearchedSrcFamilies.map((f) => SOURCE_FAMILY_LABELS[f])),
  ];
  const unsearchedSrcSummary = unsearchedSrcLabels.length
    ? unsearchedSrcLabels.join(", ")
    : "sources without local IP coverage";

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
    if (anyCappedOutcome) {
      return {
        verdict:
          "Search hit row cap before WAN tunnel activity could be confirmed.",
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
          "Search hit row cap with zero matching WAN tunnel events; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (anySrcUnsupported) {
      const anySearched = outcomes.some((o) => o.state === "complete");
      const reason = `Local IP (src) filtering is not covered for ${unsearchedSrcSummary}; not searched.`;
      return {
        verdict: anySearched
          ? `No matching WAN tunnel events observed in searched sources; ${unsearchedSrcSummary} not searched (local IP filtering not covered).`
          : reason,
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
        bannerState: "partial",
        bannerReason: reason,
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "No WAN tunnel SLA or state events observed in configured sources.",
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
        "No matching WAN tunnel SLA or state events observed in configured sources for this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    id: string;
    site: string;
    transport: string;
    tunnelName: string;
    sourceFamily: WanTunnelsSourceFamily;
    sourceLabel: string;
    indexName: string;
    events: NormalizedWanTunnelEvent[];
  }

  const groups = new Map<string, GroupBucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeWanTunnelRowId(
      ev.site,
      ev.transport,
      ev.tunnelName,
      ev.sourceFamily,
      entry.indexName,
    );
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
    } else {
      groups.set(id, {
        id,
        site: ev.site,
        transport: ev.transport,
        tunnelName: ev.tunnelName,
        sourceFamily: ev.sourceFamily,
        sourceLabel: ev.sourceLabel,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const flapSamples: { timestamp: number; value: number }[] = [];
  const transitionEventSet = new Set<NormalizedWanTunnelEvent>();
  const rows: WanTunnelRow[] = [];

  for (const group of groups.values()) {
    const orderedEvents = [...group.events].sort(
      (a, b) => a.timestamp - b.timestamp,
    );
    const losses = orderedEvents
      .map((e) => e.lossPct)
      .filter((v): v is number => v !== undefined);
    const latencies = orderedEvents
      .map((e) => e.latencyMs)
      .filter((v): v is number => v !== undefined);
    const jitters = orderedEvents
      .map((e) => e.jitterMs)
      .filter((v): v is number => v !== undefined);

    // Group counter & state sequences per device+local+remote+sourcetype so
    // multi-peer/multi-sourcetype tunnels do not interleave independent counters,
    // and treat counter decreases as counter resets (adding `curr` since reset).
    const eventsByDevice = new Map<string, NormalizedWanTunnelEvent[]>();
    for (const ev of orderedEvents) {
      const devKey = `${ev.device}\0${ev.localSystemIp ?? ""}\0${ev.remoteSystemIp ?? ""}\0${ev.sourcetype}`;
      const list = eventsByDevice.get(devKey) ?? [];
      list.push(ev);
      eventsByDevice.set(devKey, list);
    }

    let counterDeltaSum = 0;
    let hasCounterDelta = false;
    for (const devEvents of eventsByDevice.values()) {
      const devCounters = devEvents.filter((e) => e.flapCounter !== undefined);
      if (!devCounters.length) continue;
      if (devCounters.length === 1) {
        if (devCounters[0].flapCounter === 0) {
          hasCounterDelta = true;
          flapSamples.push({ timestamp: devCounters[0].timestamp, value: 0 });
        }
        continue;
      }
      hasCounterDelta = true;
      let prevCounter = devCounters[0].flapCounter!;
      flapSamples.push({ timestamp: devCounters[0].timestamp, value: 0 });
      for (let i = 1; i < devCounters.length; i += 1) {
        const ev = devCounters[i];
        const curr = ev.flapCounter!;
        if (curr > prevCounter) {
          const delta = curr - prevCounter;
          counterDeltaSum += delta;
          flapSamples.push({ timestamp: ev.timestamp, value: delta });
          transitionEventSet.add(ev);
        } else if (curr < prevCounter) {
          // Counter reset: add flaps recorded since reset (`curr`)
          counterDeltaSum += curr;
          flapSamples.push({ timestamp: ev.timestamp, value: curr });
          if (curr > 0) {
            transitionEventSet.add(ev);
          }
        } else {
          flapSamples.push({ timestamp: ev.timestamp, value: 0 });
        }
        prevCounter = curr;
      }
    }
    const counterDelta = hasCounterDelta ? counterDeltaSum : undefined;

    const hasSyslog = orderedEvents.some((e) => e.isSyslogStateEvent);
    let transitionFlaps: number | undefined;
    if (hasSyslog) {
      let syslogFlaps = 0;
      for (const devEvents of eventsByDevice.values()) {
        let inDownState = false;
        for (const ev of devEvents) {
          if (!ev.isSyslogStateEvent) continue;
          const isDown = Boolean(
            ev.state && DOWN_OR_DEGRADED_STATE_RE.test(ev.state),
          );
          const isUp =
            !isDown &&
            Boolean(ev.state && UP_OR_RECOVERY_STATE_RE.test(ev.state));
          if (isDown) {
            if (!inDownState) {
              syslogFlaps += 1;
              inDownState = true;
              flapSamples.push({ timestamp: ev.timestamp, value: 1 });
              transitionEventSet.add(ev);
            }
          } else if (isUp) {
            inDownState = false;
            flapSamples.push({ timestamp: ev.timestamp, value: 0 });
            transitionEventSet.add(ev);
          } else {
            flapSamples.push({ timestamp: ev.timestamp, value: 0 });
          }
        }
      }
      transitionFlaps = syslogFlaps;
    } else {
      let pollFlapsTotal = 0;
      let hasPollFlaps = false;
      for (const devEvents of eventsByDevice.values()) {
        const statePolls = devEvents.filter((e) => e.state !== undefined);
        if (statePolls.length < 2) continue;
        hasPollFlaps = true;
        let prevState: "up" | "down" | undefined;
        for (const ev of statePolls) {
          const isDown = DOWN_OR_DEGRADED_STATE_RE.test(ev.state!);
          const isUp = !isDown && UP_OR_RECOVERY_STATE_RE.test(ev.state!);
          if (prevState === "up" && isDown) {
            pollFlapsTotal += 1;
            flapSamples.push({ timestamp: ev.timestamp, value: 1 });
            transitionEventSet.add(ev);
          } else {
            if (prevState === "down" && isUp) {
              transitionEventSet.add(ev);
            }
            flapSamples.push({ timestamp: ev.timestamp, value: 0 });
          }
          if (isDown) prevState = "down";
          else if (isUp) prevState = "up";
        }
      }
      if (hasPollFlaps) {
        transitionFlaps = pollFlapsTotal;
      }
    }

    const lossPct = losses.length ? Math.max(...losses) : undefined;
    const latencyMs = latencies.length ? Math.max(...latencies) : undefined;
    const jitterMs = jitters.length ? Math.max(...jitters) : undefined;
    const flapCount =
      counterDelta !== undefined && transitionFlaps !== undefined
        ? Math.max(counterDelta, transitionFlaps)
        : (counterDelta ?? transitionFlaps);

    const hasPrimarySla =
      lossPct !== undefined ||
      latencyMs !== undefined ||
      jitterMs !== undefined;
    const hasDownState = group.events.some(
      (e) => e.state && DOWN_OR_DEGRADED_STATE_RE.test(e.state),
    );

    const reasons: string[] = [];
    if (lossPct !== undefined && lossPct >= thresholds.lossWarnPct) {
      reasons.push(
        `Loss ${formatSlaValue(lossPct)}% (≥ ${thresholds.lossWarnPct}%)`,
      );
    }
    if (latencyMs !== undefined && latencyMs >= thresholds.latencyWarnMs) {
      reasons.push(
        `Latency ${formatSlaValue(latencyMs)} ms (≥ ${thresholds.latencyWarnMs} ms)`,
      );
    }
    if (jitterMs !== undefined && jitterMs >= thresholds.jitterWarnMs) {
      reasons.push(
        `Jitter ${formatSlaValue(jitterMs)} ms (≥ ${thresholds.jitterWarnMs} ms)`,
      );
    }
    if (flapCount !== undefined && flapCount >= thresholds.flapWarnCount) {
      reasons.push(
        `${formatCount(flapCount)} ${flapCount === 1 ? "flap" : "flaps"} (≥ ${thresholds.flapWarnCount})`,
      );
    }
    if (hasDownState && (!flapCount || flapCount < thresholds.flapWarnCount)) {
      const downReason = group.events.find((e) => e.nativeReason)?.nativeReason;
      reasons.push(downReason ?? "Tunnel state degraded");
    }

    const attention = reasons.length > 0;
    let status: ProtocolStatus;
    if (attention) {
      status = "attention";
    } else if (!hasPrimarySla) {
      status = "not_covered";
      const observedStates = [
        ...new Set(
          group.events
            .map((e) => e.state)
            .filter((s): s is string => Boolean(s)),
        ),
      ];
      reasons.push(
        observedStates.length
          ? `Primary SLA metrics (loss, latency, jitter) not collected; state is ${observedStates.join(", ")}.`
          : "Primary SLA metrics (loss, latency, jitter) not collected by this source.",
      );
    } else if (anyPartial || UNQUALIFIED_WAN_FAMILIES.has(group.sourceFamily)) {
      status = "unknown";
    } else {
      status = "ok";
    }

    const devices = [...new Set(group.events.map((e) => e.device))];
    const localSystemIps = [
      ...new Set(
        group.events
          .map((e) => e.localSystemIp)
          .filter((ip): ip is string => Boolean(ip)),
      ),
    ];
    const remoteSystemIps = [
      ...new Set(
        group.events
          .map((e) => e.remoteSystemIp)
          .filter((ip): ip is string => Boolean(ip)),
      ),
    ];
    const siteFieldEvents = group.events.filter(
      (e) => e.siteFields !== undefined,
    );
    const siteFields = siteFieldEvents.length
      ? siteFieldEvents.some((e) => e.siteFields!.length === 0)
        ? []
        : [...new Set(siteFieldEvents.flatMap((e) => e.siteFields!))]
      : undefined;
    const transportFieldEvents = group.events.filter(
      (e) => e.transportFields !== undefined,
    );
    const transportFields = transportFieldEvents.length
      ? transportFieldEvents.some((e) => e.transportFields!.length === 0)
        ? []
        : [...new Set(transportFieldEvents.flatMap((e) => e.transportFields!))]
      : undefined;
    const primaryLocalIp = localSystemIps[0];
    const localIpFieldEvents = primaryLocalIp
      ? group.events.filter(
          (e) => e.localSystemIp === primaryLocalIp && e.localIpFields?.length,
        )
      : [];
    const localIpFields = localIpFieldEvents.length
      ? [...new Set(localIpFieldEvents.flatMap((e) => e.localIpFields!))]
      : undefined;
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);
    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);

    rows.push({
      id: group.id,
      attention,
      site: group.site,
      transport: group.transport,
      tunnelName: group.tunnelName,
      sourceFamily: group.sourceFamily,
      sourceLabel: group.sourceLabel,
      ...(lossPct !== undefined ? { lossPct } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      ...(jitterMs !== undefined ? { jitterMs } : {}),
      ...(flapCount !== undefined ? { flapCount } : {}),
      status,
      reasons,
      devices,
      localSystemIps,
      remoteSystemIps,
      ...(siteFields !== undefined ? { siteFields } : {}),
      ...(transportFields !== undefined ? { transportFields } : {}),
      ...(localIpFields !== undefined ? { localIpFields } : {}),
      sourcetypes,
      nativeDetails,
      indexName: group.indexName,
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  // Sort: SLA breaches first (attention), then not_covered, then ok;
  // within tier, highest loss -> latency -> jitter -> flaps -> site -> transport
  const statusRank: Record<ProtocolStatus, number> = {
    attention: 0,
    unknown: 1,
    not_covered: 2,
    none_observed: 3,
    ok: 4,
  };
  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    if (statusRank[a.status] !== statusRank[b.status]) {
      return statusRank[a.status] - statusRank[b.status];
    }
    const lossDiff = (b.lossPct ?? -1) - (a.lossPct ?? -1);
    if (lossDiff !== 0) return lossDiff;
    const latDiff = (b.latencyMs ?? -1) - (a.latencyMs ?? -1);
    if (latDiff !== 0) return latDiff;
    const jitDiff = (b.jitterMs ?? -1) - (a.jitterMs ?? -1);
    if (jitDiff !== 0) return jitDiff;
    const flapDiff = (b.flapCount ?? -1) - (a.flapCount ?? -1);
    if (flapDiff !== 0) return flapDiff;
    return (
      a.site.localeCompare(b.site) ||
      a.transport.localeCompare(b.transport) ||
      a.tunnelName.localeCompare(b.tunnelName)
    );
  });

  // KPI strip (<= 4 tiles, one metric per tile, readable units)
  const allEvents = events.map((e) => e.event);
  const breachedRows = rows.filter((r) => r.attention);
  const coveredRows = rows.filter((r) => r.status !== "not_covered");

  const lossValues = rows
    .map((r) => r.lossPct)
    .filter((v): v is number => v !== undefined);
  const latencyValues = rows
    .map((r) => r.latencyMs)
    .filter((v): v is number => v !== undefined);
  const flapValues = rows
    .map((r) => r.flapCount)
    .filter((v): v is number => v !== undefined);

  const peakLoss = lossValues.length ? Math.max(...lossValues) : undefined;
  const peakLatency = latencyValues.length
    ? Math.max(...latencyValues)
    : undefined;
  const totalFlaps = flapValues.length
    ? flapValues.reduce((a, b) => a + b, 0)
    : undefined;

  const breachSpark = buildSparklineBuckets(
    allEvents,
    earliest,
    latest,
    (ev) =>
      (ev.lossPct !== undefined && ev.lossPct >= thresholds.lossWarnPct) ||
      (ev.latencyMs !== undefined &&
        ev.latencyMs >= thresholds.latencyWarnMs) ||
      (ev.jitterMs !== undefined && ev.jitterMs >= thresholds.jitterWarnMs) ||
      transitionEventSet.has(ev) ||
      Boolean(ev.state && DOWN_OR_DEGRADED_STATE_RE.test(ev.state))
        ? 1
        : 0,
    "sum",
  );
  const lossSpark = buildSparklineBuckets(
    allEvents,
    earliest,
    latest,
    (ev) => ev.lossPct,
    "max",
  );
  const latencySpark = buildSparklineBuckets(
    allEvents,
    earliest,
    latest,
    (ev) => ev.latencyMs,
    "max",
  );
  const flapSpark = buildSparklineFromSamples(
    flapSamples,
    earliest,
    latest,
    "sum",
  );

  const capPrefix = isCapped ? "≥ " : "";
  const capHintSuffix = isCapped ? " (lower bound; sample capped)" : "";
  const lossRowsAllUnqualified =
    lossValues.length > 0 &&
    rows
      .filter((r) => r.lossPct !== undefined)
      .every((r) => UNQUALIFIED_WAN_FAMILIES.has(r.sourceFamily));
  const latencyRowsAllUnqualified =
    latencyValues.length > 0 &&
    rows
      .filter((r) => r.latencyMs !== undefined)
      .every((r) => UNQUALIFIED_WAN_FAMILIES.has(r.sourceFamily));
  const flapRowsAllUnqualified =
    flapValues.length > 0 &&
    rows
      .filter((r) => r.flapCount !== undefined)
      .every((r) => UNQUALIFIED_WAN_FAMILIES.has(r.sourceFamily));

  const kpis: ProtocolKpi[] = [
    {
      id: "breached-tunnels",
      label: "SLA Breaches",
      value:
        coveredRows.length === 0 && breachedRows.length === 0
          ? "Not covered"
          : `${capPrefix}${formatCount(breachedRows.length)}`,
      ...(coveredRows.length > 0 || breachedRows.length > 0
        ? { unit: breachedRows.length === 1 ? "tunnel" : "tunnels" }
        : {}),
      status:
        breachedRows.length > 0
          ? "attention"
          : coveredRows.length > 0
            ? anyPartial || allUnqualified
              ? "unknown"
              : "ok"
            : "not_covered",
      ...(isCapped
        ? { hint: `Tunnels breaching SLA thresholds${capHintSuffix}` }
        : {}),
      ...(breachSpark.length ? { sparkline: breachSpark } : {}),
    },
    {
      id: "peak-loss",
      label: "Peak Loss",
      value:
        peakLoss !== undefined
          ? `${capPrefix}${formatSlaValue(peakLoss)}`
          : "Not covered",
      ...(peakLoss !== undefined ? { unit: "%" } : {}),
      status:
        peakLoss === undefined
          ? "not_covered"
          : peakLoss >= thresholds.lossWarnPct
            ? "attention"
            : anyPartial || lossRowsAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped && peakLoss !== undefined
        ? { hint: `Peak packet loss observed${capHintSuffix}` }
        : {}),
      ...(lossSpark.length ? { sparkline: lossSpark } : {}),
    },
    {
      id: "peak-latency",
      label: "Peak Latency",
      value:
        peakLatency !== undefined
          ? `${capPrefix}${formatSlaValue(peakLatency)}`
          : "Not covered",
      ...(peakLatency !== undefined ? { unit: "ms" } : {}),
      status:
        peakLatency === undefined
          ? "not_covered"
          : peakLatency >= thresholds.latencyWarnMs
            ? "attention"
            : anyPartial || latencyRowsAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped && peakLatency !== undefined
        ? { hint: `Peak tunnel latency observed${capHintSuffix}` }
        : {}),
      ...(latencySpark.length ? { sparkline: latencySpark } : {}),
    },
    {
      id: "tunnel-flaps",
      label: "Tunnel Flaps",
      value:
        totalFlaps !== undefined
          ? `${capPrefix}${formatCount(totalFlaps)}`
          : "Not covered",
      ...(totalFlaps !== undefined
        ? { unit: totalFlaps === 1 ? "flap" : "flaps" }
        : {}),
      status:
        totalFlaps === undefined
          ? "not_covered"
          : totalFlaps >= thresholds.flapWarnCount
            ? "attention"
            : anyPartial || flapRowsAllUnqualified
              ? "unknown"
              : "ok",
      ...(isCapped && totalFlaps !== undefined
        ? { hint: `Tunnel flap count observed${capHintSuffix}` }
        : {}),
      ...(flapSpark.length ? { sparkline: flapSpark } : {}),
    },
  ];

  // Matrix: Site × Transport/Tunnel color
  const siteOrder = new Map<
    string,
    {
      attention: boolean;
      worstLoss: number;
      worstLatency: number;
      flaps: number;
    }
  >();
  const transportOrder = new Map<
    string,
    { attentionCount: number; count: number }
  >();
  for (const r of rows) {
    const s = siteOrder.get(r.site) ?? {
      attention: false,
      worstLoss: -1,
      worstLatency: -1,
      flaps: 0,
    };
    s.attention = s.attention || r.attention;
    s.worstLoss = Math.max(s.worstLoss, r.lossPct ?? -1);
    s.worstLatency = Math.max(s.worstLatency, r.latencyMs ?? -1);
    s.flaps += r.flapCount ?? 0;
    siteOrder.set(r.site, s);

    const t = transportOrder.get(r.transport) ?? {
      attentionCount: 0,
      count: 0,
    };
    if (r.attention) t.attentionCount += 1;
    t.count += 1;
    transportOrder.set(r.transport, t);
  }

  const matrixRows = [...siteOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].worstLoss - a[1].worstLoss ||
        b[1].worstLatency - a[1].worstLatency ||
        b[1].flaps - a[1].flaps ||
        a[0].localeCompare(b[0]),
    )
    .map(([site]) => site);
  const matrixCols = [...transportOrder.entries()]
    .sort(
      (a, b) =>
        b[1].attentionCount - a[1].attentionCount ||
        b[1].count - a[1].count ||
        a[0].localeCompare(b[0]),
    )
    .map(([transport]) => transport);

  const cellGroups = new Map<string, WanTunnelRow[]>();
  for (const r of rows) {
    const key = `${r.site}\0${r.transport}`;
    const list = cellGroups.get(key) ?? [];
    list.push(r);
    cellGroups.set(key, list);
  }

  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellGroups.values()) {
    const lead = groupRows[0];
    const hasAttention = groupRows.some((r) => r.attention);
    const hasUnknown = groupRows.some((r) => r.status === "unknown");
    const hasOk = groupRows.some((r) => r.status === "ok");
    const cellStatus: ProtocolStatus = hasAttention
      ? "attention"
      : hasUnknown
        ? "unknown"
        : hasOk
          ? "ok"
          : "not_covered";

    let cellValue: string;
    if (cellStatus === "attention") {
      if (
        lead.lossPct !== undefined &&
        lead.lossPct >= thresholds.lossWarnPct
      ) {
        cellValue = `Loss ${formatSlaValue(lead.lossPct)}%`;
      } else if (
        lead.latencyMs !== undefined &&
        lead.latencyMs >= thresholds.latencyWarnMs
      ) {
        cellValue = `Latency ${formatSlaValue(lead.latencyMs)} ms`;
      } else if (
        lead.jitterMs !== undefined &&
        lead.jitterMs >= thresholds.jitterWarnMs
      ) {
        cellValue = `Jitter ${formatSlaValue(lead.jitterMs)} ms`;
      } else if (
        lead.flapCount !== undefined &&
        lead.flapCount >= thresholds.flapWarnCount
      ) {
        cellValue = `${formatCount(lead.flapCount)} ${lead.flapCount === 1 ? "flap" : "flaps"}`;
      } else {
        cellValue = "Degraded";
      }
    } else if (cellStatus === "ok" || cellStatus === "unknown") {
      if (lead.latencyMs !== undefined) {
        cellValue = `${formatSlaValue(lead.latencyMs)} ms`;
      } else if (lead.lossPct !== undefined) {
        cellValue = `${formatSlaValue(lead.lossPct)}%`;
      } else if (lead.jitterMs !== undefined) {
        cellValue = `${formatSlaValue(lead.jitterMs)} ms`;
      } else if (lead.flapCount !== undefined) {
        cellValue = `${formatCount(lead.flapCount)} ${lead.flapCount === 1 ? "flap" : "flaps"}`;
      } else {
        cellValue = "Unverified";
      }
    } else {
      cellValue = "Not covered";
    }

    matrixCells.push({
      row: lead.site,
      col: lead.transport,
      status: cellStatus,
      value: cellValue,
      count: groupRows.length,
      detail: groupRows
        .map((r) => `${r.tunnelName}: ${r.reasons[0] ?? "Within SLA"}`)
        .join("; "),
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline of flaps / SLA state changes
  const timelineCandidates = events.filter(({ event }) => {
    if (event.timestamp <= 0) return false;
    if (transitionEventSet.has(event) || event.isStateChangeEvent) return true;
    return (
      (event.lossPct !== undefined &&
        event.lossPct >= thresholds.lossWarnPct) ||
      (event.latencyMs !== undefined &&
        event.latencyMs >= thresholds.latencyWarnMs) ||
      (event.jitterMs !== undefined &&
        event.jitterMs >= thresholds.jitterWarnMs)
    );
  });

  const timelineEvents: ProtocolTimelineEvent[] = timelineCandidates
    .slice(0, 64)
    .map(({ event, indexName }, idx) => {
      const rowId = makeWanTunnelRowId(
        event.site,
        event.transport,
        event.tunnelName,
        event.sourceFamily,
        indexName,
      );
      const isBreach =
        (event.lossPct !== undefined &&
          event.lossPct >= thresholds.lossWarnPct) ||
        (event.latencyMs !== undefined &&
          event.latencyMs >= thresholds.latencyWarnMs) ||
        (event.jitterMs !== undefined &&
          event.jitterMs >= thresholds.jitterWarnMs) ||
        event.stateChangeKind === "attention";
      const kind: ProtocolTimelineEvent["kind"] = isBreach
        ? "attention"
        : event.stateChangeKind;

      const labelParts: string[] = [event.tunnelName];
      if (event.nativeReason) {
        labelParts.push(event.nativeReason);
      } else if (
        event.lossPct !== undefined &&
        event.lossPct >= thresholds.lossWarnPct
      ) {
        labelParts.push(`loss ${formatSlaValue(event.lossPct)}%`);
      } else if (
        event.latencyMs !== undefined &&
        event.latencyMs >= thresholds.latencyWarnMs
      ) {
        labelParts.push(`latency ${formatSlaValue(event.latencyMs)} ms`);
      } else if (
        event.jitterMs !== undefined &&
        event.jitterMs >= thresholds.jitterWarnMs
      ) {
        labelParts.push(`jitter ${formatSlaValue(event.jitterMs)} ms`);
      }

      return {
        id: `${rowId}\u001f${idx}`,
        lane: `${event.site} · ${event.transport}`,
        timestamp: event.timestamp,
        kind,
        label: labelParts.join(" — "),
        detail: `${event.sourceLabel} (${shortenDeviceLabel(event.device)})`,
      };
    });

  // Plain-language verdict above the fold (no threshold numbers in verdict)
  let verdict: string;
  let verdictStatus: ProtocolStatus;
  const tunnelNoun = rows.length === 1 ? "WAN tunnel" : "WAN tunnels";

  if (breachedRows.length > 0) {
    const highlights: string[] = [];
    for (const r of breachedRows.slice(0, 2)) {
      if (r.lossPct !== undefined && r.lossPct >= thresholds.lossWarnPct) {
        highlights.push(
          `${formatSlaValue(r.lossPct)}% loss on ${r.site} ${r.transport}`,
        );
      } else if (
        r.latencyMs !== undefined &&
        r.latencyMs >= thresholds.latencyWarnMs
      ) {
        highlights.push(
          `${formatSlaValue(r.latencyMs)} ms latency on ${r.site} ${r.transport}`,
        );
      } else if (
        r.jitterMs !== undefined &&
        r.jitterMs >= thresholds.jitterWarnMs
      ) {
        highlights.push(
          `${formatSlaValue(r.jitterMs)} ms jitter on ${r.site} ${r.transport}`,
        );
      } else if (
        r.flapCount !== undefined &&
        r.flapCount >= thresholds.flapWarnCount
      ) {
        highlights.push(
          `${formatCount(r.flapCount)} ${r.flapCount === 1 ? "flap" : "flaps"} on ${r.site} ${r.transport}`,
        );
      } else {
        highlights.push(`degraded state on ${r.site} ${r.transport}`);
      }
    }
    verdict = `${breachedRows.length} of ${rows.length} ${tunnelNoun} need attention: ${highlights.join(" and ")}.`;
    verdictStatus = "attention";
  } else if (coveredRows.length > 0) {
    const uncoveredCount = rows.length - coveredRows.length;
    verdict =
      uncoveredCount > 0
        ? `${coveredRows.length} measured ${coveredRows.length === 1 ? "tunnel is" : "tunnels are"} within SLA bounds; ${uncoveredCount} lack primary SLA metrics.`
        : `All ${rows.length} measured ${tunnelNoun} are within SLA bounds.`;
    verdictStatus = "ok";
  } else {
    verdict = `${rows.length} ${tunnelNoun} observed without loss, latency, or jitter SLA metrics.`;
    verdictStatus = "not_covered";
  }

  const anyUnqualified = rows.some((r) =>
    UNQUALIFIED_WAN_FAMILIES.has(r.sourceFamily),
  );
  if (allUnqualified && verdictStatus === "ok") {
    verdictStatus = "unknown";
  }
  if (anyUnqualified && !verdict.toLowerCase().includes("unqualified")) {
    verdict = `${verdict.replace(/\.$/, "")}; selected Aruba source remains unqualified pending Splunkbase verification.`;
  }

  const degradedForSources = anyDegraded || anyCappedOutcome;
  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    degradedForSources,
    outcomes,
  ));

  if (anySrcUnsupported) {
    if (verdictStatus === "ok") {
      verdictStatus = "attention";
    }
    verdict = `${verdict.replace(/\.$/, "")}; ${unsearchedSrcSummary} not searched (local IP filtering not covered).`;
  }

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : coveredRows.length === 0 && breachedRows.length === 0
      ? "not_covered"
      : allUnqualified
        ? "unknown"
        : "ok";
  const activeCount = outcomes.filter(
    (o) =>
      o.state === "complete" ||
      (o.state === "partial" && !isSrcUnsupportedOutcome(o)),
  ).length;
  const coverageLabel = `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); WAN tunnel visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); WAN tunnel visibility is incomplete.`
      : anyCappedOutcome
        ? "Sample capped at 256 rows — narrow the UTC window or filter."
        : `${unsearchedSrcSummary} not searched because local IP (src) filtering is not covered by those sources.`;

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

export interface InvestigateWanTunnelsOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

function resolveSourcesForProfile(
  thresholds: ResolvedWanTunnelsThresholds,
): WanTunnelsSourceFamily[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  return ["catalyst_sdwan", "meraki", "pan_vpn", "fortigate_sdwan"];
}

function buildSearchForFamily(options: {
  family: WanTunnelsSourceFamily;
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  switch (options.family) {
    case "catalyst_sdwan":
      return buildCatalystSdwanSearch(options);
    case "meraki":
      return buildMerakiWanSearch(options);
    case "pan_vpn":
      return buildPanVpnSearch(options);
    case "fortigate_sdwan":
      return buildFortigateSdwanSearch(options);
    case "aruba_edgeconnect":
      return buildArubaEdgeconnectSearch(options);
    case "aruba_wan":
      return buildArubaWanSearch(options);
  }
}

function matchesEndpointCandidates(
  candidates: readonly (string | undefined)[],
  target: string,
): boolean {
  const normTarget = (normalizeWanIp(target) ?? target).trim().toLowerCase();
  return candidates.some((c) => c && c.trim().toLowerCase() === normTarget);
}

function matchesWanFilter(
  ev: NormalizedWanTunnelEvent,
  filter?: ProtocolFilter,
): boolean {
  if (!filter) return true;
  const srcPool = [ev.localSystemIp, ...(ev.srcAliases ?? [])];
  const dstPool = [ev.remoteSystemIp, ...(ev.dstAliases ?? [])];
  if (filter.bidirectional) {
    if (filter.src && filter.dst) {
      const fwd =
        matchesEndpointCandidates(srcPool, filter.src) &&
        matchesEndpointCandidates(dstPool, filter.dst);
      const rev =
        matchesEndpointCandidates(srcPool, filter.dst) &&
        matchesEndpointCandidates(dstPool, filter.src);
      if (!fwd && !rev) return false;
    } else if (filter.src || filter.dst) {
      const target = (filter.src ?? filter.dst)!;
      if (!matchesEndpointCandidates([...srcPool, ...dstPool], target)) {
        return false;
      }
    }
  } else {
    if (filter.src && !matchesEndpointCandidates(srcPool, filter.src)) {
      return false;
    }
    if (filter.dst && !matchesEndpointCandidates(dstPool, filter.dst)) {
      return false;
    }
  }
  if (filter.device) {
    const dev = filter.device.toLowerCase();
    const devicePool = [ev.device, ev.site, ...(ev.deviceAliases ?? [])];
    if (!devicePool.some((d) => d.toLowerCase().includes(dev))) return false;
  }
  if (filter.iface) {
    const iface = filter.iface.toLowerCase();
    const ifacePool = [ev.transport, ev.tunnelName, ...(ev.ifaceAliases ?? [])];
    if (!ifacePool.some((i) => i.toLowerCase().includes(iface))) return false;
  }
  return true;
}

/**
 * Executes the on-demand WAN Tunnels & SLA investigation across configured
 * `wan_tunnels` profiles, rechecking the `adm_protocol_profiles` fingerprint
 * so stale configuration cannot pass.
 */
export async function investigateWanTunnels(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateWanTunnelsOptions = {},
): Promise<WanTunnelsInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "wan_tunnels",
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
      bannerReason: `No wan_tunnels profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: { event: NormalizedWanTunnelEvent; indexName: string }[] =
      [];
    const unsearchedSrcFamilies: WanTunnelsSourceFamily[] = [];
    let capped = false;
    const primaryThresholds = resolveWanTunnelsThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveWanTunnelsThresholds(profile);
      const families = resolveSourcesForProfile(thresholds);

      for (const family of families) {
        signal.throwIfAborted();
        if (
          request.filter?.src &&
          UNSUPPORTED_SRC_FILTER_FAMILIES.has(family)
        ) {
          outcomes.push({
            source: profile.source,
            profile: profile.id,
            state: "partial",
            capped: false,
            detail: `${SOURCE_FAMILY_LABELS[family]} not searched: ${SRC_UNSUPPORTED_DETAIL_MARKER}.`,
            ...(profile.sharedIndexScopes?.length
              ? { sharedIndexScopes: profile.sharedIndexScopes }
              : {}),
          });
          unsearchedSrcFamilies.push(family);
          continue;
        }
        const spl = buildSearchForFamily({
          family,
          index: profile.index,
          filter: request.filter,
          maxRows: 256,
        });
        const res = await runBoundedProtocolSearch(client, {
          lens: "wan_tunnels",
          profile,
          spl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          signal,
          keySuffix: family,
        });
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeWanTunnelsRow(row, family);
          if (norm && matchesWanFilter(norm, request.filter)) {
            collected.push({ event: norm, indexName: profile.index });
          }
        }
      }
    }

    return buildWanTunnelsAnalysis({
      events: collected,
      thresholds: primaryThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      unsearchedSrcFamilies,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    wan_tunnels: validateWanTunnelsExtra,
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
 * Hub "Check all" summary runner for `wan_tunnels`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeWanTunnels(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateWanTunnelsOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateWanTunnels(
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
    lens: "wan_tunnels",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
