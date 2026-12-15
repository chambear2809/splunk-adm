import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
import type { SearchClient } from "../../../data/searchClient";
import {
  ARISTA_1918_SCHEMA_QUALIFIED,
  EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS,
  SFLOW_SOURCETYPE,
} from "../../../data/sflowProfile";
import {
  buildSyslogStateSearch,
  normalizeSyslogRow,
  type AllowedSyslogSourcetype,
  type NormalizedStateEvent,
} from "../../shared/adapters/nxosSyslog";
import type {
  BaseProtocolProfile,
  LensProfileValidator,
  ProtocolConfiguration,
  ProtocolDistributionMetric,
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
  buildBoundedMstatsSummarySpl,
  buildBoundedMstatsTrendSpl,
  clampNonNegativeRate,
  MAX_TREND_BUCKETS,
  MAX_TREND_ENTITIES,
  runBoundedMetricsSummary,
  runBoundedMetricsTrend,
  type BoundedMetricsSummaryOptions,
  type BoundedMetricsTrendOptions,
  type MetricFilterClause,
} from "../../shared/metricsRunner";
import {
  buildDmeDispatchBounds,
  buildDmeSnapshotWindowPredicate,
  buildDmeWindowPredicate,
  dmePreDedupLimit,
  ProtocolConfigurationChangedError,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
  qualifyVerdictForDegradedSources,
} from "../../shared/runner";
import {
  CISCO_OS_INTERFACE_SCHEMA_QUALIFIED,
  DEFAULT_INTERFACE_HEALTH_THRESHOLDS,
  GNMI_INTERFACE_SCHEMA_QUALIFIED,
  INTERFACE_HEALTH_SOURCE_KINDS,
  validateInterfaceHealthExtra,
  type InterfaceHealthExtraConfig,
  type InterfaceHealthSourceKind,
  type ResolvedInterfaceHealthThresholds,
} from "./validate";

export {
  DEFAULT_INTERFACE_HEALTH_THRESHOLDS,
  INTERFACE_HEALTH_SOURCE_KINDS,
  validateInterfaceHealthExtra,
  type InterfaceHealthExtraConfig,
  type InterfaceHealthSourceKind,
  type ResolvedInterfaceHealthThresholds,
};

const INTERFACE_HEALTH_SOURCE_KIND_SET = new Set<string>(
  INTERFACE_HEALTH_SOURCE_KINDS,
);

export function resolveInterfaceHealthThresholds(
  profile?: BaseProtocolProfile,
): ResolvedInterfaceHealthThresholds {
  const extra = profile?.extra as InterfaceHealthExtraConfig | undefined;
  return {
    sourceKind:
      typeof extra?.sourceKind === "string" &&
      INTERFACE_HEALTH_SOURCE_KIND_SET.has(extra.sourceKind)
        ? (extra.sourceKind as InterfaceHealthSourceKind)
        : DEFAULT_INTERFACE_HEALTH_THRESHOLDS.sourceKind,
    errorWarnCount:
      typeof extra?.errorWarnCount === "number"
        ? extra.errorWarnCount
        : DEFAULT_INTERFACE_HEALTH_THRESHOLDS.errorWarnCount,
    discardWarnCount:
      typeof extra?.discardWarnCount === "number"
        ? extra.discardWarnCount
        : DEFAULT_INTERFACE_HEALTH_THRESHOLDS.discardWarnCount,
    flapWarnCount:
      typeof extra?.flapWarnCount === "number"
        ? extra.flapWarnCount
        : DEFAULT_INTERFACE_HEALTH_THRESHOLDS.flapWarnCount,
    utilizationWarnPct:
      typeof extra?.utilizationWarnPct === "number"
        ? extra.utilizationWarnPct
        : DEFAULT_INTERFACE_HEALTH_THRESHOLDS.utilizationWarnPct,
  };
}

export const INTERFACE_DME_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "dn",
  "descr",
  "interface",
  "interface_name",
  "speed",
  "mtu",
  "admin_state",
  "oper_state",
  "adminSt",
  "operSt",
  "in_octets",
  "out_octets",
  "in_errors",
  "out_errors",
  "in_discards",
  "out_discards",
  "crc_errors",
  "rx_bytes",
  "tx_bytes",
  "rx_drops",
  "tx_drops",
  "utilization_pct",
  "flap_count",
] as const;

const ACI_INTERFACE_CLASSES =
  '((sourcetype="cisco:dc:aci:class" component="l1PhysIf") OR (sourcetype="cisco:dc:aci:health" component="ethpmPhysIf"))';

/**
 * Builds a bounded, allowlisted SPL query for Cisco DC Networking DME
 * (`cisco:dc:nexus9k:dme`, `cisco:dc:nd:*`).
 * Emits `| head <maxRows + 1>` BEFORE `buildAllowedFieldsClause` (`| table ...`)
 * so indexers cap rows before projecting and drop `_raw` server-side.
 */
export function buildInterfaceDmeSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
  earliest?: number;
  latest?: number;
  sourceKind?: "dme" | "aci_class";
  aciProducer?: string;
  componentFilter?: "all" | "state";
}): string {
  const index = literal(options.index, 80);
  if (options.sourceKind === "aci_class") {
    if (!options.aciProducer) throw new Error("An APIC observer is required.");
    const filters = [];
    if (options.filter?.device)
      filters.push(`host="${literal(options.filter.device, 128)}"`);
    if (options.filter?.iface) {
      const name = canonicalInterfaceKey(options.filter.iface).replace(
        /^ethernet/,
        "eth",
      );
      filters.push(`interface="${literal(name, 64)}"`);
    }
    const fields = buildAllowedFieldsClause(
      "interface_health",
      INTERFACE_DME_PROJECTED_FIELDS,
    );
    return (
      `search index=${index} apic_host="${literal(options.aciProducer, 128)}" ${ACI_INTERFACE_CLASSES} ` +
      '| rex field=dn "^topology/(?<apic_node>pod-[0-9]+/node-[0-9]+)/sys/phys-\\[(?<apic_iface>[^\\]]+)\\]" ' +
      '| eval host=apic_host . "/" . apic_node, interface=lower(apic_iface) ' +
      (filters.length ? "| search " + filters.join(" ") + " " : "") +
      "| stats latest(_time) AS _time latest(adminSt) AS admin_state latest(operSt) AS oper_state latest(operSpeed) AS speed latest(mtu) AS mtu by host interface " +
      `| head ${Math.max(1, Math.trunc(options.maxRows)) + 1} ${fields}`
    );
  }
  const componentClause =
    options.componentFilter === "state"
      ? `(component="l1PhysIf" OR component="ethpmPhysIf")`
      : `(component="l1PhysIf" OR component="ethpmPhysIf" OR component="rmon*" OR dn="sys/intf/phys-*" OR interface=* OR interface_name=* OR interfaceName=*)`;
  const windowPred =
    options.componentFilter === "state"
      ? buildDmeSnapshotWindowPredicate(options.earliest, options.latest)
      : buildDmeWindowPredicate(options.earliest, options.latest);
  const e =
    options.earliest !== undefined ? Math.trunc(options.earliest) : undefined;
  const l =
    options.latest !== undefined ? Math.trunc(options.latest) : undefined;
  const hasNdWindow =
    e !== undefined &&
    l !== undefined &&
    Number.isFinite(e) &&
    Number.isFinite(l) &&
    l > e;
  const sourcetypeClause =
    options.componentFilter === "state"
      ? windowPred
        ? `(sourcetype="cisco:dc:nexus9k:dme" ${windowPred})`
        : `sourcetype="cisco:dc:nexus9k:dme"`
      : windowPred && hasNdWindow
        ? `((sourcetype="cisco:dc:nexus9k:dme" ${windowPred}) OR (sourcetype="cisco:dc:nd:*" earliest=${e} latest=${l}))`
        : `(sourcetype="cisco:dc:nexus9k:dme" OR sourcetype="cisco:dc:nd:*")`;
  const predicates: string[] = [
    `index=${index}`,
    sourcetypeClause,
    componentClause,
  ];
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(host="${dev}" OR device="${dev}" OR nodeName="${dev}" OR switchName="${dev}")`,
    );
  }
  if (options.filter?.iface) {
    const iface = literal(options.filter.iface, 64);
    const canon = literal(canonicalInterfaceKey(options.filter.iface), 64);
    const shortEth = canon.startsWith("ethernet")
      ? literal(`eth${canon.slice("ethernet".length)}`, 64)
      : undefined;
    const variants = Array.from(
      new Set([iface, canon, shortEth].filter((v): v is string => Boolean(v))),
    );
    const ifaceTerms: string[] = [];
    for (const v of variants) {
      ifaceTerms.push(
        `interface="${v}"`,
        `interface_name="${v}"`,
        `interfaceName="${v}"`,
        `interfaceUniqueId="${v}"`,
        `Row_info.id="${v}"`,
        `dn="*[${v}]*"`,
        `Row_info.dn="*[${v}]*"`,
      );
    }
    predicates.push(`(${ifaceTerms.join(" OR ")})`);
  }
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const evalClause =
    `| eval host=coalesce(nodeName, switchName, device, host), ` +
    `interface=coalesce(interface, interface_name, interfaceName, interfaceUniqueId, 'Row_info.id'), ` +
    `dn=coalesce(dn, 'Row_info.dn'), ` +
    `descr=coalesce(descr, desc, interfaceDescription, 'Row_info.descr'), ` +
    `admin_state=coalesce(admin_state, adminStatus, adminSt, 'Row_info.adminSt'), ` +
    `oper_state=coalesce(oper_state, operStatus, operSt, 'Row_info.operSt'), ` +
    `speed=coalesce(speed, portSpeed, eth_speed, 'Row_info.operSpeed', 'Row_info.speed'), ` +
    `mtu=coalesce(mtu, eth_mtu, 'Row_info.mtu'), ` +
    `in_errors=coalesce(in_errors, inErrors, eth_inerr, 'Row_info.inErrors', if(component=="rmonIfIn", 'Row_info.errors', null())), ` +
    `out_errors=coalesce(out_errors, outErrors, eth_outerr, 'Row_info.outErrors', if(component=="rmonIfOut", 'Row_info.errors', null())), ` +
    `crc_errors=coalesce(crc_errors, crcErrors, eth_crc, 'Row_info.crcErrors', 'Row_info.cRCAlignErrors'), ` +
    `in_discards=coalesce(in_discards, inDiscards, eth_indiscard, 'Row_info.inDiscards', if(component=="rmonIfIn", 'Row_info.discards', null())), ` +
    `out_discards=coalesce(out_discards, outDiscards, eth_outdiscard, 'Row_info.outDiscards', if(component=="rmonIfOut", 'Row_info.discards', null())), ` +
    `rx_drops=coalesce(rx_drops, rxDrops, 'Row_info.rxDrops', 'Row_info.dropEvents'), ` +
    `tx_drops=coalesce(tx_drops, txDrops, 'Row_info.txDrops'), ` +
    `in_octets=coalesce(in_octets, inOctets, rx_bytes, eth_inbytes, 'Row_info.inOctets', if(component=="rmonIfIn", 'Row_info.octets', null())), ` +
    `out_octets=coalesce(out_octets, outOctets, tx_bytes, eth_outbytes, 'Row_info.outOctets', if(component=="rmonIfOut", 'Row_info.octets', null())), ` +
    `utilization_pct=coalesce(utilization_pct, interfaceRateIngress), ` +
    `flap_count=coalesce(flap_count, eth_link_flapped) `;
  const tableClause = buildAllowedFieldsClause("interface_health", [
    ...INTERFACE_DME_PROJECTED_FIELDS,
    "_pre_dedup_count",
  ]);
  const preDedupLimit = dmePreDedupLimit(options.maxRows);
  const dedupKeyEval =
    `| head ${preDedupLimit} | eventstats count AS _pre_dedup_count | eval _dk_host=coalesce(nodeName, switchName, device, host, "none"), ` +
    `_dk_comp=coalesce(component, sourcetype, "none"), ` +
    `_dk_dn=coalesce(dn, 'Row_info.dn', interface, interface_name, interfaceName, 'Row_info.id', "none")`;
  const dedupClause =
    options.componentFilter === "state"
      ? `${dedupKeyEval} | dedup _dk_host _dk_comp _dk_dn`
      : `${dedupKeyEval} | eventstats earliest(_time) AS _dk_first_t latest(_time) AS _dk_last_t BY _dk_host _dk_comp _dk_dn | where (_time=_dk_first_t OR _time=_dk_last_t OR isnull(_time)) | eval _dk_edge=if(_time=_dk_first_t, "f", "l") | dedup _dk_host _dk_comp _dk_dn _dk_edge`;
  return `search ${predicates.join(" ")} ${dedupClause} | head ${headLimit} ${evalClause}${tableClause}`;
}

/**
 * Delegates NX-OS / ACI interface syslog SPL generation to the shared
 * `nxosSyslog.ts` adapter (`buildSyslogStateSearch`).
 */
export const INTERFACE_SYSLOG_FILTER_CATEGORIES = [
  "ETHPORT",
  "ETH_PORT",
  "LINK",
  "LINEPROTO",
  "TRANSCEIVER",
  "SFP",
  "DOM",
  "ETH_PORT_CHANNEL",
  "PM",
] as const;

const INTERFACE_SYSLOG_CATEGORIES = new Set<string>(
  INTERFACE_SYSLOG_FILTER_CATEGORIES,
);

export function buildInterfaceSyslogSearch(options: {
  index: string;
  device?: string;
  sourcetypes?: readonly AllowedSyslogSourcetype[];
  maxRows: number;
}): string {
  return buildSyslogStateSearch({
    index: options.index,
    device: options.device,
    sourcetypes: options.sourcetypes,
    categories: INTERFACE_SYSLOG_FILTER_CATEGORIES,
    includeAci: true,
    maxRows: options.maxRows,
  });
}

export type InterfaceRawEventsSourceMode =
  | "dme"
  | "syslog"
  | "mixed"
  | "sc4snmp_metrics"
  | "catalyst_interface"
  | "meraki_switch"
  | "sflow_phy";

/**
 * Builds a literal-quoted Splunk Search URL for raw events of a selected
 * `(device, interface)` row.
 */
export function buildInterfaceRawEventsUrl(options: {
  index: string;
  device: string;
  iface: string;
  sourceMode: InterfaceRawEventsSourceMode;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const device = literal(options.device, 128);
  const iface = literal(options.iface, 128);
  let q: string;
  const apicDevice = /^([^/]+)\/(pod-[0-9]+\/node-[0-9]+)$/.exec(device);
  if (
    apicDevice &&
    (options.sourceMode === "dme" || options.sourceMode === "mixed")
  ) {
    const port = canonicalInterfaceKey(iface).replace(/^ethernet/, "eth");
    q = `search index=${index} apic_host="${apicDevice[1]}" ${ACI_INTERFACE_CLASSES} dn="topology/${apicDevice[2]}/sys/phys-[${port}]*"`;
  } else if (options.sourceMode === "sc4snmp_metrics") {
    const isNumericIfIndex = /^\d+$/.test(iface);
    const ifaceFilter = isNumericIfIndex
      ? ` AND ifIndex="${iface}"`
      : ` AND ifName="${iface}"`;
    q = `| mstats latest("sc4snmp.IF-MIB.*") WHERE index=${index} AND host="${device}"${ifaceFilter} span=60s BY host ifName ifIndex`;
  } else {
    const stClause =
      options.sourceMode === "syslog"
        ? `(sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog" OR sourcetype="cisco:aci" OR sourcetype="cisco:dc:aci:syslog")`
        : options.sourceMode === "dme"
          ? `(sourcetype="cisco:dc:nexus9k:dme" OR sourcetype="cisco:dc:nd:*")`
          : options.sourceMode === "catalyst_interface"
            ? `sourcetype="cisco:dnac:devicehealth:interface"`
            : options.sourceMode === "meraki_switch"
              ? `(sourcetype="meraki:switchportsbyswitch" OR sourcetype="meraki:switchportsoverview" OR sourcetype="meraki:wirelessdevicesethernetstatuses")`
              : options.sourceMode === "sflow_phy"
                ? `sourcetype="${SFLOW_SOURCETYPE}"`
                : `(sourcetype="cisco:dc:nexus9k:dme" OR sourcetype="cisco:dc:nd:*" OR sourcetype="cisco:ios" OR sourcetype="cisco:dc:nexus9k:syslog" OR sourcetype="cisco:aci" OR sourcetype="cisco:dc:aci:syslog")`;
    const canon = literal(canonicalInterfaceKey(options.iface), 128);
    const shortEth = canon.startsWith("ethernet")
      ? literal(`eth${canon.slice("ethernet".length)}`, 128)
      : undefined;
    const ifaceVariants = Array.from(
      new Set([iface, canon, shortEth].filter((v): v is string => Boolean(v))),
    );
    const ifaceClause = ifaceVariants
      .flatMap((v) =>
        options.sourceMode === "catalyst_interface"
          ? [`InterfaceName="${v}"`, `interface="${v}"`]
          : options.sourceMode === "meraki_switch"
            ? [`portId="${v}"`, `interface="${v}"`, `interface_name="${v}"`]
            : options.sourceMode === "sflow_phy"
              ? [`interface_name="${v}"`, `interface="${v}"`]
              : [
                  `interface="${v}"`,
                  `interface_name="${v}"`,
                  `Row_info.dn="*[${v}]*"`,
                  `"${v}"`,
                ],
      )
      .join(" OR ");
    const deviceClause =
      options.sourceMode === "catalyst_interface"
        ? `(DeviceName="${device}" OR host="${device}")`
        : options.sourceMode === "meraki_switch"
          ? `(host="${device}" OR deviceSerial="${device}" OR switchSerial="${device}" OR serial="${device}" OR name="${device}")`
          : options.sourceMode === "sflow_phy"
            ? `(host="${device}" OR exporter_ip="${device}")`
            : `(host="${device}" OR device="${device}" OR nodeName="${device}" OR switchName="${device}")`;
    q = `search index=${index} ${stClause} ${deviceClause} (${ifaceClause})`;
  }
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export const SC4SNMP_IFMIB_METRICS = [
  {
    metric: "sc4snmp.IF-MIB.ifHCInOctets",
    agg: "rate",
    alias: "ifInOctets_rate",
  },
  {
    metric: "sc4snmp.IF-MIB.ifHCOutOctets",
    agg: "rate",
    alias: "ifOutOctets_rate",
  },
  {
    metric: "sc4snmp.IF-MIB.ifHighSpeed",
    agg: "latest",
    alias: "ifHighSpeed",
  },
  {
    metric: "sc4snmp.IF-MIB.ifInErrors",
    agg: "rate",
    alias: "ifInErrors_rate",
  },
  {
    metric: "sc4snmp.IF-MIB.ifOutErrors",
    agg: "rate",
    alias: "ifOutErrors_rate",
  },
  {
    metric: "sc4snmp.IF-MIB.ifInDiscards",
    agg: "rate",
    alias: "ifInDiscards_rate",
  },
  {
    metric: "sc4snmp.IF-MIB.ifOutDiscards",
    agg: "rate",
    alias: "ifOutDiscards_rate",
  },
] as const;

export function buildInterfaceSc4snmpSummaryOptions(options: {
  profile: BaseProtocolProfile;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
  rankBy?: string;
}): Omit<BoundedMetricsSummaryOptions, "signal" | "keySuffix"> {
  const filters: MetricFilterClause[] = [];
  if (options.filter?.device) {
    filters.push({
      field: "host",
      op: "=",
      values: [options.filter.device],
    });
  }
  if (options.filter?.iface) {
    const iface = options.filter.iface.trim();
    if (/^\d+$/.test(iface)) {
      filters.push({
        field: "ifIndex",
        op: "=",
        values: [iface],
      });
    } else {
      filters.push({
        field: "ifName",
        op: "=",
        values: [iface],
      });
    }
  }
  return {
    lens: "interface_health",
    profile: options.profile,
    metrics: SC4SNMP_IFMIB_METRICS,
    dimensions: ["host", "ifName", "ifIndex"],
    ...(filters.length ? { filters } : {}),
    rankBy: options.rankBy ?? "ifInOctets_rate",
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildInterfaceSc4snmpSummarySpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
  rankBy?: string;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "sc4snmp-ifmib",
    source: "protocol_interface_health",
    lens: "interface_health",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "sc4snmp",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsSummarySpl(
    buildInterfaceSc4snmpSummaryOptions({
      profile,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
      rankBy: options.rankBy,
    }),
  );
}

export function buildInterfaceSc4snmpTrendOptions(options: {
  profile: BaseProtocolProfile;
  entityField: "host" | "ifName" | "ifIndex";
  entityValues: readonly string[];
  hosts?: readonly string[];
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): Omit<BoundedMetricsTrendOptions, "signal" | "keySuffix"> {
  const filters: MetricFilterClause[] = [];
  if (options.filter?.device && options.entityField !== "host") {
    filters.push({
      field: "host",
      op: "=",
      values: [options.filter.device],
    });
  } else if (options.entityField !== "host" && options.hosts?.length) {
    const safeHosts = Array.from(
      new Set(options.hosts.filter((h) => Boolean(h))),
    ).slice(0, MAX_TREND_ENTITIES);
    if (safeHosts.length) {
      filters.push({
        field: "host",
        op: "IN",
        values: safeHosts,
      });
    }
  }
  return {
    lens: "interface_health",
    profile: options.profile,
    metrics: [
      SC4SNMP_IFMIB_METRICS[0],
      SC4SNMP_IFMIB_METRICS[1],
      SC4SNMP_IFMIB_METRICS[2],
      SC4SNMP_IFMIB_METRICS[3],
      SC4SNMP_IFMIB_METRICS[4],
    ],
    dimensions: ["host", "ifName", "ifIndex"],
    entityField: options.entityField,
    entityValues: options.entityValues.slice(0, MAX_TREND_ENTITIES),
    ...(filters.length ? { filters } : {}),
    earliest: options.earliest,
    latest: options.latest,
    maxRows: Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256))),
  };
}

export function buildInterfaceSc4snmpTrendSpl(options: {
  profile?: BaseProtocolProfile;
  index?: string;
  entityField: "host" | "ifName" | "ifIndex";
  entityValues: readonly string[];
  earliest: number;
  latest: number;
  filter?: ProtocolFilter;
  maxRows?: number;
}): string {
  const profile: BaseProtocolProfile = options.profile ?? {
    id: "sc4snmp-ifmib",
    source: "protocol_interface_health",
    lens: "interface_health",
    scope: "default",
    index: options.index ?? "netmetrics",
    observer: "sc4snmp",
    validFrom: options.earliest,
    validUntil: options.latest,
  };
  return buildBoundedMstatsTrendSpl(
    buildInterfaceSc4snmpTrendOptions({
      profile,
      entityField: options.entityField,
      entityValues: options.entityValues,
      earliest: options.earliest,
      latest: options.latest,
      filter: options.filter,
      maxRows: options.maxRows,
    }),
  );
}

export const INTERFACE_CATALYST_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "interface",
  "interface_name",
  "descr",
  "admin_state",
  "oper_state",
  "speed",
  "ifIndex",
  "in_errors",
  "out_errors",
  "in_discards",
  "out_discards",
  "util_in_pct",
  "util_out_pct",
  "utilization_pct",
] as const;

/**
 * Builds a bounded, allowlisted SPL query for Cisco Catalyst Center
 * `cisco:dnac:devicehealth:interface` (TA_cisco_catalyst 4.0.60).
 */
export function buildInterfaceCatalystSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cisco:dnac:devicehealth:interface"`,
  ];
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(DeviceName="${dev}" OR host="${dev}")`);
  }
  if (options.filter?.iface) {
    const v = literal(options.filter.iface, 64);
    predicates.push(
      `(InterfaceName="${v}" OR interface="${v}" OR interface_name="${v}")`,
    );
  }
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const evalClause =
    `| eval host=coalesce(DeviceName, host), ` +
    `interface=coalesce(InterfaceName, interface, interface_name), ` +
    `interface_name=coalesce(interface_name, InterfaceName, interface), ` +
    `descr=coalesce(Description, descr), ` +
    `admin_state=coalesce(AdminStatus, admin_state), ` +
    `oper_state=coalesce(InterfaceStatus, oper_state), ` +
    `speed=coalesce(Speed, speed), ` +
    `ifIndex=coalesce(InterfaceIfIndex, ifIndex), ` +
    `in_errors=coalesce(RxError, in_errors), ` +
    `out_errors=coalesce(TxError, out_errors), ` +
    `in_discards=coalesce(RxDiscards, in_discards), ` +
    `out_discards=coalesce(TxDiscards, out_discards), ` +
    `util_in_pct=coalesce(RxUtilization, util_in_pct), ` +
    `util_out_pct=coalesce(TxUtilization, util_out_pct), ` +
    `utilization_pct=coalesce(utilization_pct, if(isnotnull(util_in_pct) AND isnotnull(util_out_pct), max(util_in_pct, util_out_pct), coalesce(util_in_pct, util_out_pct))) `;
  const tableClause = buildAllowedFieldsClause(
    "interface_health",
    INTERFACE_CATALYST_PROJECTED_FIELDS,
  );
  return `search ${predicates.join(" ")} | head ${headLimit} ${evalClause}${tableClause}`;
}

export const INTERFACE_MERAKI_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "interface",
  "interface_name",
  "descr",
  "deviceSerial",
  "switchSerial",
  "portId",
  "enabled",
  "admin_state",
  "oper_state",
  "speedMbps",
  "speed",
  "usage",
] as const;

/**
 * Builds a bounded, allowlisted SPL query for Cisco Meraki TA 3.5.0
 * switchport and wireless ethernet status sourcetypes.
 */
export function buildInterfaceMerakiSwitchSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const predicates: string[] = [
    `index=${index}`,
    `(sourcetype="meraki:switchportsbyswitch" OR sourcetype="meraki:switchportsoverview" OR sourcetype="meraki:wirelessdevicesethernetstatuses")`,
  ];
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(host="${dev}" OR deviceSerial="${dev}" OR switchSerial="${dev}" OR serial="${dev}" OR name="${dev}")`,
    );
  }
  if (options.filter?.iface) {
    const v = literal(options.filter.iface, 64);
    predicates.push(
      `(portId="${v}" OR interface="${v}" OR interface_name="${v}" OR 'ports{}.name'="${v}" OR 'ports{}.portId'="${v}")`,
    );
  }
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const evalClause =
    `| eval host=coalesce(host, name, switchSerial, deviceSerial, serial), ` +
    `deviceSerial=coalesce(deviceSerial, serial), ` +
    `switchSerial=coalesce(switchSerial, serial), ` +
    `portId=coalesce(portId, mvindex('ports{}.portId', 0), mvindex('ports{}.name', 0)), ` +
    `interface=coalesce(interface, interface_name, if(isnotnull(portId), "port-" . portId, null()), mvindex('ports{}.name', 0), if(sourcetype=="meraki:switchportsoverview", "switch-overview", null())), ` +
    `interface_name=coalesce(interface_name, mvindex('ports{}.name', 0), portId, interface), ` +
    `enabled=coalesce(enabled, mvindex('ports{}.enabled', 0)), ` +
    `admin_state=coalesce(admin_state, if(enabled=="true" OR enabled==1, "up", if(enabled=="false" OR enabled==0, "down", null()))), ` +
    `oper_state=coalesce(oper_state, status, if(sourcetype=="meraki:switchportsoverview" AND isnotnull('counts.byStatus.inactive.total') AND 'counts.byStatus.inactive.total'>0, "degraded", null())), ` +
    `speedMbps=coalesce(speedMbps, mvindex('ports{}.linkNegotiation.speed', 0)), ` +
    `speed=coalesce(speed, speedMbps), ` +
    `descr=coalesce(descr, name, mvindex('ports{}.poe.standard', 0)) `;
  const tableClause = buildAllowedFieldsClause(
    "interface_health",
    INTERFACE_MERAKI_PROJECTED_FIELDS,
  );
  return `search ${predicates.join(" ")} | head ${headLimit} ${evalClause}${tableClause}`;
}

export const INTERFACE_SFLOW_PHY_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "interface",
  "interface_name",
  "ifIndex",
  "speed",
  "oper_state",
  "in_errors",
  "out_errors",
  "in_discards",
  "out_discards",
  "dot3_stats_fcs_errs",
  "dot3_stats_symbol_errors",
  "fcs_errors",
  "symbol_errors",
] as const;

/**
 * Builds a bounded, allowlisted SPL query for Splunk Stream sFlow Ethernet PHY
 * counters (`dot3_stats_fcs_errs`, `dot3_stats_symbol_errors`). Never selects
 * `http_url`, `src_user`, `dest_user`, or other forbidden fields.
 */
export function buildInterfaceSflowPhySearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  if (
    !EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS.has("dot3_stats_fcs_errs") ||
    !EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS.has("dot3_stats_symbol_errors")
  ) {
    throw new Error(
      "Stream sFlow PHY fields are not grounded in EXTRACTED_STREAM_SFLOW_SCHEMA_FIELDS.",
    );
  }
  const index = literal(options.index, 80);
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="${SFLOW_SOURCETYPE}"`,
    `(dot3_stats_fcs_errs=* OR dot3_stats_symbol_errors=* OR interface_input_errors=* OR interface_output_errors=* OR interface_input_discard_pkts=* OR interface_output_discard_pkts=*)`,
  ];
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(`(host="${dev}" OR exporter_ip="${dev}")`);
  }
  if (options.filter?.iface) {
    const v = literal(options.filter.iface, 64);
    predicates.push(`(interface_name="${v}" OR interface="${v}")`);
  }
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const evalClause =
    `| eval host=coalesce(host, exporter_ip), ` +
    `interface=coalesce(interface_name, interface, if(isnotnull(interface_index), "ifIndex-" . interface_index, if(isnotnull(input_snmpidx), "ifIndex-" . input_snmpidx, null()))), ` +
    `interface_name=coalesce(interface_name, interface), ` +
    `ifIndex=coalesce(ifIndex, interface_index, input_snmpidx, sflow_input_itf_index), ` +
    `speed=coalesce(speed, interface_speed), ` +
    `oper_state=coalesce(oper_state, interface_status), ` +
    `in_errors=coalesce(in_errors, interface_input_errors), ` +
    `out_errors=coalesce(out_errors, interface_output_errors), ` +
    `in_discards=coalesce(in_discards, interface_input_discard_pkts), ` +
    `out_discards=coalesce(out_discards, interface_output_discard_pkts), ` +
    `fcs_errors=coalesce(fcs_errors, dot3_stats_fcs_errs), ` +
    `symbol_errors=coalesce(symbol_errors, dot3_stats_symbol_errors) `;
  const tableClause = buildAllowedFieldsClause(
    "interface_health",
    INTERFACE_SFLOW_PHY_PROJECTED_FIELDS,
  );
  return `search ${predicates.join(" ")} | head ${headLimit} ${evalClause}${tableClause}`;
}

export type InterfaceObservationSourceKind =
  | "dme"
  | "sc4snmp_metrics"
  | "catalyst_interface"
  | "meraki_switch"
  | "sflow_phy";

export interface NormalizedInterfaceDmeEvent {
  sourceKind: InterfaceObservationSourceKind;
  timestamp: number | undefined;
  device: string;
  interface: string;
  canonKey: string;
  sourcetype: string;
  dn?: string;
  descr?: string;
  adminState?: string;
  operState?: string;
  speed?: string;
  mtu?: number;
  crcErrors?: number;
  inErrors?: number;
  outErrors?: number;
  fcsErrors?: number;
  symbolErrors?: number;
  inDiscards?: number;
  outDiscards?: number;
  rxDrops?: number;
  txDrops?: number;
  inOctets?: number;
  outOctets?: number;
  utilizationPct?: number;
  utilInPct?: number;
  utilOutPct?: number;
  ifInOctetsRate?: number;
  ifOutOctetsRate?: number;
  ifInErrorsRate?: number;
  ifOutErrorsRate?: number;
  ifInDiscardsRate?: number;
  ifOutDiscardsRate?: number;
  ifHighSpeedMbps?: number;
  ifIndex?: number;
  portId?: string;
  deviceSerial?: string;
  switchSerial?: string;
  flapCount?: number;
  hasErrorCounters: boolean;
  hasDiscardCounters: boolean;
  missingMetricDirection?: boolean;
  isSinglePollMetric?: boolean;
}

export interface NormalizedInterfaceSyslogEvent {
  id: string;
  sourceKind: "syslog";
  timestamp: number;
  device: string;
  interface: string;
  canonKey: string;
  category: string;
  severity: number;
  mnemonic: string;
  summary: string;
  isDown: boolean;
  isUp: boolean;
  isFlapTransition: boolean;
  isError: boolean;
  isDomWarning: boolean;
  stateEvent: NormalizedStateEvent;
}

export interface InterfaceHealthRow {
  /** URL-safe `ITEM_ID` matching `^[A-Za-z0-9][A-Za-z0-9._:/@[\]-]{0,191}$`. */
  id: string;
  attention: boolean;
  device: string;
  interface: string;
  descr?: string;
  adminState?: string;
  operState?: string;
  adminUpOperDown: boolean;
  speed?: string;
  mtu?: number;
  crcErrors?: number;
  inErrors?: number;
  outErrors?: number;
  fcsErrors?: number;
  symbolErrors?: number;
  totalErrors?: number;
  inDiscards?: number;
  outDiscards?: number;
  rxDrops?: number;
  txDrops?: number;
  totalDiscards?: number;
  inOctets?: number;
  outOctets?: number;
  flapCount?: number;
  utilizationPct?: number;
  utilInPct?: number;
  utilOutPct?: number;
  ifInOctetsRate?: number;
  ifOutOctetsRate?: number;
  ifInErrorsRate?: number;
  ifOutErrorsRate?: number;
  ifInDiscardsRate?: number;
  ifOutDiscardsRate?: number;
  ifHighSpeedMbps?: number;
  ifIndex?: number;
  portId?: string;
  deviceSerial?: string;
  isRateMetrics?: boolean;
  missingMetricDirection?: boolean;
  hasStateCoverage: boolean;
  hasCounterCoverage: boolean;
  hasUtilizationCoverage: boolean;
  hasSyslogCoverage: boolean;
  sourceKind:
    | "dme_only"
    | "syslog_only"
    | "dme_and_syslog"
    | "sc4snmp_metrics"
    | "catalyst_interface"
    | "meraki_switch"
    | "sflow_phy";
  lastMnemonic?: string;
  recentSyslog: Array<{
    timestamp: number;
    mnemonic: string;
    severity: number;
    summary: string;
  }>;
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface InterfaceHealthInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: InterfaceHealthRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  distribution: ProtocolDistributionMetric[];
  distributionTitle: string;
  timelineEvents: ProtocolTimelineEvent[];
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  sourceMode: "dme_only" | "syslog_only" | "metrics_only" | "mixed" | "none";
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
    const num = Number(value.trim());
    if (Number.isFinite(num)) return num;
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

const DN_IFACE_RE = /(?:phys|intf\/[^/]+)-\[([^\]]+)\]|\[([^\]]+)\]/i;
const SYSLOG_IFACE_RE =
  /\b(?:Interface|port)\s+((?:Ethernet|Eth|GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|Port-channel|port-channel|Po|Vlan|mgmt|loopback|lo)[A-Za-z0-9./:-]+)/i;

export function extractInterfaceFromDn(dn: string): string {
  if (!dn) return "";
  const match = DN_IFACE_RE.exec(dn);
  return (match?.[1] ?? match?.[2] ?? "").trim();
}

export function canonicalInterfaceKey(iface: string): string {
  const trimmed = iface.trim().toLowerCase();
  const ethShort = /^eth(\d.*)$/.exec(trimmed);
  if (ethShort) return `ethernet${ethShort[1]}`;
  const poShort = /^po(\d.*)$/.exec(trimmed);
  if (poShort) return `port-channel${poShort[1]}`;
  return trimmed;
}

function preferInterfaceDisplayName(
  current: string,
  candidate: string,
): string {
  if (!current) return candidate;
  if (/^Ethernet/i.test(candidate) && !/^Ethernet/i.test(current)) {
    return candidate;
  }
  if (/^Port-channel/i.test(candidate) && !/^Port-channel/i.test(current)) {
    return candidate;
  }
  return current;
}

function sanitizeIdPart(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._:/@-]/g, "_")
    .replace(/^[^A-Za-z0-9]+/, "");
  return cleaned || "item";
}

export function makeInterfaceRowId(device: string, iface: string): string {
  const left = sanitizeIdPart(device).slice(0, 94);
  const right = sanitizeIdPart(iface).slice(0, 94);
  return `${left}__${right}`.slice(0, 192);
}

export function formatInterfaceSpeed(raw: unknown): string | undefined {
  const s = asString(raw);
  if (!s) return undefined;
  const gbpsMatch = /^(\d+(?:\.\d+)?)\s*g(?:bps)?$/i.exec(s);
  if (gbpsMatch) return `${gbpsMatch[1]} Gbps`;
  const mbpsMatch = /^(\d+(?:\.\d+)?)\s*m(?:bps)?$/i.exec(s);
  if (mbpsMatch) return `${mbpsMatch[1]} Mbps`;
  const num = asFiniteNumber(s);
  if (num !== undefined && num > 0) {
    if (num >= 1_000_000_000) return `${Math.round(num / 1_000_000_000)} Gbps`;
    if (num >= 1_000_000) return `${Math.round(num / 1_000_000)} Mbps`;
    if (num >= 1_000) return `${Math.round(num / 1_000)} Gbps`;
    return `${Math.round(num)} Mbps`;
  }
  return s;
}

function normalizeStateValue(raw: unknown): string | undefined {
  const s = asString(raw).toLowerCase();
  if (!s) return undefined;
  if (s === "enabled" || s === "link-up") return "up";
  if (s === "disabled" || s === "link-down") return "down";
  return s;
}

const INTERFACE_SYSLOG_MNEMONIC_RE =
  /^(?:IF_DOWN|IF_UP|IF_ERROR|IF_DUPLEX|IF_SPEED|DOM_|SFP_|TRANSCEIVER|UPDOWN|ERR_DISABLE|LINK)/i;

/**
 * Computes 64-bit IF-MIB directional utilization percentage:
 * `(rateBytesPerSec * 8) / (ifHighSpeedMbps * 1e6) * 100`.
 * Returns `undefined` when the rate is negative/non-finite (counter reset or
 * single-poll sample) or when `ifHighSpeed` is missing/`<= 0`, never synthetic `0`.
 */
export function computeIfMibUtilizationPct(
  rateBytesPerSec: unknown,
  ifHighSpeedMbps: unknown,
): number | undefined {
  const rate = clampNonNegativeRate(rateBytesPerSec);
  if (rate === undefined) return undefined;
  const speedMbps = asFiniteNumber(ifHighSpeedMbps);
  if (speedMbps === undefined || speedMbps <= 0) return undefined;
  const pct = ((rate * 8) / (speedMbps * 1_000_000)) * 100;
  return Number.isFinite(pct) && pct >= 0 ? pct : undefined;
}

function scaleMetricRateToWindowCount(
  ratePerSec: number | undefined,
  windowSeconds: number,
): number | undefined {
  if (ratePerSec === undefined) return undefined;
  if (ratePerSec === 0) return 0;
  const effectiveWin = Math.max(1, Math.trunc(windowSeconds));
  return Math.max(1, Math.round(ratePerSec * effectiveWin));
}

/**
 * Normalizes a single SC4SNMP IF-MIB `| mstats` summary or trend row.
 * Negative rates (counter resets) are clamped to `undefined` via
 * `clampNonNegativeRate`, and missing directions remain `Not covered`.
 */
export function normalizeSc4snmpMetricRow(
  row: ProtocolRow,
  windowSeconds = 300,
): NormalizedInterfaceDmeEvent | undefined {
  const device = asString(row.host) || asString(row.entity);
  const ifIndexVal = asFiniteNumber(row.ifIndex);
  const ifIndex =
    ifIndexVal !== undefined && ifIndexVal >= 0
      ? Math.trunc(ifIndexVal)
      : undefined;
  const ifaceRaw =
    asString(row.ifName) ||
    asString(row.ifDescr) ||
    asString(row.interface_name) ||
    asString(row.interface) ||
    (ifIndex !== undefined ? `ifIndex-${ifIndex}` : "");
  if (!device || !ifaceRaw) return undefined;

  const ifHighSpeedRaw = asFiniteNumber(row.ifHighSpeed);
  const ifHighSpeedMbps =
    ifHighSpeedRaw !== undefined && ifHighSpeedRaw > 0
      ? ifHighSpeedRaw
      : undefined;
  const speed =
    ifHighSpeedMbps !== undefined
      ? ifHighSpeedMbps >= 1000
        ? `${Math.round((ifHighSpeedMbps / 1000) * 10) / 10} Gbps`
        : `${Math.round(ifHighSpeedMbps)} Mbps`
      : formatInterfaceSpeed(row.speed);

  const ifInOctetsRate = clampNonNegativeRate(row.ifInOctets_rate);
  const ifOutOctetsRate = clampNonNegativeRate(row.ifOutOctets_rate);
  const ifInErrorsRate = clampNonNegativeRate(row.ifInErrors_rate);
  const ifOutErrorsRate = clampNonNegativeRate(row.ifOutErrors_rate);
  const ifInDiscardsRate = clampNonNegativeRate(row.ifInDiscards_rate);
  const ifOutDiscardsRate = clampNonNegativeRate(row.ifOutDiscards_rate);

  const utilInPct =
    computeIfMibUtilizationPct(ifInOctetsRate, ifHighSpeedMbps) ??
    clampNonNegativeRate(row.util_in_pct);
  const utilOutPct =
    computeIfMibUtilizationPct(ifOutOctetsRate, ifHighSpeedMbps) ??
    clampNonNegativeRate(row.util_out_pct);
  const utilizationPct =
    utilInPct !== undefined && utilOutPct !== undefined
      ? Math.max(utilInPct, utilOutPct)
      : (utilInPct ?? utilOutPct);

  const inErrors = scaleMetricRateToWindowCount(ifInErrorsRate, windowSeconds);
  const outErrors = scaleMetricRateToWindowCount(
    ifOutErrorsRate,
    windowSeconds,
  );
  const inDiscards = scaleMetricRateToWindowCount(
    ifInDiscardsRate,
    windowSeconds,
  );
  const outDiscards = scaleMetricRateToWindowCount(
    ifOutDiscardsRate,
    windowSeconds,
  );

  const rawInPresent =
    row.ifInOctets_rate !== undefined || row.util_in_pct !== undefined;
  const rawOutPresent =
    row.ifOutOctets_rate !== undefined || row.util_out_pct !== undefined;
  const missingTrafficDirection =
    (utilInPct === undefined) !== (utilOutPct === undefined) ||
    (rawInPresent && utilInPct === undefined) ||
    (rawOutPresent && utilOutPct === undefined);
  const missingErrorDirection =
    (ifInErrorsRate === undefined) !== (ifOutErrorsRate === undefined) ||
    (row.ifInErrors_rate !== undefined && ifInErrorsRate === undefined) ||
    (row.ifOutErrors_rate !== undefined && ifOutErrorsRate === undefined);
  const missingDiscardDirection =
    (ifInDiscardsRate === undefined) !== (ifOutDiscardsRate === undefined) ||
    (row.ifInDiscards_rate !== undefined && ifInDiscardsRate === undefined) ||
    (row.ifOutDiscards_rate !== undefined && ifOutDiscardsRate === undefined);
  const noTrafficRateCoverage =
    utilInPct === undefined && utilOutPct === undefined;

  const isSinglePollMetric =
    noTrafficRateCoverage &&
    ifInErrorsRate === undefined &&
    ifOutErrorsRate === undefined &&
    ifInDiscardsRate === undefined &&
    ifOutDiscardsRate === undefined;

  const missingMetricDirection =
    missingTrafficDirection ||
    missingErrorDirection ||
    missingDiscardDirection ||
    noTrafficRateCoverage;

  return {
    sourceKind: "sc4snmp_metrics",
    timestamp: asEpochSeconds(row._time),
    device,
    interface: ifaceRaw,
    canonKey: canonicalInterfaceKey(ifaceRaw),
    sourcetype: asString(row.sourcetype) || "sc4snmp:metric",
    ...(speed ? { speed } : {}),
    ...(ifIndex !== undefined ? { ifIndex } : {}),
    ...(ifHighSpeedMbps !== undefined ? { ifHighSpeedMbps } : {}),
    ...(ifInOctetsRate !== undefined ? { ifInOctetsRate } : {}),
    ...(ifOutOctetsRate !== undefined ? { ifOutOctetsRate } : {}),
    ...(ifInErrorsRate !== undefined ? { ifInErrorsRate } : {}),
    ...(ifOutErrorsRate !== undefined ? { ifOutErrorsRate } : {}),
    ...(ifInDiscardsRate !== undefined ? { ifInDiscardsRate } : {}),
    ...(ifOutDiscardsRate !== undefined ? { ifOutDiscardsRate } : {}),
    ...(utilInPct !== undefined ? { utilInPct } : {}),
    ...(utilOutPct !== undefined ? { utilOutPct } : {}),
    ...(utilizationPct !== undefined ? { utilizationPct } : {}),
    ...(inErrors !== undefined ? { inErrors } : {}),
    ...(outErrors !== undefined ? { outErrors } : {}),
    ...(inDiscards !== undefined ? { inDiscards } : {}),
    ...(outDiscards !== undefined ? { outDiscards } : {}),
    hasErrorCounters: inErrors !== undefined || outErrors !== undefined,
    hasDiscardCounters: inDiscards !== undefined || outDiscards !== undefined,
    missingMetricDirection,
    isSinglePollMetric,
  };
}

function asEpochSecondsFromMaybeMs(value: unknown): number | undefined {
  const num = asFiniteNumber(value);
  if (num !== undefined && num > 0) {
    return num > 1e12 ? Math.floor(num / 1000) : Math.floor(num);
  }
  return asEpochSeconds(value);
}

/**
 * Normalizes a Cisco Catalyst Center `cisco:dnac:devicehealth:interface` row
 * (supports both SPL-aliased fields and raw TA JSON fields).
 */
export function normalizeCatalystInterfaceRow(
  row: ProtocolRow,
): NormalizedInterfaceDmeEvent | undefined {
  const device = asString(row.host) || asString(row.DeviceName);
  const ifaceRaw =
    asString(row.interface) ||
    asString(row.interface_name) ||
    asString(row.InterfaceName);
  if (!device || !ifaceRaw) return undefined;

  const adminState = normalizeStateValue(row.admin_state ?? row.AdminStatus);
  const operState = normalizeStateValue(row.oper_state ?? row.InterfaceStatus);
  const speed = formatInterfaceSpeed(row.speed ?? row.Speed);
  const ifIndexVal = asFiniteNumber(row.ifIndex ?? row.InterfaceIfIndex);
  const ifIndex =
    ifIndexVal !== undefined && ifIndexVal >= 0
      ? Math.trunc(ifIndexVal)
      : undefined;

  const inErrors = asFiniteNumber(row.in_errors ?? row.RxError);
  const outErrors = asFiniteNumber(row.out_errors ?? row.TxError);
  const inDiscards = asFiniteNumber(row.in_discards ?? row.RxDiscards);
  const outDiscards = asFiniteNumber(row.out_discards ?? row.TxDiscards);
  const utilInPct = clampNonNegativeRate(row.util_in_pct ?? row.RxUtilization);
  const utilOutPct = clampNonNegativeRate(
    row.util_out_pct ?? row.TxUtilization,
  );
  const explicitUtil = clampNonNegativeRate(row.utilization_pct);
  const utilizationPct =
    explicitUtil ??
    (utilInPct !== undefined && utilOutPct !== undefined
      ? Math.max(utilInPct, utilOutPct)
      : (utilInPct ?? utilOutPct));
  const descr = asString(row.descr ?? row.Description) || undefined;

  return {
    sourceKind: "catalyst_interface",
    timestamp: asEpochSecondsFromMaybeMs(row._time ?? row.Timestamp),
    device,
    interface: ifaceRaw,
    canonKey: canonicalInterfaceKey(ifaceRaw),
    sourcetype: asString(row.sourcetype) || "cisco:dnac:devicehealth:interface",
    ...(descr ? { descr } : {}),
    ...(adminState ? { adminState } : {}),
    ...(operState ? { operState } : {}),
    ...(speed ? { speed } : {}),
    ...(ifIndex !== undefined ? { ifIndex } : {}),
    ...(inErrors !== undefined ? { inErrors: Math.max(0, inErrors) } : {}),
    ...(outErrors !== undefined ? { outErrors: Math.max(0, outErrors) } : {}),
    ...(inDiscards !== undefined
      ? { inDiscards: Math.max(0, inDiscards) }
      : {}),
    ...(outDiscards !== undefined
      ? { outDiscards: Math.max(0, outDiscards) }
      : {}),
    ...(utilInPct !== undefined ? { utilInPct } : {}),
    ...(utilOutPct !== undefined ? { utilOutPct } : {}),
    ...(utilizationPct !== undefined
      ? { utilizationPct: Math.min(100, utilizationPct) }
      : {}),
    hasErrorCounters: inErrors !== undefined || outErrors !== undefined,
    hasDiscardCounters: inDiscards !== undefined || outDiscards !== undefined,
  };
}

function normalizeMerakiEnabled(raw: unknown): string | undefined {
  if (typeof raw === "boolean") return raw ? "up" : "down";
  const s = asString(raw).toLowerCase();
  if (s === "true" || s === "1" || s === "enabled") return "up";
  if (s === "false" || s === "0" || s === "disabled") return "down";
  return normalizeStateValue(raw);
}

/**
 * Normalizes Cisco Meraki TA 3.5.0 switch/ethernet status rows
 * (`meraki:switchportsbyswitch`, `meraki:switchportsoverview`,
 * `meraki:wirelessdevicesethernetstatuses`), expanding nested `ports[]` arrays
 * when raw TA events are supplied.
 */
export function normalizeMerakiSwitchRows(
  row: ProtocolRow,
): NormalizedInterfaceDmeEvent[] {
  const sourcetype = asString(row.sourcetype) || "meraki:switchportsbyswitch";
  const deviceSerial = asString(row.deviceSerial ?? row.serial) || undefined;
  const switchSerial = asString(row.switchSerial ?? row.serial) || undefined;
  const device =
    asString(row.host) ||
    asString(row.name) ||
    switchSerial ||
    deviceSerial ||
    asString(row.organizationId);
  if (!device) return [];

  const ts = asEpochSeconds(row._time);

  // Handle meraki:switchportsoverview aggregate counts
  const rawCounts = row.counts as Record<string, unknown> | undefined;
  const flatInactive = asFiniteNumber(row["counts.byStatus.inactive.total"]);
  const flatActive = asFiniteNumber(row["counts.byStatus.active.total"]);
  const flatTotal = asFiniteNumber(row["counts.total"]);
  if (
    sourcetype === "meraki:switchportsoverview" ||
    rawCounts !== undefined ||
    flatTotal !== undefined
  ) {
    const byStatus = rawCounts?.byStatus as
      Record<string, Record<string, unknown>> | undefined;
    const total = asFiniteNumber(rawCounts?.total) ?? flatTotal;
    const active = asFiniteNumber(byStatus?.active?.total) ?? flatActive;
    const inactive = asFiniteNumber(byStatus?.inactive?.total) ?? flatInactive;
    const operState =
      inactive !== undefined && inactive > 0
        ? "degraded"
        : active !== undefined && active > 0
          ? "up"
          : normalizeStateValue(row.oper_state);
    const descrParts: string[] = [];
    if (total !== undefined) descrParts.push(`${total} ports`);
    if (active !== undefined) descrParts.push(`${active} active`);
    if (inactive !== undefined) descrParts.push(`${inactive} inactive`);
    return [
      {
        sourceKind: "meraki_switch",
        timestamp: ts,
        device,
        interface: asString(row.interface) || "switch-overview",
        canonKey: canonicalInterfaceKey(
          asString(row.interface) || "switch-overview",
        ),
        sourcetype,
        ...(descrParts.length ? { descr: descrParts.join(", ") } : {}),
        ...(operState ? { operState } : {}),
        hasErrorCounters: false,
        hasDiscardCounters: false,
      },
    ];
  }

  // Handle raw nested ports[] array in meraki:switchportsbyswitch / meraki:wirelessdevicesethernetstatuses
  if (Array.isArray(row.ports) && row.ports.length > 0) {
    const out: NormalizedInterfaceDmeEvent[] = [];
    for (const rawPort of row.ports) {
      if (!rawPort || typeof rawPort !== "object") continue;
      const p = rawPort as Record<string, unknown>;
      const portId = asString(p.portId) || undefined;
      const portName = asString(p.name) || undefined;
      const ifaceRaw = portName || (portId ? `port-${portId}` : "");
      if (!ifaceRaw) continue;
      const linkNeg = p.linkNegotiation as Record<string, unknown> | undefined;
      const poe = p.poe as Record<string, unknown> | undefined;
      const speedVal = asFiniteNumber(linkNeg?.speed ?? p.speedMbps);
      const speed =
        speedVal !== undefined && speedVal > 0
          ? `${Math.round(speedVal)} Mbps`
          : formatInterfaceSpeed(linkNeg?.speed);
      const adminState = normalizeMerakiEnabled(p.enabled);
      const operState = normalizeStateValue(
        p.status ?? (linkNeg?.speed ? "up" : undefined),
      );
      const descr = asString(poe?.standard ?? linkNeg?.duplex) || undefined;
      out.push({
        sourceKind: "meraki_switch",
        timestamp: ts,
        device,
        interface: ifaceRaw,
        canonKey: canonicalInterfaceKey(ifaceRaw),
        sourcetype,
        ...(descr ? { descr } : {}),
        ...(adminState ? { adminState } : {}),
        ...(operState ? { operState } : {}),
        ...(speed ? { speed } : {}),
        ...(portId ? { portId } : {}),
        ...(deviceSerial ? { deviceSerial } : {}),
        ...(switchSerial ? { switchSerial } : {}),
        hasErrorCounters: false,
        hasDiscardCounters: false,
      });
    }
    if (out.length > 0) return out;
  }

  // Handle flat / SPL-projected Meraki row
  const portId = asString(row.portId) || undefined;
  const ifaceRaw =
    asString(row.interface) ||
    asString(row.interface_name) ||
    (portId ? `port-${portId}` : "");
  if (!ifaceRaw) return [];

  const adminState = normalizeMerakiEnabled(row.admin_state ?? row.enabled);
  const operState = normalizeStateValue(row.oper_state ?? row.status);
  const speedMbps = asFiniteNumber(row.speedMbps);
  const speed =
    speedMbps !== undefined && speedMbps > 0
      ? `${Math.round(speedMbps)} Mbps`
      : formatInterfaceSpeed(row.speed);
  const usagePct = clampNonNegativeRate(row.usage ?? row.utilization_pct);
  const descr = asString(row.descr) || undefined;

  return [
    {
      sourceKind: "meraki_switch",
      timestamp: ts,
      device,
      interface: ifaceRaw,
      canonKey: canonicalInterfaceKey(ifaceRaw),
      sourcetype,
      ...(descr ? { descr } : {}),
      ...(adminState ? { adminState } : {}),
      ...(operState ? { operState } : {}),
      ...(speed ? { speed } : {}),
      ...(usagePct !== undefined
        ? { utilizationPct: Math.min(100, usagePct) }
        : {}),
      ...(portId ? { portId } : {}),
      ...(deviceSerial ? { deviceSerial } : {}),
      ...(switchSerial ? { switchSerial } : {}),
      hasErrorCounters: false,
      hasDiscardCounters: false,
    },
  ];
}

export function normalizeMerakiSwitchRow(
  row: ProtocolRow,
): NormalizedInterfaceDmeEvent | undefined {
  return normalizeMerakiSwitchRows(row)[0];
}

/**
 * Normalizes a Splunk Stream sFlow Ethernet PHY counter observation
 * (`dot3_stats_fcs_errs`, `dot3_stats_symbol_errors`, plus input/output errors
 * and discards).
 */
export function normalizeSflowPhyRow(
  row: ProtocolRow,
): NormalizedInterfaceDmeEvent | undefined {
  const device = asString(row.host) || asString(row.exporter_ip);
  const ifIndexVal = asFiniteNumber(
    row.ifIndex ??
      row.interface_index ??
      row.input_snmpidx ??
      row.sflow_input_itf_index,
  );
  const ifIndex =
    ifIndexVal !== undefined && ifIndexVal >= 0
      ? Math.trunc(ifIndexVal)
      : undefined;
  const ifaceRaw =
    asString(row.interface_name) ||
    asString(row.interface) ||
    (ifIndex !== undefined ? `ifIndex-${ifIndex}` : "");
  if (!device || !ifaceRaw) return undefined;

  const operState = normalizeStateValue(row.oper_state ?? row.interface_status);
  const speed = formatInterfaceSpeed(row.speed ?? row.interface_speed);
  const fcsErrors = asFiniteNumber(row.dot3_stats_fcs_errs ?? row.fcs_errors);
  const symbolErrors = asFiniteNumber(
    row.dot3_stats_symbol_errors ?? row.symbol_errors,
  );
  const inErrors = asFiniteNumber(row.in_errors ?? row.interface_input_errors);
  const outErrors = asFiniteNumber(
    row.out_errors ?? row.interface_output_errors,
  );
  const inDiscards = asFiniteNumber(
    row.in_discards ?? row.interface_input_discard_pkts,
  );
  const outDiscards = asFiniteNumber(
    row.out_discards ?? row.interface_output_discard_pkts,
  );

  return {
    sourceKind: "sflow_phy",
    timestamp: asEpochSeconds(row._time),
    device,
    interface: ifaceRaw,
    canonKey: canonicalInterfaceKey(ifaceRaw),
    sourcetype: asString(row.sourcetype) || SFLOW_SOURCETYPE,
    ...(operState ? { operState } : {}),
    ...(speed ? { speed } : {}),
    ...(ifIndex !== undefined ? { ifIndex } : {}),
    ...(fcsErrors !== undefined ? { fcsErrors: Math.max(0, fcsErrors) } : {}),
    ...(symbolErrors !== undefined
      ? { symbolErrors: Math.max(0, symbolErrors) }
      : {}),
    ...(inErrors !== undefined ? { inErrors: Math.max(0, inErrors) } : {}),
    ...(outErrors !== undefined ? { outErrors: Math.max(0, outErrors) } : {}),
    ...(inDiscards !== undefined
      ? { inDiscards: Math.max(0, inDiscards) }
      : {}),
    ...(outDiscards !== undefined
      ? { outDiscards: Math.max(0, outDiscards) }
      : {}),
    hasErrorCounters:
      fcsErrors !== undefined ||
      symbolErrors !== undefined ||
      inErrors !== undefined ||
      outErrors !== undefined,
    hasDiscardCounters: inDiscards !== undefined || outDiscards !== undefined,
  };
}

/**
 * Normalizes a single allowlist-projected DME or ND interface event row.
 */
export function normalizeInterfaceDmeRow(
  row: ProtocolRow,
): NormalizedInterfaceDmeEvent | undefined {
  const device = asString(row.host);
  const ifaceRaw =
    asString(row.interface) ||
    asString(row.interface_name) ||
    extractInterfaceFromDn(asString(row.dn));
  if (!device || !ifaceRaw) return undefined;

  const adminState = normalizeStateValue(row.admin_state ?? row.adminSt);
  const operState = normalizeStateValue(row.oper_state ?? row.operSt);
  const speed = formatInterfaceSpeed(row.speed);
  const mtuVal = asFiniteNumber(row.mtu);
  const mtu =
    mtuVal !== undefined && mtuVal > 0 ? Math.trunc(mtuVal) : undefined;

  const crcErrors = asFiniteNumber(row.crc_errors);
  const inErrors = asFiniteNumber(row.in_errors);
  const outErrors = asFiniteNumber(row.out_errors);
  const inDiscards = asFiniteNumber(row.in_discards);
  const outDiscards = asFiniteNumber(row.out_discards);
  const rxDrops = asFiniteNumber(row.rx_drops);
  const txDrops = asFiniteNumber(row.tx_drops);
  const inOctets = asFiniteNumber(row.in_octets ?? row.rx_bytes);
  const outOctets = asFiniteNumber(row.out_octets ?? row.tx_bytes);
  const utilizationPct = asFiniteNumber(row.utilization_pct);
  const flapCount = asFiniteNumber(row.flap_count);
  const descr = asString(row.descr) || undefined;
  const dn = asString(row.dn) || undefined;

  return {
    sourceKind: "dme",
    timestamp: asEpochSeconds(row._time),
    device,
    interface: ifaceRaw,
    canonKey: canonicalInterfaceKey(ifaceRaw),
    sourcetype: asString(row.sourcetype) || "cisco:dc:nexus9k:dme",
    ...(dn ? { dn } : {}),
    ...(descr ? { descr } : {}),
    ...(adminState ? { adminState } : {}),
    ...(operState ? { operState } : {}),
    ...(speed ? { speed } : {}),
    ...(mtu !== undefined ? { mtu } : {}),
    ...(crcErrors !== undefined ? { crcErrors: Math.max(0, crcErrors) } : {}),
    ...(inErrors !== undefined ? { inErrors: Math.max(0, inErrors) } : {}),
    ...(outErrors !== undefined ? { outErrors: Math.max(0, outErrors) } : {}),
    ...(inDiscards !== undefined
      ? { inDiscards: Math.max(0, inDiscards) }
      : {}),
    ...(outDiscards !== undefined
      ? { outDiscards: Math.max(0, outDiscards) }
      : {}),
    ...(rxDrops !== undefined ? { rxDrops: Math.max(0, rxDrops) } : {}),
    ...(txDrops !== undefined ? { txDrops: Math.max(0, txDrops) } : {}),
    ...(inOctets !== undefined ? { inOctets: Math.max(0, inOctets) } : {}),
    ...(outOctets !== undefined ? { outOctets: Math.max(0, outOctets) } : {}),
    ...(utilizationPct !== undefined
      ? { utilizationPct: Math.max(0, Math.min(100, utilizationPct)) }
      : {}),
    ...(flapCount !== undefined ? { flapCount: Math.max(0, flapCount) } : {}),
    hasErrorCounters:
      crcErrors !== undefined ||
      inErrors !== undefined ||
      outErrors !== undefined,
    hasDiscardCounters:
      inDiscards !== undefined ||
      outDiscards !== undefined ||
      rxDrops !== undefined ||
      txDrops !== undefined,
  };
}

/**
 * Normalizes a syslog row via the shared `nxosSyslog.ts` adapter and filters
 * to interface link, error, and DOM transceiver events.
 */
export function normalizeInterfaceSyslogRow(
  row: ProtocolRow,
  indexInBatch: number,
): NormalizedInterfaceSyslogEvent | undefined {
  const ev = normalizeSyslogRow(row, indexInBatch);
  if (!ev) return undefined;
  const catUpper = ev.category.toUpperCase();
  const isInterfaceEvent =
    ev.domain === "link" ||
    INTERFACE_SYSLOG_CATEGORIES.has(catUpper) ||
    INTERFACE_SYSLOG_MNEMONIC_RE.test(ev.mnemonic);
  if (!isInterfaceEvent) return undefined;

  let iface = ev.interface
    ? extractInterfaceFromDn(ev.interface) || ev.interface
    : "";
  if (!iface && ev.summary) {
    const match = SYSLOG_IFACE_RE.exec(ev.summary);
    if (match) iface = match[1].trim();
  }
  if (!iface) return undefined;

  const mnem = ev.mnemonic.toUpperCase();
  const sumLower = ev.summary.toLowerCase();
  const isDown =
    mnem.startsWith("IF_DOWN") ||
    mnem === "ERR_DISABLE" ||
    (mnem.includes("UPDOWN") && /\bdown\b/.test(sumLower));
  const isUp =
    mnem.startsWith("IF_UP") ||
    (mnem.includes("UPDOWN") && /\bup\b/.test(sumLower));
  const isFlapTransition = isDown || isUp;
  const isDomWarning =
    catUpper === "TRANSCEIVER" ||
    mnem.startsWith("DOM_") ||
    mnem.includes("DOM_");
  const isError =
    mnem.startsWith("IF_ERROR") ||
    mnem.includes("ERR_DISABLE") ||
    (!isFlapTransition && !isDomWarning && ev.severity <= 3);

  return {
    id: ev.id,
    sourceKind: "syslog",
    timestamp: ev.timestamp,
    device: ev.host,
    interface: iface,
    canonKey: canonicalInterfaceKey(iface),
    category: ev.category,
    severity: ev.severity,
    mnemonic: ev.mnemonic,
    summary: ev.summary,
    isDown,
    isUp,
    isFlapTransition,
    isError,
    isDomWarning,
    stateEvent: ev,
  };
}

export function percentile(
  values: readonly number[],
  pct: number,
): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1),
  );
  return sorted[idx];
}

function roundMetric(val: number): number {
  return val < 10 ? Math.round(val * 10) / 10 : Math.round(val);
}

function buildSparklineBuckets(
  items: readonly { timestamp?: number; value: number | undefined }[],
  earliest: number,
  latest: number,
  mode: "max" | "sum",
  bucketCount = 6,
): number[] {
  const buckets = Math.max(4, Math.min(MAX_TREND_BUCKETS, bucketCount));
  const span = Math.max(1, latest - earliest);
  const grouped: number[][] = Array.from({ length: buckets }, () => []);
  for (const item of items) {
    if (item.value === undefined) continue;
    const ts = item.timestamp ?? earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    grouped[idx].push(item.value);
  }
  const points = grouped.map((bucket) => {
    if (!bucket.length) return undefined;
    return mode === "sum"
      ? bucket.reduce((a, b) => a + b, 0)
      : Math.max(...bucket);
  });
  const present = points.filter((p): p is number => p !== undefined);
  return present.length >= 4 ? present : [];
}

function buildMatrixCellLabel(
  row: InterfaceHealthRow,
  thresholds: ResolvedInterfaceHealthThresholds,
): string {
  if (row.status === "not_covered") return "Not covered";
  if (row.attention) {
    if (row.adminUpOperDown) return "Admin up / Down";
    if ((row.crcErrors ?? 0) >= thresholds.errorWarnCount) {
      return `${formatCount(row.crcErrors)} CRC`;
    }
    if ((row.fcsErrors ?? 0) >= thresholds.errorWarnCount) {
      return `${formatCount(row.fcsErrors)} FCS`;
    }
    if ((row.symbolErrors ?? 0) >= thresholds.errorWarnCount) {
      return `${formatCount(row.symbolErrors)} sym`;
    }
    if ((row.totalErrors ?? 0) >= thresholds.errorWarnCount) {
      return `${formatCount(row.totalErrors)} err`;
    }
    if ((row.totalDiscards ?? 0) >= thresholds.discardWarnCount) {
      return `${formatCount(row.totalDiscards)} disc`;
    }
    if ((row.flapCount ?? 0) >= thresholds.flapWarnCount) {
      return `${formatCount(row.flapCount)} flaps`;
    }
    if (
      row.utilizationPct !== undefined &&
      row.utilizationPct >= thresholds.utilizationWarnPct
    ) {
      return `${Math.round(row.utilizationPct)}% util`;
    }
    if (row.lastMnemonic) {
      if (row.lastMnemonic.includes("DOM_")) return "DOM warn";
      if (row.lastMnemonic.includes("IF_ERROR")) return "IF_ERROR";
      if (row.lastMnemonic.startsWith("IF_DOWN")) return "Link down";
    }
    return "Attention";
  }
  if (row.utilizationPct !== undefined) {
    return `${Math.round(row.utilizationPct)}%`;
  }
  if (row.hasCounterCoverage) {
    return `${formatCount(row.totalErrors ?? 0)} err`;
  }
  return "OK";
}

/**
 * Pure aggregation of normalized DME/metrics/Catalyst/Meraki/sFlow observations
 * and syslog link/DOM events into Overview rows, KPI tiles, HeatMatrix cells,
 * DistributionBar, SwimlaneTimeline, and a single-sentence verdict.
 */
export function buildInterfaceHealthAnalysis(options: {
  dmeEvents: readonly {
    event: NormalizedInterfaceDmeEvent;
    indexName: string;
  }[];
  syslogEvents: readonly {
    event: NormalizedInterfaceSyslogEvent;
    indexName: string;
  }[];
  metricTrendEvents?: readonly {
    event: NormalizedInterfaceDmeEvent;
    indexName: string;
  }[];
  thresholds: ResolvedInterfaceHealthThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  unqualifiedReasons?: readonly string[];
}): InterfaceHealthInvestigationResult {
  const {
    dmeEvents,
    syslogEvents,
    metricTrendEvents,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    unqualifiedReasons,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial =
    outcomes.some((o) => o.state === "partial") || capped || anyDegraded;

  if (!dmeEvents.length && !syslogEvents.length) {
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
        distribution: [],
        distributionTitle: "",
        timelineEvents: [],
        outcomes,
        capped,
        sourceMode: "none",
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
        distribution: [],
        distributionTitle: "",
        timelineEvents: [],
        outcomes,
        capped,
        sourceMode: "none",
        bannerState: "unavailable",
        bannerReason:
          outcomes.find((o) => o.state === "unavailable")?.detail ??
          "Configured source failed to complete.",
        checkedAt: nowSec,
      };
    }
    if (anyPartial) {
      return {
        verdict:
          "Search hit row cap before matching interface events were found — narrow the UTC window or filter.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Capped",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        distributionTitle: "",
        timelineEvents: [],
        outcomes,
        capped,
        sourceMode: "none",
        bannerState: "partial",
        bannerReason:
          "Search hit row cap before matching interface events were found — narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (unqualifiedReasons && unqualifiedReasons.length > 0) {
      const reason = unqualifiedReasons[0];
      return {
        verdict: reason,
        verdictStatus: "not_covered",
        coverageStatus: "not_covered",
        coverageLabel: "Not covered",
        kpis: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        distribution: [],
        distributionTitle: "",
        timelineEvents: [],
        outcomes,
        capped,
        sourceMode: "none",
        bannerState: "unavailable",
        bannerReason: reason,
        checkedAt: nowSec,
      };
    }
    const emptyActiveCount = outcomes.filter(
      (o) => o.state === "complete" || o.state === "partial",
    ).length;
    return {
      verdict:
        "No matching interface DME counters or link syslog events observed in this UTC window.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel:
        emptyActiveCount > 0
          ? `${emptyActiveCount} ${emptyActiveCount === 1 ? "source" : "sources"}`
          : "None observed",
      kpis: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      distribution: [],
      distributionTitle: "",
      timelineEvents: [],
      outcomes,
      capped,
      sourceMode: "none",
      bannerState: "empty",
      bannerReason:
        "Try widening the UTC window or clearing the device or interface filter.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    device: string;
    interfaceDisplay: string;
    dme: NormalizedInterfaceDmeEvent[];
    syslog: NormalizedInterfaceSyslogEvent[];
    indexName: string;
  }

  const groups = new Map<string, GroupBucket>();

  for (const entry of dmeEvents) {
    const key = `${entry.event.device.toLowerCase()}\0${entry.event.canonKey}`;
    const existing = groups.get(key);
    if (existing) {
      existing.dme.push(entry.event);
      existing.interfaceDisplay = preferInterfaceDisplayName(
        existing.interfaceDisplay,
        entry.event.interface,
      );
      existing.indexName = entry.indexName;
    } else {
      groups.set(key, {
        device: entry.event.device,
        interfaceDisplay: entry.event.interface,
        dme: [entry.event],
        syslog: [],
        indexName: entry.indexName,
      });
    }
  }

  for (const entry of syslogEvents) {
    const key = `${entry.event.device.toLowerCase()}\0${entry.event.canonKey}`;
    const existing = groups.get(key);
    if (existing) {
      existing.syslog.push(entry.event);
      existing.interfaceDisplay = preferInterfaceDisplayName(
        existing.interfaceDisplay,
        entry.event.interface,
      );
    } else {
      groups.set(key, {
        device: entry.event.device,
        interfaceDisplay: entry.event.interface,
        dme: [],
        syslog: [entry.event],
        indexName: entry.indexName,
      });
    }
  }

  const allMetricsObs =
    dmeEvents.length > 0 &&
    dmeEvents.every((d) => d.event.sourceKind === "sc4snmp_metrics");
  const sourceMode: InterfaceHealthInvestigationResult["sourceMode"] =
    dmeEvents.length > 0 && syslogEvents.length > 0
      ? "mixed"
      : allMetricsObs
        ? "metrics_only"
        : dmeEvents.length > 0
          ? "dme_only"
          : "syslog_only";

  const rows: InterfaceHealthRow[] = [];

  for (const group of groups.values()) {
    const sortedDme = [...group.dme].sort(
      (a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0),
    );
    const sortedSyslog = [...group.syslog].sort(
      (a, b) => a.timestamp - b.timestamp,
    );

    const isCumulativeRmonDn = (dn?: string): boolean =>
      Boolean(dn && /\/dbg(?:IfIn|IfOut|EtherStats)\b/i.test(dn));

    interface CounterAccumulator {
      rmonFirst?: number;
      rmonLast?: number;
      rmonCount: number;
      directLast?: number;
    }
    const makeAcc = (): CounterAccumulator => ({ rmonCount: 0 });
    const recordCounter = (
      acc: CounterAccumulator,
      val: number | undefined,
      cumulativeRmon: boolean,
    ): void => {
      if (val === undefined) return;
      if (cumulativeRmon) {
        if (acc.rmonFirst === undefined) acc.rmonFirst = val;
        acc.rmonLast = val;
        acc.rmonCount += 1;
      } else {
        acc.directLast = val;
      }
    };
    const resolveCounter = (acc: CounterAccumulator): number | undefined => {
      if (
        acc.rmonCount >= 2 &&
        acc.rmonFirst !== undefined &&
        acc.rmonLast !== undefined
      ) {
        return Math.max(0, acc.rmonLast - acc.rmonFirst);
      }
      return acc.directLast;
    };

    const crcAcc = makeAcc();
    const fcsAcc = makeAcc();
    const symAcc = makeAcc();
    const inErrAcc = makeAcc();
    const outErrAcc = makeAcc();
    const inDiscAcc = makeAcc();
    const outDiscAcc = makeAcc();
    const rxDropAcc = makeAcc();
    const txDropAcc = makeAcc();

    let descr: string | undefined;
    let adminState: string | undefined;
    let operState: string | undefined;
    let speed: string | undefined;
    let mtu: number | undefined;
    let inOctets: number | undefined;
    let outOctets: number | undefined;
    let dmeFlapCount: number | undefined;
    let peakUtilizationPct: number | undefined;
    let utilInPct: number | undefined;
    let utilOutPct: number | undefined;
    let ifInOctetsRate: number | undefined;
    let ifOutOctetsRate: number | undefined;
    let ifInErrorsRate: number | undefined;
    let ifOutErrorsRate: number | undefined;
    let ifInDiscardsRate: number | undefined;
    let ifOutDiscardsRate: number | undefined;
    let ifHighSpeedMbps: number | undefined;
    let ifIndex: number | undefined;
    let portId: string | undefined;
    let deviceSerial: string | undefined;
    let missingMetricDirection = false;
    let isSinglePollMetric = false;
    let isRateMetrics = false;
    let latestDmeTs: number | undefined;

    for (const ev of sortedDme) {
      const rmon = isCumulativeRmonDn(ev.dn);
      if (ev.timestamp !== undefined) latestDmeTs = ev.timestamp;
      if (ev.descr !== undefined) descr = ev.descr;
      if (ev.adminState !== undefined) adminState = ev.adminState;
      if (ev.operState !== undefined) operState = ev.operState;
      if (ev.speed !== undefined) speed = ev.speed;
      if (ev.mtu !== undefined) mtu = ev.mtu;
      if (ev.ifIndex !== undefined) ifIndex = ev.ifIndex;
      if (ev.portId !== undefined) portId = ev.portId;
      if (ev.deviceSerial !== undefined) deviceSerial = ev.deviceSerial;
      if (ev.ifHighSpeedMbps !== undefined)
        ifHighSpeedMbps = ev.ifHighSpeedMbps;
      if (ev.sourceKind === "sc4snmp_metrics") isRateMetrics = true;
      if (ev.ifInOctetsRate !== undefined) ifInOctetsRate = ev.ifInOctetsRate;
      if (ev.ifOutOctetsRate !== undefined)
        ifOutOctetsRate = ev.ifOutOctetsRate;
      if (ev.ifInErrorsRate !== undefined) ifInErrorsRate = ev.ifInErrorsRate;
      if (ev.ifOutErrorsRate !== undefined)
        ifOutErrorsRate = ev.ifOutErrorsRate;
      if (ev.ifInDiscardsRate !== undefined)
        ifInDiscardsRate = ev.ifInDiscardsRate;
      if (ev.ifOutDiscardsRate !== undefined)
        ifOutDiscardsRate = ev.ifOutDiscardsRate;
      if (ev.utilInPct !== undefined) utilInPct = ev.utilInPct;
      if (ev.utilOutPct !== undefined) utilOutPct = ev.utilOutPct;
      if (ev.missingMetricDirection) missingMetricDirection = true;
      if (ev.isSinglePollMetric) isSinglePollMetric = true;
      recordCounter(crcAcc, ev.crcErrors, rmon);
      recordCounter(fcsAcc, ev.fcsErrors, rmon);
      recordCounter(symAcc, ev.symbolErrors, rmon);
      recordCounter(inErrAcc, ev.inErrors, rmon);
      recordCounter(outErrAcc, ev.outErrors, rmon);
      recordCounter(inDiscAcc, ev.inDiscards, rmon);
      recordCounter(outDiscAcc, ev.outDiscards, rmon);
      recordCounter(rxDropAcc, ev.rxDrops, rmon);
      recordCounter(txDropAcc, ev.txDrops, rmon);
      if (ev.inOctets !== undefined) inOctets = ev.inOctets;
      if (ev.outOctets !== undefined) outOctets = ev.outOctets;
      if (ev.flapCount !== undefined) dmeFlapCount = ev.flapCount;
      if (ev.utilizationPct !== undefined) {
        peakUtilizationPct =
          peakUtilizationPct === undefined
            ? ev.utilizationPct
            : Math.max(peakUtilizationPct, ev.utilizationPct);
      }
    }

    const crcErrors = resolveCounter(crcAcc);
    const fcsErrors = resolveCounter(fcsAcc);
    const symbolErrors = resolveCounter(symAcc);
    const inErrors = resolveCounter(inErrAcc);
    const outErrors = resolveCounter(outErrAcc);
    const inDiscards = resolveCounter(inDiscAcc);
    const outDiscards = resolveCounter(outDiscAcc);
    const rxDrops = resolveCounter(rxDropAcc);
    const txDrops = resolveCounter(txDropAcc);

    const hasErrorCounters =
      crcErrors !== undefined ||
      fcsErrors !== undefined ||
      symbolErrors !== undefined ||
      inErrors !== undefined ||
      outErrors !== undefined;
    const hasDiscardCounters =
      inDiscards !== undefined ||
      outDiscards !== undefined ||
      rxDrops !== undefined ||
      txDrops !== undefined;
    const hasCounterCoverage = hasErrorCounters || hasDiscardCounters;
    const hasUtilizationCoverage = peakUtilizationPct !== undefined;
    const hasStateCoverage = Boolean(adminState || operState);
    const hasSyslogCoverage = sortedSyslog.length > 0;

    const totalErrors = hasErrorCounters
      ? (crcErrors ?? 0) +
        (fcsErrors ?? 0) +
        (symbolErrors ?? 0) +
        (inErrors ?? 0) +
        (outErrors ?? 0)
      : undefined;
    const totalDiscards = hasDiscardCounters
      ? (inDiscards ?? 0) + (outDiscards ?? 0) + (rxDrops ?? 0) + (txDrops ?? 0)
      : undefined;

    const syslogFlaps = sortedSyslog.filter((e) => e.isFlapTransition).length;
    const hasFlapMeasurement =
      dmeFlapCount !== undefined || syslogEvents.length > 0;
    const flapCount = hasFlapMeasurement
      ? Math.max(dmeFlapCount ?? 0, syslogFlaps)
      : undefined;

    const latestSyslog = sortedSyslog[sortedSyslog.length - 1];
    const latestSyslogDown =
      latestSyslog !== undefined &&
      latestSyslog.isDown &&
      (latestDmeTs === undefined ||
        latestSyslog.timestamp >= latestDmeTs ||
        operState === "down");

    const adminUpOperDown =
      (adminState === "up" && Boolean(operState) && operState !== "up") ||
      (!adminState && operState === "down");

    const syslogErrorEvents = sortedSyslog.filter((e) => e.isError);
    const syslogDomEvents = sortedSyslog.filter((e) => e.isDomWarning);

    const reasons: string[] = [];
    if (adminUpOperDown) {
      reasons.push(
        adminState === "up"
          ? `Admin up / Oper ${operState}`
          : `Oper ${operState}`,
      );
    } else if (!hasStateCoverage && latestSyslogDown) {
      reasons.push(`Link down via syslog (${latestSyslog.mnemonic})`);
    }
    if (crcErrors !== undefined && crcErrors >= thresholds.errorWarnCount) {
      reasons.push(
        `${formatCount(crcErrors)} CRC ${crcErrors === 1 ? "error" : "errors"} (≥ ${thresholds.errorWarnCount})`,
      );
    } else if (
      fcsErrors !== undefined &&
      fcsErrors >= thresholds.errorWarnCount
    ) {
      reasons.push(
        `${formatCount(fcsErrors)} FCS ${fcsErrors === 1 ? "error" : "errors"} (≥ ${thresholds.errorWarnCount})`,
      );
    } else if (
      symbolErrors !== undefined &&
      symbolErrors >= thresholds.errorWarnCount
    ) {
      reasons.push(
        `${formatCount(symbolErrors)} symbol ${symbolErrors === 1 ? "error" : "errors"} (≥ ${thresholds.errorWarnCount})`,
      );
    } else if (
      totalErrors !== undefined &&
      totalErrors >= thresholds.errorWarnCount
    ) {
      reasons.push(
        `${formatCount(totalErrors)} interface ${totalErrors === 1 ? "error" : "errors"} (≥ ${thresholds.errorWarnCount})`,
      );
    }
    if (
      totalDiscards !== undefined &&
      totalDiscards >= thresholds.discardWarnCount
    ) {
      reasons.push(
        `${formatCount(totalDiscards)} discards/drops (≥ ${thresholds.discardWarnCount})`,
      );
    }
    if (flapCount !== undefined && flapCount >= thresholds.flapWarnCount) {
      reasons.push(
        `${formatCount(flapCount)} link ${flapCount === 1 ? "flap" : "flaps"} (≥ ${thresholds.flapWarnCount})`,
      );
    }
    if (
      peakUtilizationPct !== undefined &&
      peakUtilizationPct >= thresholds.utilizationWarnPct
    ) {
      reasons.push(
        `${peakUtilizationPct.toFixed(1)}% peak utilization (≥ ${thresholds.utilizationWarnPct}%)`,
      );
    }
    if (syslogErrorEvents.length > 0) {
      reasons.push(
        `Syslog error: ${syslogErrorEvents[syslogErrorEvents.length - 1].mnemonic}`,
      );
    }
    if (syslogDomEvents.length > 0) {
      reasons.push(
        `Optical DOM warning: ${syslogDomEvents[syslogDomEvents.length - 1].mnemonic}`,
      );
    }

    const isDmePresent = sortedDme.length > 0;
    const primaryKind = sortedDme[0]?.sourceKind;
    const rowSourceKind: InterfaceHealthRow["sourceKind"] =
      isDmePresent && hasSyslogCoverage
        ? "dme_and_syslog"
        : isDmePresent
          ? primaryKind === "dme" || !primaryKind
            ? "dme_only"
            : primaryKind
          : "syslog_only";

    const attention = reasons.length > 0;
    // Never mark a syslog-only row, metrics-missing-direction row, or Meraki
    // config-only snapshot green `ok` when coverage is incomplete.
    const status: ProtocolStatus = attention
      ? "attention"
      : (!hasCounterCoverage && !hasStateCoverage && !hasUtilizationCoverage) ||
          rowSourceKind === "syslog_only" ||
          (rowSourceKind === "sc4snmp_metrics" && missingMetricDirection) ||
          (rowSourceKind === "meraki_switch" &&
            !operState &&
            !hasCounterCoverage)
        ? "not_covered"
        : "ok";

    const rowReasons = [...reasons];
    if (!attention && rowSourceKind === "syslog_only") {
      rowReasons.push(
        "Syslog link events only — DME interface error counters and utilization are not covered.",
      );
    } else if (rowSourceKind === "sc4snmp_metrics" && isSinglePollMetric) {
      rowReasons.push(
        "Single-poll or counter-reset window — | mstats rate() requires ≥2 non-reset counter samples; missing rates stay Not covered.",
      );
    } else if (rowSourceKind === "sc4snmp_metrics" && missingMetricDirection) {
      if (utilInPct === undefined) {
        rowReasons.push(
          "Inbound utilization rate not covered (missing metric, counter reset, or <2 poll samples).",
        );
      }
      if (utilOutPct === undefined) {
        rowReasons.push(
          "Outbound utilization rate not covered (missing metric, counter reset, or <2 poll samples).",
        );
      }
      if ((ifInErrorsRate === undefined) !== (ifOutErrorsRate === undefined)) {
        rowReasons.push("One error counter direction is not covered.");
      }
    } else if (
      !attention &&
      rowSourceKind === "meraki_switch" &&
      !operState &&
      !hasCounterCoverage
    ) {
      rowReasons.push(
        "Meraki switchport configuration snapshot only — operational link state and error counters are not covered.",
      );
    }

    const allTimestamps = [
      ...sortedDme
        .map((e) => e.timestamp)
        .filter((t): t is number => t !== undefined),
      ...sortedSyslog.map((e) => e.timestamp),
    ];

    rows.push({
      id: makeInterfaceRowId(group.device, group.interfaceDisplay),
      attention,
      device: group.device,
      interface: group.interfaceDisplay,
      ...(descr ? { descr } : {}),
      ...(adminState ? { adminState } : {}),
      ...(operState ? { operState } : {}),
      adminUpOperDown,
      ...(speed ? { speed } : {}),
      ...(mtu !== undefined ? { mtu } : {}),
      ...(crcErrors !== undefined ? { crcErrors } : {}),
      ...(fcsErrors !== undefined ? { fcsErrors } : {}),
      ...(symbolErrors !== undefined ? { symbolErrors } : {}),
      ...(inErrors !== undefined ? { inErrors } : {}),
      ...(outErrors !== undefined ? { outErrors } : {}),
      ...(totalErrors !== undefined ? { totalErrors } : {}),
      ...(inDiscards !== undefined ? { inDiscards } : {}),
      ...(outDiscards !== undefined ? { outDiscards } : {}),
      ...(rxDrops !== undefined ? { rxDrops } : {}),
      ...(txDrops !== undefined ? { txDrops } : {}),
      ...(totalDiscards !== undefined ? { totalDiscards } : {}),
      ...(inOctets !== undefined ? { inOctets } : {}),
      ...(outOctets !== undefined ? { outOctets } : {}),
      ...(flapCount !== undefined ? { flapCount } : {}),
      ...(peakUtilizationPct !== undefined
        ? { utilizationPct: peakUtilizationPct }
        : {}),
      ...(utilInPct !== undefined ? { utilInPct } : {}),
      ...(utilOutPct !== undefined ? { utilOutPct } : {}),
      ...(ifInOctetsRate !== undefined ? { ifInOctetsRate } : {}),
      ...(ifOutOctetsRate !== undefined ? { ifOutOctetsRate } : {}),
      ...(ifInErrorsRate !== undefined ? { ifInErrorsRate } : {}),
      ...(ifOutErrorsRate !== undefined ? { ifOutErrorsRate } : {}),
      ...(ifInDiscardsRate !== undefined ? { ifInDiscardsRate } : {}),
      ...(ifOutDiscardsRate !== undefined ? { ifOutDiscardsRate } : {}),
      ...(ifHighSpeedMbps !== undefined ? { ifHighSpeedMbps } : {}),
      ...(ifIndex !== undefined ? { ifIndex } : {}),
      ...(portId ? { portId } : {}),
      ...(deviceSerial ? { deviceSerial } : {}),
      ...(isRateMetrics ? { isRateMetrics } : {}),
      ...(missingMetricDirection ? { missingMetricDirection } : {}),
      hasStateCoverage,
      hasCounterCoverage,
      hasUtilizationCoverage,
      hasSyslogCoverage,
      sourceKind: rowSourceKind,
      ...(latestSyslog ? { lastMnemonic: latestSyslog.mnemonic } : {}),
      recentSyslog: [...sortedSyslog]
        .reverse()
        .slice(0, 10)
        .map((e) => ({
          timestamp: e.timestamp,
          mnemonic: e.mnemonic,
          severity: e.severity,
          summary: e.summary,
        })),
      status,
      reasons: rowReasons,
      indexName: group.indexName,
      ...(allTimestamps.length
        ? { firstSeen: Math.min(...allTimestamps) }
        : {}),
      ...(allTimestamps.length ? { lastSeen: Math.max(...allTimestamps) } : {}),
    });
  }

  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    if (a.adminUpOperDown !== b.adminUpOperDown)
      return a.adminUpOperDown ? -1 : 1;
    if ((b.totalErrors ?? -1) !== (a.totalErrors ?? -1)) {
      return (b.totalErrors ?? -1) - (a.totalErrors ?? -1);
    }
    if ((b.flapCount ?? -1) !== (a.flapCount ?? -1)) {
      return (b.flapCount ?? -1) - (a.flapCount ?? -1);
    }
    if ((b.totalDiscards ?? -1) !== (a.totalDiscards ?? -1)) {
      return (b.totalDiscards ?? -1) - (a.totalDiscards ?? -1);
    }
    if ((b.utilizationPct ?? -1) !== (a.utilizationPct ?? -1)) {
      return (b.utilizationPct ?? -1) - (a.utilizationPct ?? -1);
    }
    return a.id.localeCompare(b.id, undefined, { numeric: true });
  });

  // 4 single-metric KPI tiles
  const downOrMismatchedCount = rows.filter(
    (r) =>
      r.adminUpOperDown ||
      (!r.hasStateCoverage &&
        r.reasons.some((reason) => reason.startsWith("Link down via syslog"))),
  ).length;
  const anyStateOrSyslogDown =
    rows.some((r) => r.hasStateCoverage) || syslogEvents.length > 0;

  const anyCounterRows = rows.some((r) => r.hasCounterCoverage);
  const totalCrcAndErrors = rows.reduce(
    (sum, r) => sum + (r.totalErrors ?? 0),
    0,
  );
  const anyErrorViolation = rows.some(
    (r) =>
      (r.crcErrors ?? 0) >= thresholds.errorWarnCount ||
      (r.fcsErrors ?? 0) >= thresholds.errorWarnCount ||
      (r.symbolErrors ?? 0) >= thresholds.errorWarnCount ||
      (r.totalErrors ?? 0) >= thresholds.errorWarnCount,
  );

  const anyFlapSource = rows.some((r) => r.flapCount !== undefined);
  const totalFlaps = rows.reduce((sum, r) => sum + (r.flapCount ?? 0), 0);
  const anyFlapViolation = rows.some(
    (r) => (r.flapCount ?? 0) >= thresholds.flapWarnCount,
  );

  const utilValues = rows
    .map((r) => r.utilizationPct)
    .filter((v): v is number => v !== undefined);
  const peakUtil = utilValues.length ? Math.max(...utilValues) : undefined;

  const sparkSource =
    metricTrendEvents && metricTrendEvents.length > 0
      ? metricTrendEvents
      : dmeEvents;
  const errSpark = buildSparklineBuckets(
    sparkSource.map((d) => ({
      timestamp: d.event.timestamp,
      value: d.event.hasErrorCounters
        ? (d.event.crcErrors ?? 0) +
          (d.event.fcsErrors ?? 0) +
          (d.event.symbolErrors ?? 0) +
          (d.event.inErrors ?? 0) +
          (d.event.outErrors ?? 0)
        : undefined,
    })),
    earliest,
    latest,
    "sum",
  );
  const flapSpark = buildSparklineBuckets(
    syslogEvents.map((s) => ({
      timestamp: s.event.timestamp,
      value: s.event.isFlapTransition ? 1 : 0,
    })),
    earliest,
    latest,
    "sum",
  );
  const utilSpark = buildSparklineBuckets(
    sparkSource.map((d) => ({
      timestamp: d.event.timestamp,
      value: d.event.utilizationPct,
    })),
    earliest,
    latest,
    "max",
  );

  const kpis: ProtocolKpi[] = [
    {
      id: "down-mismatched",
      label: "Down / Mismatched",
      value: anyStateOrSyslogDown
        ? formatCount(downOrMismatchedCount)
        : "Not covered",
      ...(anyStateOrSyslogDown
        ? { unit: downOrMismatchedCount === 1 ? "intf" : "intfs" }
        : {}),
      status: !anyStateOrSyslogDown
        ? "not_covered"
        : downOrMismatchedCount > 0
          ? "attention"
          : "ok",
    },
    {
      id: "crc-errors",
      label: "CRC & Errors",
      value: anyCounterRows ? formatCount(totalCrcAndErrors) : "Not covered",
      ...(anyCounterRows
        ? { unit: totalCrcAndErrors === 1 ? "error" : "errors" }
        : {}),
      status: !anyCounterRows
        ? "not_covered"
        : anyErrorViolation
          ? "attention"
          : "ok",
      ...(errSpark.length ? { sparkline: errSpark } : {}),
    },
    {
      id: "link-flaps",
      label: "Link Flaps",
      value: anyFlapSource ? formatCount(totalFlaps) : "Not covered",
      ...(anyFlapSource ? { unit: totalFlaps === 1 ? "flap" : "flaps" } : {}),
      status: !anyFlapSource
        ? "not_covered"
        : anyFlapViolation
          ? "attention"
          : "ok",
      ...(flapSpark.length ? { sparkline: flapSpark } : {}),
    },
    {
      id: "peak-utilization",
      label: "Peak Utilization",
      value:
        peakUtil !== undefined
          ? `${peakUtil < 10 ? peakUtil.toFixed(1) : Math.round(peakUtil)}%`
          : "Not covered",
      status:
        peakUtil === undefined
          ? "not_covered"
          : peakUtil >= thresholds.utilizationWarnPct
            ? "attention"
            : "ok",
      ...(utilSpark.length ? { sparkline: utilSpark } : {}),
    },
  ];

  // Compact interface-first label (`Eth1/50 · leaf2`) so sibling interfaces on
  // the same host never clip to identical prefixes; never truncate IPv4/IPv6.
  const formatCompactIntfLabel = (device: string, iface: string): string => {
    const shortHost =
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(device) || device.includes(":")
        ? device
        : device.split(".")[0] || device;
    const shortIface = iface
      .replace(/^Ethernet/i, "Eth")
      .replace(/^port-channel/i, "Po");
    return `${shortIface} · ${shortHost}`;
  };

  // Matrix: Device × Interface (flagged devices sorted first)
  const flaggedIfaceDevices = new Set(
    rows.filter((r) => r.attention).map((r) => r.device),
  );
  const matrixRows = [...new Set(rows.map((r) => r.device))].sort((a, b) => {
    const aFlag = flaggedIfaceDevices.has(a);
    const bFlag = flaggedIfaceDevices.has(b);
    if (aFlag !== bFlag) return aFlag ? -1 : 1;
    return a.localeCompare(b, undefined, { numeric: true });
  });
  const matrixCols = [...new Set(rows.map((r) => r.interface))].sort((a, b) =>
    a.localeCompare(b, undefined, { numeric: true }),
  );
  const matrixCells: ProtocolMatrixCell[] = rows.map((row) => ({
    row: row.device,
    col: row.interface,
    status: row.status,
    value: buildMatrixCellLabel(row, thresholds),
    count: (row.totalErrors ?? 0) + (row.flapCount ?? 0),
    detail: row.reasons.length
      ? row.reasons.join("; ")
      : "Interface state, counters, and flaps within bounds",
    itemId: row.id,
  }));

  // DistributionBar: Top interfaces by utilization % (or errors/discards if no util)
  let distribution: ProtocolDistributionMetric[] = [];
  let distributionTitle = "";

  if (utilValues.length > 0) {
    const utilByIntf = new Map<string, { label: string; values: number[] }>();
    for (const entry of dmeEvents) {
      if (entry.event.utilizationPct === undefined) continue;
      const id = makeInterfaceRowId(entry.event.device, entry.event.interface);
      const existing = utilByIntf.get(id);
      if (existing) {
        existing.values.push(entry.event.utilizationPct);
      } else {
        utilByIntf.set(id, {
          label: formatCompactIntfLabel(
            entry.event.device,
            entry.event.interface,
          ),
          values: [entry.event.utilizationPct],
        });
      }
    }
    distributionTitle = "Utilization (%)";
    distribution = [...utilByIntf.entries()]
      .map(([id, g]) => {
        const p50 = roundMetric(percentile(g.values, 50) ?? 0);
        const p95 = roundMetric(percentile(g.values, 95) ?? 0);
        return {
          id,
          label: g.label,
          p50,
          p95,
          max: 100,
          unit: "%",
          status: (p95 >= thresholds.utilizationWarnPct
            ? "attention"
            : "ok") as ProtocolStatus,
        };
      })
      .sort((a, b) => b.p95 - a.p95)
      .slice(0, 6);
  } else if (anyCounterRows) {
    distributionTitle = "Errors & discards";
    distribution = rows
      .filter((r) => (r.totalErrors ?? 0) + (r.totalDiscards ?? 0) > 0)
      .map((r) => {
        const err = r.totalErrors ?? 0;
        const total = err + (r.totalDiscards ?? 0);
        return {
          id: r.id,
          label: formatCompactIntfLabel(r.device, r.interface),
          p50: err,
          p95: total,
          count: total,
          unit: "pkts",
          status: (r.attention ? "attention" : "ok") as ProtocolStatus,
        };
      })
      .sort((a, b) => b.p95 - a.p95)
      .slice(0, 6);
  }

  // SwimlaneTimeline for syslog link flap / error events
  const timelineEvents: ProtocolTimelineEvent[] = [...syslogEvents]
    .sort((a, b) => a.event.timestamp - b.event.timestamp)
    .slice(0, 128)
    .map((entry) => ({
      id: entry.event.id,
      lane: formatCompactIntfLabel(entry.event.device, entry.event.interface),
      timestamp: entry.event.timestamp,
      kind:
        entry.event.isDown || entry.event.isError || entry.event.isDomWarning
          ? ("attention" as const)
          : entry.event.isUp
            ? ("ok" as const)
            : ("info" as const),
      label: entry.event.mnemonic,
      detail: entry.event.summary,
    }));

  // Single-sentence verdict (no threshold numbers in the headline)
  const flaggedRows = rows.filter((r) => r.attention);
  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (rows.length === 0) {
    verdict = "No interface observations were returned for this window.";
    verdictStatus = "none_observed";
  } else if (flaggedRows.length > 0) {
    const lead = flaggedRows[0];
    const leadDetail = lead.adminUpOperDown
      ? "admin up / oper down"
      : (lead.crcErrors ?? 0) >= thresholds.errorWarnCount
        ? `${formatCount(lead.crcErrors)} CRC errors`
        : (lead.fcsErrors ?? 0) >= thresholds.errorWarnCount
          ? `${formatCount(lead.fcsErrors)} FCS errors`
          : (lead.symbolErrors ?? 0) >= thresholds.errorWarnCount
            ? `${formatCount(lead.symbolErrors)} symbol errors`
            : (lead.totalErrors ?? 0) >= thresholds.errorWarnCount
              ? `${formatCount(lead.totalErrors)} errors`
              : (lead.flapCount ?? 0) >= thresholds.flapWarnCount
                ? `${formatCount(lead.flapCount)} link flaps`
                : (lead.totalDiscards ?? 0) >= thresholds.discardWarnCount
                  ? `${formatCount(lead.totalDiscards)} discards`
                  : lead.utilizationPct !== undefined &&
                      lead.utilizationPct >= thresholds.utilizationWarnPct
                    ? `${Math.round(lead.utilizationPct)}% utilization`
                    : (lead.lastMnemonic ?? "interface fault");
    verdict = `${flaggedRows.length} of ${rows.length} ${rows.length === 1 ? "interface needs" : "interfaces need"} attention: ${leadDetail} on ${lead.device} ${lead.interface}.`;
    verdictStatus = "attention";
  } else if (sourceMode === "syslog_only" && !anyCounterRows) {
    verdict = `Syslog events only (${rows.length} ${rows.length === 1 ? "interface" : "interfaces"} observed) — DME error counters and utilization are not covered.`;
    verdictStatus = "not_covered";
  } else if (rows.every((r) => r.status === "not_covered")) {
    verdict = rows.some((r) => r.missingMetricDirection)
      ? `${rows.length} ${rows.length === 1 ? "interface" : "interfaces"} observed, with missing rate directions or single-poll counter resets not covered.`
      : `${rows.length} ${rows.length === 1 ? "interface" : "interfaces"} observed, but error counters, link state, and utilization fields are not covered.`;
    verdictStatus = "not_covered";
  } else {
    const healthyCount = rows.filter((r) => r.status === "ok").length;
    const uncoveredCount = rows.filter(
      (r) => r.status === "not_covered",
    ).length;
    const anyStateRows = rows.some((r) => r.hasStateCoverage);
    const anyFlapRows = rows.some((r) => r.flapCount !== undefined);
    const anyUtilRows = utilValues.length > 0;
    const checked: string[] = [];
    const missing: string[] = [];
    if (anyCounterRows) checked.push("counters");
    else missing.push("error counters");
    if (anyStateRows) checked.push("link state");
    else missing.push("link state");
    if (anyFlapRows) checked.push("flaps");
    else missing.push("flaps");
    if (anyUtilRows) checked.push("utilization");
    else missing.push("utilization");
    const scopePrefix = `${healthyCount} of ${rows.length} ${rows.length === 1 ? "interface" : "interfaces"}`;
    const checkedClause = checked.length
      ? `healthy on ${checked.join(", ")}`
      : "healthy";
    const uncoveredRowNote =
      uncoveredCount > 0 ? ` · ${uncoveredCount} without full coverage` : "";
    const missingNote = missing.length
      ? ` — ${missing.join(", ")} not covered`
      : "";
    verdict = `${scopePrefix} ${checkedClause}${uncoveredRowNote}${missingNote}.`;
    verdictStatus = "ok";
  }
  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const anyStateRowsAll = rows.some((r) => r.hasStateCoverage);
  const anyFlapRowsAll = rows.some((r) => r.flapCount !== undefined);
  const anyUtilRowsAll = utilValues.length > 0;
  const coveredChecksCount =
    (anyCounterRows ? 1 : 0) +
    (anyStateRowsAll ? 1 : 0) +
    (anyFlapRowsAll ? 1 : 0) +
    (anyUtilRowsAll ? 1 : 0);
  const allRowsUncovered =
    rows.length > 0 && rows.every((r) => r.status === "not_covered");
  const anySourceFailed = anyBlocked || anyUnavailable;
  const coverageStatus: ProtocolStatus = anySourceFailed
    ? "attention"
    : (sourceMode === "syslog_only" && !anyCounterRows) ||
        allRowsUncovered ||
        rows.some((r) => r.missingMetricDirection) ||
        (coveredChecksCount > 0 && coveredChecksCount < 4)
      ? "not_covered"
      : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    sourceMode === "syslog_only"
      ? "Syslog only"
      : coveredChecksCount > 0 && coveredChecksCount < 4 && !anySourceFailed
        ? `${coveredChecksCount}/4 checks`
        : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason =
    anyBlocked && sourceMode === "syslog_only"
      ? `Primary DME source blocked (${blockedDetail ?? "access denied"}); showing syslog link events only.`
      : anyBlocked
        ? `One or more sources denied access (${blockedDetail ?? "access denied"}); results are incomplete.`
        : anyUnavailable
          ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); results are incomplete.`
          : "Sample capped at row limit — narrow the UTC window or device filter.";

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
    distribution,
    distributionTitle,
    timelineEvents,
    outcomes,
    capped,
    sourceMode,
    ...(anyPartial
      ? {
          bannerState: "partial" as const,
          bannerReason: partialReason,
        }
      : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateInterfaceHealthOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

/**
 * Executes the on-demand Interface & Link Health investigation across configured
 * `interface_health` profiles (DME, syslog, SC4SNMP `| mstats`, Catalyst Center,
 * Meraki switchports, Stream sFlow PHY, and fail-closed Arista 1918), verifying
 * `adm_protocol_profiles` fingerprint to discard stale responses.
 */
export async function investigateInterfaceHealth(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateInterfaceHealthOptions = {},
): Promise<InterfaceHealthInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "interface_health",
    request.scope,
    request.earliest,
    request.latest,
    request.windowMode,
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
      distribution: [],
      distributionTitle: "",
      timelineEvents: [],
      outcomes: [],
      capped: false,
      sourceMode: "none",
      bannerState: "unavailable",
      bannerReason: `No interface_health profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const dmeProfiles = scoped.filter((p) => {
    const k = resolveInterfaceHealthThresholds(p).sourceKind;
    return k === "dme" || k === "auto";
  });
  const aciProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "aci_class",
  );
  const syslogProfiles = scoped.filter((p) => {
    const k = resolveInterfaceHealthThresholds(p).sourceKind;
    return k === "syslog" || k === "auto";
  });
  const sc4snmpProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "sc4snmp_metrics",
  );
  const catalystProfiles = scoped.filter(
    (p) =>
      resolveInterfaceHealthThresholds(p).sourceKind === "catalyst_interface",
  );
  const merakiProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "meraki_switch",
  );
  const sflowPhyProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "sflow_phy",
  );
  const aristaProfiles = scoped.filter(
    (p) =>
      resolveInterfaceHealthThresholds(p).sourceKind === "arista_telemetry",
  );
  const ciscoOsProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "cisco_os",
  );
  const gnmiProfiles = scoped.filter(
    (p) => resolveInterfaceHealthThresholds(p).sourceKind === "gnmi",
  );

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const dmeEvents: {
      event: NormalizedInterfaceDmeEvent;
      indexName: string;
    }[] = [];
    const metricTrendEvents: {
      event: NormalizedInterfaceDmeEvent;
      indexName: string;
    }[] = [];
    const syslogEvents: {
      event: NormalizedInterfaceSyslogEvent;
      indexName: string;
    }[] = [];
    const unqualifiedReasons: string[] = [];
    let capped = false;
    const chosenThresholds = resolveInterfaceHealthThresholds(scoped[0]);
    const wantIfaceKey = request.filter?.iface
      ? canonicalInterfaceKey(request.filter.iface)
      : undefined;

    for (const profile of [...dmeProfiles, ...aciProfiles]) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const profileSource =
        resolveInterfaceHealthThresholds(profile).sourceKind;
      const dispatchBounds =
        profileSource === "aci_class"
          ? {
              dispatchEarliest: String(Math.trunc(profileRequest.earliest)),
              dispatchLatest: String(Math.trunc(profileRequest.latest)),
            }
          : buildDmeDispatchBounds(
              profile,
              profileRequest.earliest,
              profileRequest.latest,
            );
      const spl = buildInterfaceDmeSearch({
        index: profile.index,
        filter: request.filter,
        maxRows: 256,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        sourceKind: profileSource === "aci_class" ? "aci_class" : "dme",
        aciProducer:
          profileSource === "aci_class" ? profile.observer : undefined,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "interface_health",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        preDedupLimit: dmePreDedupLimit(256),
        ...dispatchBounds,
        signal,
        keySuffix: profileSource === "aci_class" ? "aci_class" : "dme",
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      let sawStateInProfile = false;
      for (const row of res.rows) {
        const norm = normalizeInterfaceDmeRow(row);
        if (!norm) continue;
        if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
        if (norm.adminState || norm.operState) sawStateInProfile = true;
        dmeEvents.push({ event: norm, indexName: profile.index });
      }
      if (res.capped && !sawStateInProfile && profileSource !== "aci_class") {
        signal.throwIfAborted();
        const stateSpl = buildInterfaceDmeSearch({
          index: profile.index,
          filter: request.filter,
          maxRows: 256,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          componentFilter: "state",
          sourceKind: "dme",
        });
        const stateRes = await runBoundedProtocolSearch(client, {
          lens: "interface_health",
          profile,
          spl: stateSpl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          preDedupLimit: dmePreDedupLimit(256),
          ...dispatchBounds,
          signal,
          keySuffix: "dme_state",
        });
        if (
          stateRes.outcome.state === "blocked" ||
          stateRes.outcome.state === "unavailable"
        ) {
          outcomes.push(stateRes.outcome);
        }
        if (stateRes.capped) capped = true;
        for (const row of stateRes.rows) {
          const norm = normalizeInterfaceDmeRow(row);
          if (!norm || (!norm.adminState && !norm.operState)) continue;
          if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
          dmeEvents.push({ event: norm, indexName: profile.index });
        }
      }
    }

    for (const profile of syslogProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const spl = buildInterfaceSyslogSearch({
        index: profile.index,
        device: request.filter?.device,
        maxRows: 256,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "interface_health",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        signal,
        keySuffix: "syslog",
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      res.rows.forEach((row, idx) => {
        const norm = normalizeInterfaceSyslogRow(row, idx);
        if (!norm) return;
        if (wantIfaceKey && norm.canonKey !== wantIfaceKey) return;
        syslogEvents.push({ event: norm, indexName: profile.index });
      });
    }

    for (const profile of sc4snmpProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      const windowSeconds = Math.max(
        1,
        profileRequest.latest - profileRequest.earliest,
      );
      signal.throwIfAborted();
      const summaryOpts = buildInterfaceSc4snmpSummaryOptions({
        profile,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        filter: request.filter,
        maxRows: 256,
      });
      const summaryRes = await runBoundedMetricsSummary(client, {
        ...summaryOpts,
        signal,
        keySuffix: "sc4snmp_summary",
      });
      outcomes.push(summaryRes.outcome);
      if (summaryRes.capped) capped = true;

      const profileNormalized: NormalizedInterfaceDmeEvent[] = [];
      for (const row of summaryRes.rows) {
        const norm = normalizeSc4snmpMetricRow(row, windowSeconds);
        if (!norm) continue;
        if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
        profileNormalized.push(norm);
        dmeEvents.push({ event: norm, indexName: profile.index });
      }

      if (profileNormalized.length > 0) {
        signal.throwIfAborted();
        const ranked = [...profileNormalized].sort((a, b) => {
          const aScore =
            (a.utilizationPct ?? -1) +
            ((a.inErrors ?? 0) + (a.outErrors ?? 0)) * 10;
          const bScore =
            (b.utilizationPct ?? -1) +
            ((b.inErrors ?? 0) + (b.outErrors ?? 0)) * 10;
          return bScore - aScore;
        });
        const topSlice = ranked.slice(0, MAX_TREND_ENTITIES);
        const isSafeLiteral = (v: string): boolean => {
          try {
            literal(v, 128);
            return true;
          } catch {
            return false;
          }
        };
        const trendHosts = Array.from(
          new Set(
            topSlice
              .map((r) => r.device)
              .filter((v): v is string => Boolean(v) && isSafeLiteral(v)),
          ),
        ).slice(0, MAX_TREND_ENTITIES);
        // Only trend by ifName/ifIndex when all top rows belong to a single host
        // so host × interface never exceeds 8 series × 32 buckets = 256 rows.
        const singleHostTrend = trendHosts.length === 1;
        const canUseIfName =
          singleHostTrend &&
          topSlice.every(
            (r) =>
              Boolean(r.interface) &&
              !r.interface.startsWith("ifIndex-") &&
              isSafeLiteral(r.interface),
          );
        const canUseIfIndex =
          singleHostTrend &&
          topSlice.every(
            (r) => r.ifIndex !== undefined && isSafeLiteral(String(r.ifIndex)),
          );
        const entityField: "host" | "ifName" | "ifIndex" = canUseIfName
          ? "ifName"
          : canUseIfIndex
            ? "ifIndex"
            : "host";
        const entityValues = Array.from(
          new Set(
            topSlice
              .map((r) =>
                entityField === "ifName"
                  ? r.interface
                  : entityField === "ifIndex"
                    ? String(r.ifIndex)
                    : r.device,
              )
              .filter((v): v is string => Boolean(v) && isSafeLiteral(v)),
          ),
        ).slice(0, MAX_TREND_ENTITIES);

        if (entityValues.length > 0) {
          const trendOpts = buildInterfaceSc4snmpTrendOptions({
            profile,
            entityField,
            entityValues,
            ...(entityField !== "host" && trendHosts.length
              ? { hosts: trendHosts }
              : {}),
            earliest: profileRequest.earliest,
            latest: profileRequest.latest,
            filter: request.filter,
            maxRows: 256,
          });
          const trendRes = await runBoundedMetricsTrend(client, {
            ...trendOpts,
            signal,
            keySuffix: "sc4snmp_trend",
          });
          if (
            trendRes.outcome.state === "blocked" ||
            trendRes.outcome.state === "unavailable"
          ) {
            outcomes.push(trendRes.outcome);
          }
          if (trendRes.capped) capped = true;
          for (const row of trendRes.rows) {
            const norm = normalizeSc4snmpMetricRow(row, windowSeconds);
            if (!norm) continue;
            if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
            metricTrendEvents.push({ event: norm, indexName: profile.index });
          }
        }
      }
    }

    for (const profile of catalystProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const spl = buildInterfaceCatalystSearch({
        index: profile.index,
        filter: request.filter,
        maxRows: 256,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "interface_health",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        signal,
        keySuffix: "catalyst_interface",
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      for (const row of res.rows) {
        const norm = normalizeCatalystInterfaceRow(row);
        if (!norm) continue;
        if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
        dmeEvents.push({ event: norm, indexName: profile.index });
      }
    }

    for (const profile of merakiProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const spl = buildInterfaceMerakiSwitchSearch({
        index: profile.index,
        filter: request.filter,
        maxRows: 256,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "interface_health",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        signal,
        keySuffix: "meraki_switch",
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      for (const row of res.rows) {
        const norms = normalizeMerakiSwitchRows(row);
        for (const norm of norms) {
          if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
          dmeEvents.push({ event: norm, indexName: profile.index });
        }
      }
    }

    for (const profile of sflowPhyProfiles) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const spl = buildInterfaceSflowPhySearch({
        index: profile.index,
        filter: request.filter,
        maxRows: 256,
      });
      const res = await runBoundedProtocolSearch(client, {
        lens: "interface_health",
        profile,
        spl,
        earliest: profileRequest.earliest,
        latest: profileRequest.latest,
        signal,
        keySuffix: "sflow_phy",
      });
      outcomes.push(res.outcome);
      if (res.capped) capped = true;
      for (const row of res.rows) {
        const norm = normalizeSflowPhyRow(row);
        if (!norm) continue;
        if (wantIfaceKey && norm.canonKey !== wantIfaceKey) continue;
        dmeEvents.push({ event: norm, indexName: profile.index });
      }
    }

    for (const profile of aristaProfiles) {
      if (!ARISTA_1918_SCHEMA_QUALIFIED) {
        const msg =
          "Arista Telemetry (Splunkbase 1918) schema is unqualified until archive extraction and live readback — interface telemetry is not covered.";
        unqualifiedReasons.push(msg);
        outcomes.push({
          source: "protocol_interface_health",
          profile: profile.id,
          state: "complete",
          detail: msg,
        });
      }
    }

    for (const profile of ciscoOsProfiles) {
      if (!CISCO_OS_INTERFACE_SCHEMA_QUALIFIED) {
        const msg =
          "OTel ciscoosreceiver (cisco_os) schema is unqualified until live readback — interface telemetry is not covered.";
        unqualifiedReasons.push(msg);
        outcomes.push({
          source: "protocol_interface_health",
          profile: profile.id,
          state: "complete",
          detail: msg,
        });
      }
    }

    for (const profile of gnmiProfiles) {
      if (!GNMI_INTERFACE_SCHEMA_QUALIFIED) {
        const msg =
          "OTel OpenConfig gNMI interface counters are unqualified until live multi-vendor readback — interface telemetry is not covered.";
        unqualifiedReasons.push(msg);
        outcomes.push({
          source: "protocol_interface_health",
          profile: profile.id,
          state: "complete",
          detail: msg,
        });
      }
    }

    return buildInterfaceHealthAnalysis({
      dmeEvents,
      syslogEvents,
      ...(metricTrendEvents.length ? { metricTrendEvents } : {}),
      thresholds: chosenThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      ...(unqualifiedReasons.length ? { unqualifiedReasons } : {}),
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    interface_health: validateInterfaceHealthExtra,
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
        distribution: [],
        distributionTitle: "",
        timelineEvents: [],
        outcomes: [],
        capped: false,
        sourceMode: "none",
        bannerState: "stale_config",
        bannerReason: error.message,
        checkedAt: Math.floor(Date.now() / 1000),
      };
    }
    throw error;
  }
}

/**
 * Hub "Check all" summary runner for `interface_health`.
 */
export async function summarizeInterfaceHealth(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateInterfaceHealthOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateInterfaceHealth(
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
    lens: "interface_health",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
