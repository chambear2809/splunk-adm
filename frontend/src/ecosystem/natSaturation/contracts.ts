import { RECORD_BYTES } from "../shared";
import type {
  NatSaturationContract,
  NatSaturationEventContract,
  NatSaturationMstatsContract,
  NatSaturationSource,
} from "./types";

/** Delay tolerance for CloudWatch / SNMP / syslog forwarding into Splunk. */
export const NAT_SATURATION_LATE_SECONDS = 3600;

export const NAT_SATURATION_COLUMNS = [
  "nat_source_match",
  "nat_parse_ok",
  "nat_msg_id",
  "nat_pool",
  "nat_device",
  "nat_virtual_context",
  "nat_active_count",
  "nat_peak_count",
  "nat_limit",
  "nat_utilization_pct",
  "nat_error_count",
  "nat_namespace",
  "nat_metric_name",
  "nat_metric_value",
  "nat_metric_unit",
  "nat_statistic",
  "nat_period_seconds",
  "nat_logdesc",
  "nat_subtype",
  "nat_src_ip",
  "nat_dest_ip",
  "nat_xlate_ip",
  "nat_protocol",
  "nat_timestamp",
  "nat_account_id",
  "nat_region",
] as const;

export type NatSaturationColumn = (typeof NAT_SATURATION_COLUMNS)[number];

const oversized = "len(_raw)>" + RECORD_BYTES;

/** FortiOS `key=value` or `key="value"` safe extraction; never reads `msg` or `user`. */
function fortiRex(key: string, column: string): string {
  if (!/^[a-z]{2,16}$/.test(key) || !/^fg_rex_[a-z_]{2,24}$/.test(column))
    throw new Error("Invalid FortiOS NAT projection.");
  return (
    '| rex field=_raw max_match=2 "(?:^|[ ,])' +
    key +
    '=\\"?(?<' +
    column +
    '>[^\\" ,]{1,255})\\"?(?=[ ,]|$)"'
  );
}

/**
 * Cisco ASA / FTD (`1620`, UNQUALIFIED).
 * Strict operational saturation/exhaustion IDs only; excludes `713*` VPN and `Username=` lines.
 */
export const ASA_NAT_CONTRACT: NatSaturationEventContract = {
  source: "nat_saturation",
  natSource: "asa_nat",
  vendor: "Cisco ASA / FTD",
  label: "Cisco ASA / FTD NAT & connection table",
  producer: "Splunk Add-on for Cisco ASA (Splunkbase 1620, UNQUALIFIED)",
  splunkbaseId: "1620",
  observerKind: "nat_gateway",
  sourcetypes: ["cisco:asa", "cisco:ftd", "cisco:ftd:syslog"],
  qualified: false,
  projection: [
    '| rex field=_raw "%(?:ASA|FTD)-\\d-(?<nat_rex_msg_id>\\d{6})"',
    '| rex field=_raw "(?i)(?:PAT\\s+pool|xlate\\s+pool|pool)\\s+(?<nat_rex_pool>[A-Za-z0-9._:/-]{1,128})"',
    '| rex field=_raw "(?i)(?:connection|embryonic\\s+connection|per-client\\s+embryonic\\s+connection)\\s+limit\\s+exceeded\\s+(?<nat_rex_cnt>\\d{1,12})/(?<nat_rex_limit>\\d{1,12})"',
    "| eval nat_msg_id=coalesce(mnemonic,mnemonics,message_id,nat_rex_msg_id)",
    "| eval nat_pool=coalesce(nat_pool,pool,nat_rex_pool), nat_device=coalesce(dvc,host), nat_virtual_context=context",
    '| eval nat_active_count=coalesce(active_connections,conn_count,if(in(nat_msg_id,"201003","201011","201012","202011"),nat_rex_cnt,null())), nat_peak_count=null(), nat_limit=coalesce(max_connections,conn_limit,if(in(nat_msg_id,"201003","201011","201012","202011"),nat_rex_limit,null())), nat_utilization_pct=coalesce(utilization_pct,nat_utilization_pct), nat_error_count=coalesce(error_count,drop_count)',
    "| eval nat_namespace=null(), nat_metric_name=null(), nat_metric_value=null(), nat_metric_unit=null(), nat_statistic=null(), nat_period_seconds=null(), nat_logdesc=null(), nat_subtype=null(), nat_account_id=null(), nat_region=null()",
    "| eval nat_src_ip=coalesce(src_ip,src), nat_dest_ip=coalesce(dest_ip,dest), nat_xlate_ip=coalesce(src_translated_ip,xlate_ip), nat_protocol=coalesce(transport,protocol), nat_timestamp=coalesce(timestamp,event_time,tostring(_time))",
    '| eval nat_has_user=if(match(_raw,"(?i)\\\\b(?:Username|src_user|dest_user)\\\\s*="),1,0)',
    '| eval nat_source_match=if(nat_has_user=0 AND in(nat_msg_id,"201002","201003","201011","201012","202010","202011","305005","305006","321001"),1,0)',
    "| eval nat_parse_ok=if(nat_source_match=1 AND isnotnull(nat_timestamp) AND (isnotnull(nat_pool) OR isnotnull(nat_active_count) OR isnotnull(nat_limit) OR isnotnull(nat_utilization_pct) OR isnotnull(nat_error_count)),1,0)",
    "| fields - nat_rex_msg_id nat_rex_pool nat_rex_cnt nat_rex_limit nat_has_user",
  ],
  columns: NAT_SATURATION_COLUMNS,
  oversized,
};

/**
 * Palo Alto Networks PAN-OS (`7523`, UNQUALIFIED).
 * Excludes `pan:system` `subtype="general"` (admin/commit) and never projects user fields.
 */
export const PAN_SESSION_CONTRACT: NatSaturationEventContract = {
  source: "nat_saturation",
  natSource: "pan_session",
  vendor: "Palo Alto Networks",
  label: "PAN-OS session table & NAT pool",
  producer:
    "Splunk Add-on for Palo Alto Networks (Splunkbase 7523, UNQUALIFIED)",
  splunkbaseId: "7523",
  observerKind: "nat_gateway",
  sourcetypes: ["pan:system", "pan:traffic"],
  qualified: false,
  projection: [
    "| eval nat_subtype=lower(coalesce(subtype,log_subtype)), nat_eventid=lower(coalesce(eventid,session_end_reason))",
    '| eval nat_is_general=if(sourcetype="pan:system" AND nat_subtype="general",1,0)',
    '| eval nat_source_match=if(nat_is_general=0 AND ((sourcetype="pan:system" AND in(nat_eventid,"nat-pool-exhausted","nat-oversubscription","dp-session-table-full","session-table-full","session-table-utilization","dataplane-session-limit","ctd-session-exhausted")) OR (sourcetype="pan:traffic" AND in(nat_eventid,"resources-unavailable","nat-failure"))),1,0)',
    "| eval nat_msg_id=nat_eventid, nat_pool=coalesce(nat_pool,pool,rule), nat_device=coalesce(dvc_name,dvc,host), nat_virtual_context=vsys",
    "| eval nat_active_count=coalesce(active_sessions,session_count,active_connections), nat_peak_count=null(), nat_limit=coalesce(max_sessions,session_limit,max_connections), nat_utilization_pct=coalesce(utilization_pct,session_utilization), nat_error_count=coalesce(error_count,repeat_count)",
    "| eval nat_namespace=null(), nat_metric_name=null(), nat_metric_value=null(), nat_metric_unit=null(), nat_statistic=null(), nat_period_seconds=null(), nat_logdesc=null(), nat_account_id=null(), nat_region=null()",
    "| eval nat_src_ip=coalesce(src_ip,src), nat_dest_ip=coalesce(dest_ip,dest), nat_xlate_ip=coalesce(src_translated_ip,nat_ip), nat_protocol=coalesce(transport,protocol), nat_timestamp=coalesce(generated_time,timestamp,tostring(_time))",
    '| eval nat_parse_ok=if(nat_source_match=1 AND isnotnull(nat_msg_id) AND isnotnull(nat_timestamp) AND ((sourcetype="pan:traffic" AND isnotnull(nat_src_ip) AND isnotnull(nat_dest_ip)) OR (sourcetype="pan:system" AND (isnotnull(nat_pool) OR isnotnull(nat_active_count) OR isnotnull(nat_limit) OR isnotnull(nat_utilization_pct) OR isnotnull(nat_error_count)))),1,0)',
    "| fields - nat_eventid nat_is_general",
  ],
  columns: NAT_SATURATION_COLUMNS,
  oversized,
};

/**
 * Fortinet FortiGate (`2846`, UNQUALIFIED).
 * Excludes admin/VPN logids (`0100032001`, `0101039424`, `subtype="vpn"`) and never extracts `msg` or `user`.
 */
export const FORTIGATE_SESSION_CONTRACT: NatSaturationEventContract = {
  source: "nat_saturation",
  natSource: "fortigate_session",
  vendor: "FortiGate",
  label: "FortiGate session table & conserve mode",
  producer:
    "Fortinet FortiGate Add-On for Splunk (Splunkbase 2846, UNQUALIFIED)",
  splunkbaseId: "2846",
  observerKind: "nat_gateway",
  sourcetypes: ["fortigate_event", "fgt_event"],
  qualified: false,
  projection: [
    fortiRex("subtype", "fg_rex_subtype"),
    fortiRex("logid", "fg_rex_logid"),
    fortiRex("logdesc", "fg_rex_logdesc"),
    fortiRex("eventtime", "fg_rex_eventtime"),
    fortiRex("devname", "fg_rex_devname"),
    fortiRex("devid", "fg_rex_devid"),
    fortiRex("vd", "fg_rex_vd"),
    fortiRex("poolname", "fg_rex_poolname"),
    fortiRex("srcip", "fg_rex_srcip"),
    fortiRex("dstip", "fg_rex_dstip"),
    fortiRex("transip", "fg_rex_transip"),
    fortiRex("session", "fg_rex_session"),
    fortiRex("maxsession", "fg_rex_maxsession"),
    fortiRex("utilization", "fg_rex_utilization"),
    fortiRex("errorcount", "fg_rex_errorcount"),
    "| eval nat_subtype=lower(coalesce(subtype,fg_rex_subtype)), nat_msg_id=coalesce(logid,fg_rex_logid), nat_logdesc=coalesce(logdesc,fg_rex_logdesc)",
    "| eval nat_pool=coalesce(nat_pool,poolname,fg_rex_poolname), nat_device=coalesce(devname,fg_rex_devname,devid,fg_rex_devid,host), nat_virtual_context=coalesce(vd,fg_rex_vd)",
    "| eval nat_active_count=coalesce(active_sessions,session,fg_rex_session), nat_peak_count=null(), nat_limit=coalesce(max_sessions,maxsession,fg_rex_maxsession), nat_utilization_pct=coalesce(utilization_pct,utilization,fg_rex_utilization), nat_error_count=coalesce(error_count,errorcount,fg_rex_errorcount)",
    "| eval nat_namespace=null(), nat_metric_name=null(), nat_metric_value=null(), nat_metric_unit=null(), nat_statistic=null(), nat_period_seconds=null(), nat_account_id=null(), nat_region=null()",
    "| eval nat_src_ip=coalesce(srcip,fg_rex_srcip), nat_dest_ip=coalesce(dstip,fg_rex_dstip), nat_xlate_ip=coalesce(transip,fg_rex_transip), nat_protocol=null(), nat_timestamp=coalesce(eventtime,fg_rex_eventtime,tostring(_time))",
    '| eval nat_is_auth=if(nat_subtype="vpn" OR in(nat_msg_id,"0100032001","0101039424"),1,0)',
    '| eval nat_source_match=if(nat_is_auth=0 AND (in(nat_msg_id,"0100022800","0100022801","0100022921","0100022922","0100040704") OR match(lower(coalesce(nat_logdesc,"")),"(?:conserve mode|session table|nat port|ip pool exhausted)")),1,0)',
    '| eval nat_parse_ok=if(nat_source_match=1 AND isnotnull(nat_msg_id) AND isnotnull(nat_timestamp) AND (isnotnull(nat_pool) OR isnotnull(nat_active_count) OR isnotnull(nat_limit) OR isnotnull(nat_utilization_pct) OR isnotnull(nat_error_count) OR match(lower(coalesce(nat_logdesc,"")),"conserve mode")),1,0)',
    "| fields - fg_rex_subtype fg_rex_logid fg_rex_logdesc fg_rex_eventtime fg_rex_devname fg_rex_devid fg_rex_vd fg_rex_poolname fg_rex_srcip fg_rex_dstip fg_rex_transip fg_rex_session fg_rex_maxsession fg_rex_utilization fg_rex_errorcount nat_is_auth",
  ],
  columns: NAT_SATURATION_COLUMNS,
  oversized,
};

/**
 * F5 BIG-IP (`2680`, UNQUALIFIED).
 * Operational syslog code `01010029` (SNAT/ephemeral port exhaustion, excluding `01070417` AUDIT
 * and `01220002` iRule freeform) plus `f5:bigip:icontrol` SNAT pool connection/capacity metrics.
 */
export const F5_SNAT_CONTRACT: NatSaturationEventContract = {
  source: "nat_saturation",
  natSource: "f5_snat",
  vendor: "F5 BIG-IP",
  label: "F5 BIG-IP SNAT pool & connection table",
  producer: "Splunk Add-on for F5 BIG-IP (Splunkbase 2680, UNQUALIFIED)",
  splunkbaseId: "2680",
  observerKind: "nat_gateway",
  sourcetypes: ["f5:bigip:syslog", "f5:bigip:icontrol"],
  qualified: false,
  projection: [
    '| rex field=_raw "(?<nat_rex_code>01010029)"',
    '| rex field=_raw "(?i)SNAT\\s+pool\\s+(?<nat_rex_pool>[A-Za-z0-9._:/-]{1,128})"',
    "| eval nat_msg_id=lower(coalesce(code,error_reason,nat_rex_code))",
    "| eval nat_pool=coalesce(snat_pool,pool_name,pool,nat_rex_pool), nat_device=coalesce(dvc,device_name,host), nat_virtual_context=partition",
    "| eval nat_active_count=coalesce(active_connections,cur_conns), nat_peak_count=coalesce(max_conns_seen,peak_connections), nat_limit=coalesce(max_connections,conn_limit), nat_utilization_pct=utilization_pct, nat_error_count=coalesce(port_exhaustion_count,error_count)",
    "| eval nat_namespace=null(), nat_metric_name=null(), nat_metric_value=null(), nat_metric_unit=null(), nat_statistic=null(), nat_period_seconds=null(), nat_logdesc=null(), nat_subtype=null(), nat_account_id=null(), nat_region=null()",
    "| eval nat_src_ip=coalesce(src_ip,client_ip), nat_dest_ip=coalesce(dest_ip,vip), nat_xlate_ip=coalesce(snat_ip,xlate_ip), nat_protocol=null(), nat_timestamp=coalesce(timestamp,tostring(_time))",
    '| eval nat_f5_excluded=if(match(_raw,"(?:01070417|01220002|\\\\bAUDIT\\\\b)"),1,0)',
    '| eval nat_source_match=if(nat_f5_excluded=0 AND ((sourcetype="f5:bigip:syslog" AND nat_msg_id="01010029") OR (sourcetype="f5:bigip:icontrol" AND (isnotnull(nat_pool) OR isnotnull(nat_active_count) OR isnotnull(nat_error_count) OR isnotnull(nat_utilization_pct)))),1,0)',
    '| eval nat_parse_ok=if(nat_source_match=1 AND isnotnull(nat_timestamp) AND ((sourcetype="f5:bigip:syslog" AND nat_msg_id="01010029") OR (sourcetype="f5:bigip:icontrol" AND isnotnull(nat_pool) AND (isnotnull(nat_active_count) OR isnotnull(nat_utilization_pct) OR isnotnull(nat_error_count)))),1,0)',
    "| fields - nat_rex_code nat_rex_pool nat_f5_excluded",
  ],
  columns: NAT_SATURATION_COLUMNS,
  oversized,
};

/**
 * AWS NAT Gateway (`1876`, UNQUALIFIED).
 * Strictly scoped to exhaustion/saturation (`ErrorPortAllocation`, `ActiveConnectionCount` vs optional limit);
 * note overlap with `cloudTransit`'s `aws_natgw` in UI/Orchestrator guidance.
 */
export const AWS_NATGW_CONTRACT: NatSaturationEventContract = {
  source: "nat_saturation",
  natSource: "aws_natgw",
  vendor: "AWS NAT Gateway",
  label: "AWS NAT Gateway port exhaustion",
  producer: "Splunk Add-on for AWS (Splunkbase 1876, UNQUALIFIED)",
  splunkbaseId: "1876",
  observerKind: "nat_gateway",
  sourcetypes: ["aws:cloudwatch"],
  qualified: false,
  projection: [
    '| eval nat_namespace=spath(_raw,"namespace"), nat_metric_name=coalesce(spath(_raw,"metric_name"),spath(_raw,"MetricName"))',
    '| eval nat_pool=spath(_raw,"dimensions.NatGatewayId"), nat_device=spath(_raw,"dimensions.NatGatewayId"), nat_virtual_context=null()',
    '| eval nat_metric_value=if(nat_metric_name="ActiveConnectionCount",coalesce(spath(_raw,"Maximum"),spath(_raw,"Average"),spath(_raw,"Minimum"),spath(_raw,"Sum"),spath(_raw,"SampleCount")),coalesce(spath(_raw,"Sum"),spath(_raw,"Maximum"),spath(_raw,"Average"),spath(_raw,"Minimum"),spath(_raw,"SampleCount")))',
    '| eval nat_metric_unit=coalesce(spath(_raw,"unit"),spath(_raw,"Unit")), nat_statistic=if(nat_metric_name="ActiveConnectionCount",case(isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",true(),null()),case(isnotnull(spath(_raw,"Sum")),"Sum",isnotnull(spath(_raw,"Maximum")),"Maximum",isnotnull(spath(_raw,"Average")),"Average",isnotnull(spath(_raw,"Minimum")),"Minimum",isnotnull(spath(_raw,"SampleCount")),"SampleCount",true(),null())), nat_period_seconds=coalesce(spath(_raw,"Period"),spath(_raw,"period"))',
    '| eval nat_limit=null(), nat_active_count=if(nat_metric_name="ActiveConnectionCount",nat_metric_value,null()), nat_peak_count=null(), nat_utilization_pct=null(), nat_error_count=if(nat_metric_name="ErrorPortAllocation",nat_metric_value,null())',
    "| eval nat_msg_id=nat_metric_name, nat_logdesc=null(), nat_subtype=null(), nat_src_ip=null(), nat_dest_ip=null(), nat_xlate_ip=null(), nat_protocol=null()",
    '| eval nat_timestamp=coalesce(spath(_raw,"Timestamp"),spath(_raw,"timestamp"),spath(_raw,"time"))',
    '| eval nat_account_id=coalesce(spath(_raw,"account_id"),spath(_raw,"account")), nat_region=spath(_raw,"region")',
    '| eval nat_source_match=if(nat_namespace="AWS/NATGateway" AND in(nat_metric_name,"ErrorPortAllocation","ActiveConnectionCount"),1,0)',
    "| eval nat_parse_ok=if(nat_source_match=1 AND isnotnull(nat_pool) AND isnotnull(nat_metric_value) AND isnotnull(nat_metric_unit) AND isnotnull(nat_timestamp),1,0)",
  ],
  columns: NAT_SATURATION_COLUMNS,
  oversized,
};

/**
 * SC4SNMP Session-Table `| mstats` (UNQUALIFIED).
 * Uses `CISCO-FIREWALL-MIB.cfwConnectionStatValue` and `HOST-RESOURCES-MIB` (`hrProcessorLoad`,
 * `hrStorageUsed`), all strictly matching `METRIC_NAME_RE`.
 */
export const SC4SNMP_SESSION_CONTRACT: NatSaturationMstatsContract = {
  source: "nat_saturation",
  natSource: "sc4snmp_session",
  vendor: "SC4SNMP MIB",
  label: "SC4SNMP firewall session-table metrics",
  producer: "Splunk Connect for SNMP (SC4SNMP, UNQUALIFIED)",
  splunkbaseId: "sc4snmp",
  observerKind: "nat_gateway",
  sourcetypes: ["sc4snmp:event"],
  qualified: false,
  metrics: [
    {
      metric: "sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue",
      agg: "latest",
      alias: "cfw_connections",
    },
    {
      metric: "sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue",
      agg: "max",
      alias: "cfw_connections_peak",
    },
    {
      metric: "sc4snmp.HOST-RESOURCES-MIB.hrProcessorLoad",
      agg: "avg",
      alias: "cpu_pct",
    },
    {
      metric: "sc4snmp.HOST-RESOURCES-MIB.hrStorageUsed",
      agg: "latest",
      alias: "storage_used",
    },
  ],
  dimensions: ["host"],
  rankBy: "cfw_connections",
};

export const NAT_SATURATION_EVENT_CONTRACTS: Record<
  Exclude<NatSaturationSource, "sc4snmp_session">,
  NatSaturationEventContract
> = {
  asa_nat: ASA_NAT_CONTRACT,
  pan_session: PAN_SESSION_CONTRACT,
  fortigate_session: FORTIGATE_SESSION_CONTRACT,
  f5_snat: F5_SNAT_CONTRACT,
  aws_natgw: AWS_NATGW_CONTRACT,
};

export const NAT_SATURATION_CONTRACTS: Record<
  NatSaturationSource,
  NatSaturationContract
> = {
  ...NAT_SATURATION_EVENT_CONTRACTS,
  sc4snmp_session: SC4SNMP_SESSION_CONTRACT,
};

export const NAT_SATURATION_SOURCES: readonly NatSaturationSource[] = [
  "asa_nat",
  "pan_session",
  "fortigate_session",
  "f5_snat",
  "aws_natgw",
  "sc4snmp_session",
];

export const NAT_SATURATION_COVERAGE: readonly string[] = [
  "Each NAT/session saturation query runs strictly isolated per vendor/sensor (Cisco ASA/FTD, PAN-OS, FortiGate, F5 BIG-IP, AWS NAT Gateway, SC4SNMP) with no cross-sensor join, append, multisearch, or summed exhaustion totals.",
  "Port allocation errors and connection-table high-water counts are saturation evidence on THAT device only; they do not prove traffic was dropped elsewhere or create dependency edges.",
  "Translated/NAT addresses are same-event translation context only and are never treated as workload or endpoint identity.",
  "AWS NAT Gateway ErrorPortAllocation and ActiveConnectionCount overlap with cloudTransit aws_natgw (AWS/NATGateway); review them as the same CloudWatch sensor rather than summing both panels.",
  "All vendor TAs (1620, 7523, 2846, 2680, 1876) and SC4SNMP CISCO-FIREWALL-MIB / HOST-RESOURCES-MIB session metrics are UNQUALIFIED pending live feed verification; adm_index_nat_saturation=unconfigured_optional and adm_nat_saturation_schema_qualified=0 fail closed.",
];
