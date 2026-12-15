import { literal, splQuoted } from "../../../data/evidence";
import type { SearchClient } from "../../../data/searchClient";
import {
  MAX_INPUT_ROWS,
  type BaseProtocolProfile,
  type LensProfileValidator,
  type ProtocolConfiguration,
  type ProtocolDistributionMetric,
  type ProtocolFilter,
  type ProtocolKpi,
  type ProtocolLensId,
  type ProtocolLensSummary,
  type ProtocolMatrixCell,
  type ProtocolRequest,
  type ProtocolSourceOutcome,
  type ProtocolStatus,
  type ProtocolTimelineEvent,
} from "../../shared/contract";
import { buildAllowedFieldsClause } from "../../shared/fields";
import {
  F5_OPERATIONAL_CODES,
  buildF5SyslogSearch,
} from "../../shared/adapters/multiVendorSyslog";
import {
  buildFlowEndpointPredicates,
  buildProtocolSearchUrl,
} from "../../shared/filterSpl";
import { formatCount, formatDurationMs } from "../../shared/format";
import {
  ProtocolConfigurationChangedError,
  runBoundedProtocolSearch,
  selectActiveProfiles,
  withProtocolConfigRecheck,
  type ProtocolRow,
  qualifyVerdictForDegradedSources,
} from "../../shared/runner";
import {
  DEFAULT_LB_HEALTH_THRESHOLDS,
  validateLbHealthExtra,
  type LbHealthExtraConfig,
  type LbHealthSourceKind,
  type ResolvedLbHealthThresholds,
} from "./validate";

export {
  DEFAULT_LB_HEALTH_THRESHOLDS,
  validateLbHealthExtra,
  type LbHealthExtraConfig,
  type LbHealthSourceKind,
  type ResolvedLbHealthThresholds,
};

/**
 * Sourcetypes and error semantics mirror `frontend/src/ecosystem/loadBalancerEvidence.ts`
 * (`F5_LTM_HTTP` and `AWS_ELB_ACCESS`) without importing it at runtime so the
 * per-lens IIFE bundle stays compact.
 */
export const F5_LTM_SOURCETYPES = [
  "f5:bigip:ltm:http:irule",
  "f5:bigip:ltm:lb:failed:irule",
  "f5:bigip:ltm:failed:irule",
] as const;

export const AWS_ALB_SOURCETYPES = [
  "aws:elb:accesslogs",
  "aws:alb:accesslogs",
] as const;

export const AWS_NLB_SOURCETYPES = [
  "aws:elb:accesslogs",
  "aws:nlb:accesslogs",
] as const;

export const AWS_ELB_ALL_SOURCETYPES = [
  "aws:elb:accesslogs",
  "aws:alb:accesslogs",
  "aws:nlb:accesslogs",
] as const;

export const HAPROXY_SOURCETYPES = ["haproxy:http"] as const;

export const NETSCALER_SOURCETYPES = [
  "citrix:netscaler",
  "citrix:netscaler:ipfix",
  "citrix:netscaler:ipfix:syslog",
  "citrix:netscaler:syslog",
  "citrix:netscaler:nitro",
] as const;

export const F5_SYSLOG_SOURCETYPES = ["f5:bigip:syslog"] as const;

export const NGINX_SOURCETYPES = [
  "nginx:plus:access",
  "nginx:plus:kv",
  "nginx:plus:error",
  "nginx:access",
  "nginx:error",
  "nginx:app:protect",
] as const;

export const CLOUDFLARE_SOURCETYPES = [
  "cloudflare:json",
  "cloudflare:waf",
  "cloudflare:firewall",
  "cloudflare:http",
] as const;

export const CISCO_MCD_SOURCETYPES = [
  "cisco:multicloud:defense:waf",
  "cisco:multicloud:defense:session_summary",
  "cisco:multicloud:defense:l7dos",
  "cisco:multicloud:defense:tls_error",
  "cisco:multicloud:defense:dpi",
  "cisco:multicloud:defense",
] as const;

export type LbHealthSourcetype =
  | (typeof F5_LTM_SOURCETYPES)[number]
  | (typeof AWS_ALB_SOURCETYPES)[number]
  | (typeof AWS_NLB_SOURCETYPES)[number]
  | (typeof HAPROXY_SOURCETYPES)[number]
  | (typeof NETSCALER_SOURCETYPES)[number]
  | (typeof F5_SYSLOG_SOURCETYPES)[number]
  | (typeof NGINX_SOURCETYPES)[number]
  | (typeof CLOUDFLARE_SOURCETYPES)[number]
  | (typeof CISCO_MCD_SOURCETYPES)[number];

export type LbHealthFamily =
  | "f5_ltm"
  | "aws_alb"
  | "aws_nlb"
  | "haproxy"
  | "netscaler"
  | "f5_syslog"
  | "nginx"
  | "cloudflare"
  | "cisco_mcd";

export type LbHealthLayer = "edge" | "internal";

export type LbHealthSearchTarget =
  | "f5_ltm"
  | "aws_alb"
  | "aws_nlb"
  | "aws_elb"
  | "haproxy"
  | "netscaler"
  | "f5_syslog"
  | "f5_icontrol"
  | "nginx"
  | "cloudflare"
  | "cisco_mcd";

export const F5_LTM_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "f5_irule",
  "vip",
  "virtual_server",
  "pool",
  "pool_name",
  "member_ip",
  "member_port",
  "node",
  "node_port",
  "src_ip",
  "dest_ip",
  "http_method",
  "http_status",
  "status",
  "req_elapsed_time",
  "time_taken",
  "response_time",
  "bytes_in",
  "bytes_out",
] as const;

export const AWS_ALB_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "elb",
  "vip",
  "target_group",
  "pool",
  "target_ip",
  "target_port",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "elb_status_code",
  "target_status_code",
  "error_reason",
  "actions_executed",
  "request_processing_time",
  "target_processing_time",
  "response_processing_time",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
] as const;

export const AWS_NLB_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "elb",
  "listener",
  "src_ip",
  "dest_ip",
  "target_ip",
  "target_port",
  "connection_time_ms",
  "handshake_time_ms",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
  "tls_alert",
  "verify_status",
] as const;

export const AWS_ELB_COMBINED_PROJECTED_FIELDS = [
  ...new Set([...AWS_ALB_PROJECTED_FIELDS, ...AWS_NLB_PROJECTED_FIELDS]),
] as const;

export const HAPROXY_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "frontend_name",
  "backend_name",
  "server_name",
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "http_method",
  "status",
  "http_status",
  "termination_state",
  "response_time",
  "time_taken",
  "bytes_in",
  "bytes_out",
] as const;

export const NETSCALER_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "vserver",
  "servicegroup",
  "service_name",
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "http_method",
  "status",
  "http_status",
  "member_status",
  "error_reason",
  "response_time",
  "time_taken",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
] as const;

export const F5_SYSLOG_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "vip",
  "pool",
  "pool_name",
  "pool_member",
  "member_ip",
  "member_port",
  "member_status",
  "snat_pool",
  "error_reason",
  "status",
  "src_ip",
  "dest_ip",
] as const;

export const NGINX_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "vip",
  "pool",
  "upstream",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "http_method",
  "nginx_status",
  "upstream_status",
  "http_status",
  "status",
  "upstream_response_time",
  "request_time",
  "response_time",
  "time_taken",
  "waf_action",
  "waf_rule",
  "error_reason",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
] as const;

export const CLOUDFLARE_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "vip",
  "pool",
  "cdn_colo",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "http_method",
  "edge_status",
  "origin_status",
  "http_status",
  "status",
  "waf_action",
  "waf_rule",
  "error_reason",
  "response_time",
  "time_taken",
  "request_time",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
] as const;

export const CISCO_MCD_PROJECTED_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "src_ip",
  "dest_ip",
  "src_port",
  "dest_port",
  "http_method",
  "mcd_action",
  "mcd_rule",
  "http_status",
  "origin_status",
  "status",
  "error_reason",
  "response_time",
  "time_taken",
  "bytes_in",
  "bytes_out",
  "ssl_protocol",
  "tls_version",
] as const;

export function resolveLbHealthThresholds(
  profile?: BaseProtocolProfile,
): ResolvedLbHealthThresholds {
  const extra = profile?.extra as LbHealthExtraConfig | undefined;
  return {
    sourceKind:
      extra?.sourceKind === "f5_ltm" ||
      extra?.sourceKind === "aws_alb" ||
      extra?.sourceKind === "aws_nlb" ||
      extra?.sourceKind === "haproxy" ||
      extra?.sourceKind === "netscaler" ||
      extra?.sourceKind === "f5_syslog" ||
      extra?.sourceKind === "f5_icontrol" ||
      extra?.sourceKind === "nginx" ||
      extra?.sourceKind === "cloudflare" ||
      extra?.sourceKind === "cisco_mcd" ||
      extra?.sourceKind === "auto"
        ? extra.sourceKind
        : DEFAULT_LB_HEALTH_THRESHOLDS.sourceKind,
    errorRateWarnPct:
      typeof extra?.errorRateWarnPct === "number" &&
      Number.isFinite(extra.errorRateWarnPct)
        ? extra.errorRateWarnPct
        : DEFAULT_LB_HEALTH_THRESHOLDS.errorRateWarnPct,
    latencyWarnMs:
      typeof extra?.latencyWarnMs === "number" &&
      Number.isFinite(extra.latencyWarnMs)
        ? extra.latencyWarnMs
        : DEFAULT_LB_HEALTH_THRESHOLDS.latencyWarnMs,
    lbFailedWarnCount:
      typeof extra?.lbFailedWarnCount === "number" &&
      Number.isInteger(extra.lbFailedWarnCount)
        ? extra.lbFailedWarnCount
        : DEFAULT_LB_HEALTH_THRESHOLDS.lbFailedWarnCount,
  };
}

/**
 * Anchored regex for Splunk-iRule-HTTP / Splunk-iRule-LB_FAILED HSL messages.
 * Uses Splunk's default rex target field without naming forbidden fields so
 * unquoted `http_uri` / `http_url` delimiter injection cannot forge `node` or
 * `http_status` values.
 */
const F5_SAFE_REX_PATTERN =
  '^(?:<\\d{1,3}>)?(?:[^,"]{0,128},)?' +
  "f5_irule=(?<f5_rx_irule>Splunk-iRule-(?:HTTP|LB_FAILED))" +
  ",src_ip=(?<f5_rx_src_ip>[0-9A-Fa-f:.]{2,45})(?:%\\d{1,5})?" +
  ",vip=(?<f5_rx_vip>[0-9A-Fa-f:.]{2,45})(?:%\\d{1,5})?" +
  ",http_method=(?<f5_rx_method>[A-Z]{0,16})" +
  ',http_host=[^,"]{0,300}?:\\d{1,5}' +
  ',http_uri=[^,"]{0,8192},http_url=[^,"]{0,8192}' +
  ",http_version=[0-9.]{0,8}" +
  ',http_user_agent="[^"]{0,8192}",http_content_type=[^,"]{0,256},http_referrer="[^"]{0,8192}"' +
  ",req_start_time=[0-9/: ]{19}" +
  ',[^,"]{1,32}="[^"]{0,8192}",[^,"]{1,32}=[^,"]{0,256}' +
  ',virtual_server="(?<f5_rx_pool>[^" ]{0,255})(?: [^"]{0,128})?"' +
  ",bytes_in=(?<f5_rx_bytes_in>\\d{0,19})" +
  "(?:,res_start_time=[0-9/: ]{19}" +
  ",node=(?<f5_rx_node>[0-9A-Fa-f:.]{2,45})(?:%\\d{1,5})?" +
  ",node_port=(?<f5_rx_node_port>\\d{1,5}),http_status=(?<f5_rx_status>\\d{3})" +
  ",req_elapsed_time=(?<f5_rx_elapsed_ms>\\d{1,19}),bytes_out=(?<f5_rx_bytes_out>\\d{0,19}))?" +
  "\\s*$";

/**
 * Builds a bounded, allowlisted SPL query for F5 BIG-IP LTM iRule HSL or AWS ALB/NLB access logs.
 * Always emits `| head <maxRows + 1>` BEFORE `buildAllowedFieldsClause("lb_health", ...)`
 * and never appends a post-`| head` `| where` filter that would mask row capping.
 */
export function buildLbHealthSearch(options: {
  index: string;
  target: LbHealthSearchTarget;
  filter?: ProtocolFilter;
  maxRows: number;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;

  if (options.target === "f5_icontrol") {
    throw new Error(
      "F5 iControl REST (Splunkbase 2680 v7.0.1) is unqualified: package archive not extracted in research/extracted/ and field schema is not verified.",
    );
  }

  if (options.target === "f5_syslog") {
    const baseSyslog = buildF5SyslogSearch({
      index: options.index,
      device: options.filter?.device,
      maxRows: options.maxRows,
    });
    const rexEnrich =
      '| rex field=syslog_msg "Pool\\\\s+(?<f5_sys_pool>\\\\S+)(?:\\\\s+member\\\\s+(?<f5_sys_pm>\\\\S+))?"' +
      ' | rex field=f5_sys_pm "^(?:\\\\S+/)?(?:\\\\[(?<f5_sys_mip6b>[0-9A-Fa-f:.]+)(?:%\\\\d{1,5})?\\\\]:(?<f5_sys_mport6b>\\\\d{1,5})|(?<f5_sys_mip4>\\\\d{1,3}(?:\\\\.\\\\d{1,3}){3})(?:%\\\\d{1,5})?:(?<f5_sys_mport4>\\\\d{1,5})|(?<f5_sys_mip6>[0-9A-Fa-f:]*:[0-9A-Fa-f:]*)(?:%\\\\d{1,5})?\\\\.(?<f5_sys_mport6>\\\\d{1,5}))$"' +
      ' | rex field=syslog_msg "Node\\\\s+(?:\\\\S+\\\\s+)?address\\\\s+(?<f5_sys_node_ip>[0-9A-Fa-f:.]{2,45})(?:%\\\\d{1,5})?"' +
      ' | rex field=syslog_msg "(?i)monitor status\\\\s+(?<f5_sys_mon>[A-Za-z0-9_-]+)"' +
      ' | rex field=syslog_msg "(?i)session status\\\\s+(?<f5_sys_sess>[A-Za-z0-9_ -]+?)(?:\\\\.|$)"' +
      ' | rex field=syslog_msg "(?i)SNAT\\\\s+pool\\\\s+(?<f5_sys_snat>\\\\S+)"';
    const evalEnrich =
      "| eval pool=coalesce(pool,f5_sys_pool)," +
      " pool_member=coalesce(pool_member,f5_sys_pm,f5_sys_node_ip)," +
      " member_ip=coalesce(member_ip,f5_sys_mip6b,f5_sys_mip4,f5_sys_mip6,f5_sys_node_ip)," +
      " member_port=coalesce(member_port,f5_sys_mport6b,f5_sys_mport4,f5_sys_mport6)," +
      " snat_pool=coalesce(snat_pool,f5_sys_snat)," +
      ' member_status=lower(coalesce(member_status,f5_sys_mon,f5_sys_sess,case(code=="01070638" OR code=="01070640","down",code=="01070727" OR code=="01070728","up",code=="01010029","snat_exhausted",code=="010c0018" OR code=="010c0019" OR code=="010c0052" OR code=="010c0053" OR code=="010c0054","ha_transition",true(),"status_changed"))),' +
      " error_reason=coalesce(error_reason,code)," +
      " status=coalesce(status,code)";
    const filterPreds = buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip"],
      dstFields: ["member_ip", "vip", "dest_ip"],
      portFields: ["member_port", "dest_port"],
      routeDomainSuffix: true,
    });
    const filterStage = filterPreds.length
      ? ` | search ${filterPreds.join(" ")}`
      : "";
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      F5_SYSLOG_PROJECTED_FIELDS,
    );
    const headMarker = ` | head ${headLimit}`;
    const beforeTable = baseSyslog.replace(/\s*\|\s*table\s+.*$/, "");
    return (
      beforeTable.replace(
        headMarker,
        ` ${rexEnrich} ${evalEnrich}${filterStage}${headMarker}`,
      ) + ` ${tableClause}`
    );
  }

  if (options.target === "haproxy") {
    const predicates: string[] = [
      `index=${index}`,
      `(${HAPROXY_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: [
          "dest_ip",
          "vip",
          "member_ip",
          "frontend_name",
          "backend_name",
          "server_name",
        ],
        portFields: ["dest_port", "src_port", "member_port"],
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR frontend_name="${dev}" OR backend_name="${dev}" OR server_name="${dev}" OR vip="${dev}" OR member_ip="${dev}")`,
      );
    }
    const evalClause =
      "| eval frontend_name=coalesce(frontend_name,frontend)," +
      " backend_name=coalesce(backend_name,backend)," +
      " server_name=coalesce(server_name,server)," +
      " response_time=coalesce(response_time,time_backend_response,time_request)";
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      HAPROXY_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} ${evalClause} | head ${headLimit} ${tableClause}`;
  }

  if (options.target === "netscaler") {
    const predicates: string[] = [
      `index=${index}`,
      `(${NETSCALER_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: [
          "dest_ip",
          "vip",
          "vserver",
          "member_ip",
          "servicegroup",
          "service_name",
        ],
        portFields: ["dest_port", "src_port", "member_port"],
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR vserver="${dev}" OR servicegroup="${dev}" OR service_name="${dev}" OR vip="${dev}" OR member_ip="${dev}")`,
      );
    }
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      NETSCALER_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} | head ${headLimit} ${tableClause}`;
  }

  if (options.target === "nginx") {
    const predicates: string[] = [
      `index=${index}`,
      `(${NGINX_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: ["dest_ip", "vip", "member_ip", "upstream"],
        portFields: ["dest_port", "src_port", "member_port"],
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR vip="${dev}" OR pool="${dev}" OR upstream="${dev}" OR member_ip="${dev}")`,
      );
    }
    const evalClause =
      "| eval nginx_status=coalesce(nginx_status,status,http_status)," +
      " upstream=coalesce(upstream,upstream_addr)," +
      " upstream_status=coalesce(upstream_status,upstream_http_status)";
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      NGINX_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} ${evalClause} | head ${headLimit} ${tableClause}`;
  }

  if (options.target === "cloudflare") {
    const predicates: string[] = [
      `index=${index}`,
      `(${CLOUDFLARE_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: ["dest_ip", "vip", "member_ip", "target_ip"],
        portFields: ["dest_port", "src_port", "member_port", "target_port"],
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR vip="${dev}" OR pool="${dev}" OR cdn_colo="${dev}" OR member_ip="${dev}" OR target_ip="${dev}")`,
      );
    }
    const evalClause =
      "| eval edge_status=coalesce(edge_status,EdgeResponseStatus,status,http_status)," +
      " origin_status=coalesce(origin_status,OriginResponseStatus)," +
      " waf_action=coalesce(waf_action,WAFAction)," +
      " waf_rule=coalesce(waf_rule,WAFRuleID)," +
      " cdn_colo=coalesce(cdn_colo,EdgeColoCode)," +
      " member_ip=coalesce(member_ip,target_ip,OriginIP)," +
      " src_ip=coalesce(src_ip,ClientIP)," +
      " response_time=coalesce(response_time,EdgeTimeToFirstByteMs,OriginResponseDurationMs)";
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      CLOUDFLARE_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} ${evalClause} | head ${headLimit} ${tableClause}`;
  }

  if (options.target === "cisco_mcd") {
    const predicates: string[] = [
      `index=${index}`,
      `(${CISCO_MCD_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: ["dest_ip", "vip", "member_ip"],
        portFields: ["dest_port", "src_port", "member_port"],
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR vip="${dev}" OR pool="${dev}" OR member_ip="${dev}" OR dest_ip="${dev}")`,
      );
    }
    const evalClause =
      "| eval vip=coalesce(vip,gatewayName,dvc,host)," +
      " pool=coalesce(pool,availabilityZone,region)," +
      " member_ip=coalesce(member_ip,egressDestIp,dest_ip)," +
      " member_port=coalesce(member_port,egressDestPort,dest_port)," +
      " mcd_action=coalesce(mcd_action,vendor_action,action)," +
      " mcd_rule=coalesce(mcd_rule,signature,category,signature_id)," +
      ' http_status=coalesce(http_status,status,if(match(statusText,"^[1-5]\\\\d{2}$"),statusText,null())),' +
      " bytes_in=coalesce(bytes_in,toFlowStats_rxBytes,bytes)," +
      " bytes_out=coalesce(bytes_out,toFlowStats_txBytes)";
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      CISCO_MCD_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} ${evalClause} | head ${headLimit} ${tableClause}`;
  }

  if (options.target === "f5_ltm") {
    const predicates: string[] = [
      `index=${index}`,
      `(${F5_LTM_SOURCETYPES.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
    ];
    predicates.push(
      ...buildFlowEndpointPredicates({
        filter: options.filter,
        srcFields: ["src_ip"],
        dstFields: ["vip", "dest_ip", "node", "member_ip"],
        portFields: ["node_port", "dest_port", "src_port"],
        routeDomainSuffix: true,
      }),
    );
    if (options.filter?.device) {
      const dev = literal(options.filter.device, 128);
      predicates.push(
        `(host="${dev}" OR vip="${dev}" OR virtual_server="${dev}" OR pool="${dev}" OR pool_name="${dev}" OR node="${dev}" OR member_ip="${dev}")`,
      );
    }
    const rexClause = `| rex ${splQuoted(F5_SAFE_REX_PATTERN)}`;
    const evalClause =
      "| eval f5_irule=coalesce(f5_rx_irule,f5_irule)," +
      " src_ip=coalesce(f5_rx_src_ip,src_ip)," +
      " vip=coalesce(f5_rx_vip,vip)," +
      " http_method=coalesce(f5_rx_method,http_method)," +
      " pool=coalesce(f5_rx_pool,pool)," +
      " bytes_in=coalesce(f5_rx_bytes_in,bytes_in)," +
      ' node=if(isnotnull(f5_rx_irule),if(f5_rx_irule="Splunk-iRule-LB_FAILED",null(),f5_rx_node),node),' +
      ' node_port=if(isnotnull(f5_rx_irule),if(f5_rx_irule="Splunk-iRule-LB_FAILED",null(),f5_rx_node_port),node_port),' +
      ' http_status=if(isnotnull(f5_rx_irule),if(f5_rx_irule="Splunk-iRule-LB_FAILED",null(),f5_rx_status),http_status),' +
      ' req_elapsed_time=if(isnotnull(f5_rx_irule),if(f5_rx_irule="Splunk-iRule-LB_FAILED",null(),f5_rx_elapsed_ms),req_elapsed_time),' +
      ' bytes_out=if(isnotnull(f5_rx_irule),if(f5_rx_irule="Splunk-iRule-LB_FAILED",null(),f5_rx_bytes_out),bytes_out)';
    const tableClause = buildAllowedFieldsClause(
      "lb_health",
      F5_LTM_PROJECTED_FIELDS,
    );
    return `search ${predicates.join(" ")} ${rexClause} ${evalClause} | head ${headLimit} ${tableClause}`;
  }

  const sourcetypes =
    options.target === "aws_alb"
      ? AWS_ALB_SOURCETYPES
      : options.target === "aws_nlb"
        ? AWS_NLB_SOURCETYPES
        : AWS_ELB_ALL_SOURCETYPES;
  const projectedFields =
    options.target === "aws_alb"
      ? AWS_ALB_PROJECTED_FIELDS
      : options.target === "aws_nlb"
        ? AWS_NLB_PROJECTED_FIELDS
        : AWS_ELB_COMBINED_PROJECTED_FIELDS;

  const predicates: string[] = [
    `index=${index}`,
    `(${sourcetypes.map((st) => `sourcetype="${st}"`).join(" OR ")})`,
  ];
  const dstFields =
    options.target === "aws_nlb"
      ? ["dest_ip", "target_ip", "elb", "listener"]
      : options.target === "aws_alb"
        ? ["dest_ip", "vip", "target_ip", "member_ip", "elb"]
        : ["dest_ip", "vip", "target_ip", "member_ip", "elb", "listener"];
  predicates.push(
    ...buildFlowEndpointPredicates({
      filter: options.filter,
      srcFields: ["src_ip"],
      dstFields,
      portFields: ["dest_port", "src_port", "target_port", "listener_port"],
    }),
  );
  if (options.filter?.device) {
    const dev = literal(options.filter.device, 128);
    predicates.push(
      `(host="${dev}" OR elb="${dev}" OR target_group="${dev}" OR listener="${dev}" OR vip="${dev}" OR target_ip="${dev}" OR member_ip="${dev}")`,
    );
  }
  const tableClause = buildAllowedFieldsClause("lb_health", projectedFields);
  return `search ${predicates.join(" ")} | head ${headLimit} ${tableClause}`;
}

/**
 * Builds a `literal()`-quoted Splunk Search URL for raw events of a selected VIP/member row.
 */
/** F5 fields can carry a route-domain suffix (`10.1.1.5%2`). */
function routeDomainTerms(field: string, value: string): string[] {
  return /^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)$/.test(
    value,
  )
    ? [`${field}="${value}"`, `${field}="${value}%*"`]
    : [`${field}="${value}"`];
}

export function buildLbHealthRawEventsUrl(options: {
  index: string;
  sourcetypes: readonly LbHealthSourcetype[];
  vip: string;
  memberIp?: string;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sts = options.sourcetypes.length
    ? options.sourcetypes
    : [
        ...F5_LTM_SOURCETYPES,
        ...AWS_ELB_ALL_SOURCETYPES,
        ...HAPROXY_SOURCETYPES,
        ...NETSCALER_SOURCETYPES,
        ...F5_SYSLOG_SOURCETYPES,
        ...NGINX_SOURCETYPES,
        ...CLOUDFLARE_SOURCETYPES,
        ...CISCO_MCD_SOURCETYPES,
      ];
  const stClause =
    sts.length === 1
      ? `sourcetype="${literal(sts[0], 80)}"`
      : `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")})`;

  const hasHaproxy = sts.some((s) => s.startsWith("haproxy:"));
  const hasNetscaler = sts.some((s) => s.startsWith("citrix:netscaler"));
  const hasF5Syslog = sts.some((s) => s === "f5:bigip:syslog");
  const hasNginx = sts.some((s) => s.startsWith("nginx:"));
  const hasCloudflare = sts.some((s) => s.startsWith("cloudflare:"));
  const hasMcd = sts.some((s) => s.startsWith("cisco:multicloud:defense"));

  const selectorClauses: string[] = [];
  if (options.vip && /^[A-Za-z0-9][A-Za-z0-9._:/@-]*$/.test(options.vip)) {
    const safeVip = literal(options.vip, 128);
    const vipParts = [
      ...routeDomainTerms("vip", safeVip),
      `elb="${safeVip}"`,
      `dest_ip="${safeVip}"`,
    ];
    if (hasHaproxy) vipParts.push(`frontend_name="${safeVip}"`);
    if (hasNetscaler) vipParts.push(`vserver="${safeVip}"`);
    if (hasF5Syslog || hasNginx || hasCloudflare) {
      vipParts.push(`host="${safeVip}"`);
    }
    if (hasMcd) {
      vipParts.push(`gatewayName="${safeVip}"`, `dvc="${safeVip}"`);
    }
    selectorClauses.push(`(${vipParts.join(" OR ")})`);
  }
  if (
    options.memberIp &&
    /^[A-Za-z0-9][A-Za-z0-9._:/@-]*$/.test(options.memberIp)
  ) {
    const safeMember = literal(options.memberIp, 128);
    const memberParts = [
      ...routeDomainTerms("node", safeMember),
      ...routeDomainTerms("member_ip", safeMember),
      `target_ip="${safeMember}"`,
    ];
    if (hasHaproxy) memberParts.push(`server_name="${safeMember}"`);
    if (hasF5Syslog) memberParts.push(`pool_member="${safeMember}"`);
    if (hasNginx) {
      memberParts.push(
        `upstream="${safeMember}"`,
        `upstream="${safeMember}:*"`,
      );
    }
    if (hasMcd) {
      memberParts.push(`egressDestIp="${safeMember}"`);
    }
    selectorClauses.push(`(${memberParts.join(" OR ")})`);
  }

  const q = [`search index=${index}`, stClause, ...selectorClauses].join(" ");
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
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

function isAbsentToken(value: string): boolean {
  return (
    !value || value === "-" || /^none$/i.test(value) || /^null$/i.test(value)
  );
}

export function isIpLiteral(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) return true;
  if (/^[0-9A-Fa-f:]+$/.test(trimmed) && trimmed.includes(":")) return true;
  return false;
}

/**
 * Strips F5 route domain suffixes (`%<id>`) and normalizes RFC 4291 IPv4-mapped
 * IPv6 literals to dotted IPv4.
 */
export function normalizeLbIp(raw: string): string {
  const trimmed = raw.trim().replace(/^\[|\]$/g, "");
  const withoutRd = trimmed.replace(/%\d{1,5}$/, "");
  const mapped = /^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(
    withoutRd,
  );
  if (!mapped) return withoutRd;
  const hi = parseInt(mapped[1], 16);
  const lo = parseInt(mapped[2], 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Shortens DNS hostnames to their short label while preserving IPv4 and IPv6
 * literals completely intact.
 */
export function shortenDeviceLabel(device: string): string {
  const trimmed = device.trim();
  if (!trimmed) return "unknown";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed) || trimmed.includes(":")) {
    return trimmed;
  }
  return trimmed.split(".")[0] || trimmed;
}

export function shortenBalancerLabel(vip: string): string {
  const trimmed = vip.trim();
  if (!trimmed) return "unknown";
  if (isIpLiteral(trimmed)) return trimmed;
  const elbMatch = /^(app|net)\/([^/]+)\/[a-f0-9]+$/i.exec(trimmed);
  if (elbMatch) {
    return `${elbMatch[1]}/${elbMatch[2]}`;
  }
  return shortenDeviceLabel(trimmed);
}

export function shortenPoolLabel(pool: string): string {
  const trimmed = pool.trim();
  if (!trimmed) return "default";
  const tgMatch = /targetgroup\/([^/]+)\/[a-f0-9]+$/i.exec(trimmed);
  if (tgMatch) return tgMatch[1];
  return trimmed;
}

function extractF5Pool(row: ProtocolRow): string {
  const explicit = asString(row.pool ?? row.pool_name);
  if (!isAbsentToken(explicit)) return explicit;
  const vs = asString(row.virtual_server);
  if (!isAbsentToken(vs)) {
    return vs.split(/\s+/)[0] || vs;
  }
  return "default-pool";
}

function sanitizeIdPart(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^A-Za-z0-9._:/-]/g, "_")
    .replace(/^[^A-Za-z0-9]+/, "");
  return cleaned || "item";
}

function shortFnvHash(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(36).padStart(7, "0").slice(0, 7);
}

/**
 * Generates a deterministic row/item ID matching `^[A-Za-z0-9._:/-]{1,128}$`
 * using `__` separators (never `->`).
 */
export function makeLbHealthRowId(
  family: LbHealthFamily,
  vip: string,
  pool: string,
  memberKey: string,
): string {
  const full = `${sanitizeIdPart(family)}__${sanitizeIdPart(vip)}__${sanitizeIdPart(pool)}__${sanitizeIdPart(memberKey)}`;
  if (full.length <= 128) return full;
  const suffix = `__${shortFnvHash(full)}`;
  const budget = 128 - suffix.length;
  return `${full.slice(0, budget)}${suffix}`;
}

export type LbErrorSide = "none" | "balancer" | "target";

export type F5SyslogEventKind =
  | "member_down"
  | "member_up"
  | "pool_down"
  | "pool_up"
  | "snat_exhaustion"
  | "ha_transition";

export interface NormalizedLbHealthEvent {
  family: LbHealthFamily;
  sourcetype: LbHealthSourcetype;
  timestamp: number | undefined;
  host: string;
  vip: string;
  vipIp?: string;
  pool: string;
  memberIp?: string;
  memberPort?: number;
  memberName?: string;
  isNosrv?: boolean;
  srcIp?: string;
  httpMethod?: string;
  balancerStatusCode?: number;
  targetStatusCode?: number;
  errorSide: LbErrorSide;
  isLbFailed: boolean;
  isNlbTlsFailure: boolean;
  isWafBlock?: boolean;
  isMcdBlock?: boolean;
  terminationState?: string;
  memberStatus?: string;
  snatPool?: string;
  syslogEventKind?: F5SyslogEventKind;
  isSnatOrHaOnly?: boolean;
  hasHealthTelemetry?: boolean;
  schemaQualified?: boolean;
  failureCategory?: string;
  errorReason?: string;
  actionsExecuted?: string;
  cdnColo?: string;
  wafAction?: string;
  wafRule?: string;
  mcdAction?: string;
  mcdRule?: string;
  nginxStatus?: number;
  upstreamStatus?: number;
  edgeStatus?: number;
  originStatus?: number;
  latencyMs?: number;
  connectionTimeMs?: number;
  handshakeTimeMs?: number;
  bytesIn: number;
  bytesOut: number;
  tlsProtocol?: string;
  tlsAlert?: string;
  verifyStatus?: string;
}

function parsePort(value: unknown): number | undefined {
  const n = asFiniteNumber(value);
  if (n === undefined || !Number.isInteger(n) || n < 0 || n > 65535) {
    return undefined;
  }
  return n;
}

function parseHttpStatus(value: unknown): number | undefined {
  const s = asString(value);
  if (isAbsentToken(s)) return undefined;
  const n = asFiniteNumber(s);
  if (n === undefined || !Number.isInteger(n) || n < 100 || n > 599) {
    return undefined;
  }
  return n;
}

function formatTlsSummary(
  tlsVersion: string,
  sslProtocol: string,
): string | undefined {
  const ver = isAbsentToken(tlsVersion) ? "" : tlsVersion;
  const cipher = isAbsentToken(sslProtocol) ? "" : sslProtocol;
  if (ver && cipher) return `${ver} · ${cipher}`;
  return ver || cipher || undefined;
}

const F5_CRITICAL_FIELDS = [
  "f5_irule",
  "vip",
  "virtual_server",
  "pool",
  "pool_name",
  "node",
  "member_ip",
  "node_port",
  "member_port",
  "http_status",
  "status",
  "req_elapsed_time",
] as const;

const EMBEDDED_KV_DELIMITER_RE = /,[a-zA-Z_][a-zA-Z0-9_]*=/;

function hasInjectionOrMultivalue(
  row: ProtocolRow,
  fields: readonly string[],
): boolean {
  for (const field of fields) {
    const val = row[field];
    if (Array.isArray(val)) return true;
    if (typeof val === "string" && EMBEDDED_KV_DELIMITER_RE.test(val)) {
      return true;
    }
  }
  return false;
}

function hasF5InjectionOrMultivalue(row: ProtocolRow): boolean {
  return hasInjectionOrMultivalue(row, F5_CRITICAL_FIELDS);
}

const HAPROXY_CRITICAL_FIELDS = [
  "frontend_name",
  "backend_name",
  "server_name",
  "termination_state",
  "status",
  "http_status",
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "response_time",
  "time_taken",
] as const;

const NETSCALER_CRITICAL_FIELDS = [
  "vserver",
  "servicegroup",
  "service_name",
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "status",
  "http_status",
  "member_status",
  "error_reason",
] as const;

const F5_SYSLOG_CRITICAL_FIELDS = [
  "vip",
  "pool",
  "pool_name",
  "pool_member",
  "member_ip",
  "member_port",
  "member_status",
  "snat_pool",
  "error_reason",
  "status",
] as const;

const NGINX_CRITICAL_FIELDS = [
  "vip",
  "pool",
  "upstream",
  "member_ip",
  "member_port",
  "nginx_status",
  "upstream_status",
  "http_status",
  "status",
  "waf_action",
  "waf_rule",
  "error_reason",
] as const;

const CLOUDFLARE_CRITICAL_FIELDS = [
  "vip",
  "pool",
  "cdn_colo",
  "member_ip",
  "member_port",
  "edge_status",
  "origin_status",
  "http_status",
  "status",
  "waf_action",
  "waf_rule",
  "error_reason",
] as const;

const CISCO_MCD_CRITICAL_FIELDS = [
  "vip",
  "pool",
  "member_ip",
  "member_port",
  "mcd_action",
  "mcd_rule",
  "http_status",
  "status",
  "error_reason",
] as const;

const F5_OPERATIONAL_CODE_SET = new Set<string>(F5_OPERATIONAL_CODES);
const HAPROXY_BALANCER_TERM_FLAGS = new Set([
  "P",
  "L",
  "R",
  "I",
  "D",
  "U",
  "K",
  "C",
  "c",
]);
const HAPROXY_SERVER_TERM_FLAGS = new Set(["S", "s"]);
const NETSCALER_UP_RE = /^(?:up|enabled|ok|healthy|active|success)$/i;
const NETSCALER_DOWN_RE =
  /^(?:down|out of service|out_of_service|oos|unhealthy|disabled|failed|critical|inactive)$/i;
const NETSCALER_BALANCER_REASON_RE =
  /^(?:vserver_down|no_active_services|no_healthy_service|lb_failed|max_clients|spillover)/i;

function parseSocketMember(raw: string): { ip?: string; port?: number } {
  const cleaned = raw.trim().replace(/^\/[^/]+\//, "");
  const bracketed = /^\[([0-9A-Fa-f:.]+)(?:%\d{1,5})?\]:(\d{1,5})$/.exec(
    cleaned,
  );
  if (bracketed) {
    const port = parsePort(bracketed[2]);
    return {
      ip: isIpLiteral(bracketed[1]) ? normalizeLbIp(bracketed[1]) : undefined,
      ...(port !== undefined ? { port } : {}),
    };
  }
  const ipv4Port = /^(\d{1,3}(?:\.\d{1,3}){3})(?:%\d{1,5})?:(\d{1,5})$/.exec(
    cleaned,
  );
  if (ipv4Port) {
    const port = parsePort(ipv4Port[2]);
    return {
      ip: isIpLiteral(ipv4Port[1]) ? normalizeLbIp(ipv4Port[1]) : undefined,
      ...(port !== undefined ? { port } : {}),
    };
  }
  const f5Ipv6DotPort =
    /^([0-9A-Fa-f:]*:[0-9A-Fa-f:]*)(?:%\d{1,5})?\.(\d{1,5})$/.exec(cleaned);
  if (f5Ipv6DotPort) {
    const port = parsePort(f5Ipv6DotPort[2]);
    return {
      ip: isIpLiteral(f5Ipv6DotPort[1])
        ? normalizeLbIp(f5Ipv6DotPort[1])
        : undefined,
      ...(port !== undefined ? { port } : {}),
    };
  }
  const withoutRd = cleaned.replace(/^\[|\]$/g, "").replace(/%\d{1,5}$/, "");
  if (isIpLiteral(withoutRd)) {
    return { ip: normalizeLbIp(withoutRd) };
  }
  return {};
}

/**
 * Normalizes a single allowlist-projected F5 LTM iRule, F5 syslog, HAProxy,
 * Citrix NetScaler, AWS ALB, or AWS NLB row.
 */
export function normalizeLbHealthRow(
  row: ProtocolRow,
  defaultFamily?: LbHealthFamily,
): NormalizedLbHealthEvent | undefined {
  const stRaw = asString(row.sourcetype).toLowerCase();
  const f5Irule = asString(row.f5_irule);
  const elb = asString(row.elb);

  let family: LbHealthFamily | undefined;
  if (stRaw === "f5:bigip:syslog") {
    family = "f5_syslog";
  } else if (
    stRaw.startsWith("f5:bigip:ltm:") ||
    f5Irule.startsWith("Splunk-iRule-") ||
    Array.isArray(row.f5_irule)
  ) {
    family = "f5_ltm";
  } else if (
    stRaw.startsWith("cisco:multicloud:defense") ||
    !isAbsentToken(asString(row.mcd_action)) ||
    !isAbsentToken(asString(row.mcd_rule)) ||
    !isAbsentToken(asString(row.gatewayName))
  ) {
    family = "cisco_mcd";
  } else if (
    stRaw.startsWith("cloudflare:") ||
    !isAbsentToken(asString(row.cdn_colo)) ||
    !isAbsentToken(asString(row.EdgeColoCode)) ||
    asFiniteNumber(row.edge_status) !== undefined ||
    asFiniteNumber(row.EdgeResponseStatus) !== undefined ||
    asFiniteNumber(row.origin_status) !== undefined ||
    asFiniteNumber(row.OriginResponseStatus) !== undefined ||
    !isAbsentToken(asString(row.WAFAction))
  ) {
    family = "cloudflare";
  } else if (
    stRaw.startsWith("nginx:") ||
    asFiniteNumber(row.nginx_status) !== undefined ||
    asFiniteNumber(row.upstream_status) !== undefined ||
    asFiniteNumber(row.upstream_http_status) !== undefined ||
    !isAbsentToken(asString(row.upstream)) ||
    !isAbsentToken(asString(row.upstream_addr)) ||
    asFiniteNumber(row.upstream_response_time) !== undefined
  ) {
    family = "nginx";
  } else if (
    stRaw === "haproxy:http" ||
    !isAbsentToken(asString(row.termination_state)) ||
    !isAbsentToken(asString(row.frontend_name)) ||
    !isAbsentToken(asString(row.backend_name)) ||
    !isAbsentToken(asString(row.server_name))
  ) {
    family = "haproxy";
  } else if (
    stRaw.startsWith("citrix:netscaler") ||
    !isAbsentToken(asString(row.vserver)) ||
    !isAbsentToken(asString(row.servicegroup)) ||
    !isAbsentToken(asString(row.service_name))
  ) {
    family = "netscaler";
  } else if (
    stRaw === "aws:nlb:accesslogs" ||
    elb.startsWith("net/") ||
    (!isAbsentToken(asString(row.listener)) &&
      isAbsentToken(asString(row.elb_status_code)) &&
      isAbsentToken(asString(row.target_group))) ||
    !isAbsentToken(asString(row.verify_status)) ||
    !isAbsentToken(asString(row.tls_alert)) ||
    asFiniteNumber(row.handshake_time_ms) !== undefined ||
    asFiniteNumber(row.connection_time_ms) !== undefined
  ) {
    family = "aws_nlb";
  } else if (
    stRaw === "aws:alb:accesslogs" ||
    elb.startsWith("app/") ||
    !isAbsentToken(asString(row.target_group)) ||
    asFiniteNumber(row.elb_status_code) !== undefined ||
    asFiniteNumber(row.target_status_code) !== undefined ||
    asFiniteNumber(row.request_processing_time) !== undefined
  ) {
    family = "aws_alb";
  } else if (
    !isAbsentToken(asString(row.waf_action)) ||
    !isAbsentToken(asString(row.waf_rule))
  ) {
    family =
      defaultFamily === "nginx" || defaultFamily === "cloudflare"
        ? defaultFamily
        : "cloudflare";
  } else if (stRaw !== "aws:elb:accesslogs") {
    family = defaultFamily;
  }

  if (!family) return undefined;

  const timestamp = asEpochSeconds(row._time);
  const host = asString(row.host) || "unknown";
  const rawSrc = asString(row.src_ip);
  const srcIp = !isAbsentToken(rawSrc) ? normalizeLbIp(rawSrc) : undefined;
  const bytesIn = Math.max(0, asFiniteNumber(row.bytes_in) ?? 0);
  const bytesOut = Math.max(0, asFiniteNumber(row.bytes_out) ?? 0);

  if (family === "f5_syslog") {
    if (hasInjectionOrMultivalue(row, F5_SYSLOG_CRITICAL_FIELDS)) {
      return undefined;
    }
    const rawCode = asString(
      row.code ?? row.error_reason ?? row.status ?? row.mnemonics,
    ).toLowerCase();
    const syslogMsg = asString(row.syslog_msg);
    const rawMemberStatus = asString(row.member_status);
    if (
      rawCode === "01220002" ||
      rawCode === "01070417" ||
      /\bAUDIT\b/i.test(syslogMsg) ||
      /\bAUDIT\b/i.test(asString(row.error_reason)) ||
      /\bAUDIT\b/i.test(asString(row.status))
    ) {
      return undefined;
    }
    if (
      /^[0-9a-f]{8}$/.test(rawCode) &&
      !F5_OPERATIONAL_CODE_SET.has(rawCode)
    ) {
      return undefined;
    }

    const rawVip = asString(row.vip ?? row.dest_ip);
    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;

    const rawSnat = asString(row.snat_pool);
    const snatPool = !isAbsentToken(rawSnat) ? rawSnat : undefined;
    const rawPool = asString(row.pool ?? row.pool_name);
    const pool = !isAbsentToken(rawPool)
      ? rawPool
      : snatPool
        ? snatPool
        : "system-syslog";

    const parsedMember = parseSocketMember(asString(row.pool_member));
    const rawMemberIp = asString(row.member_ip ?? row.node);
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : parsedMember.ip;
    const memberPort =
      parsePort(row.member_port ?? row.node_port) ?? parsedMember.port;
    const memberStatus = !isAbsentToken(rawMemberStatus)
      ? rawMemberStatus.toLowerCase()
      : undefined;

    const statusHay = `${memberStatus ?? ""} ${syslogMsg}`.toLowerCase();
    let syslogEventKind: F5SyslogEventKind;
    let errorSide: LbErrorSide;
    let failureCategory: string;

    if (
      rawCode === "01010029" ||
      memberStatus === "snat_exhausted" ||
      (snatPool && /\bexhaust/i.test(syslogMsg))
    ) {
      syslogEventKind = "snat_exhaustion";
      errorSide = "balancer";
      failureCategory = `SNAT port exhaustion${rawCode ? ` (${rawCode})` : ""}`;
    } else if (
      rawCode === "01070638" ||
      rawCode === "01070640" ||
      (rawCode === "01071682" &&
        /\b(?:down|disabled|offline)\b/.test(statusHay)) ||
      (!rawCode && /\b(?:down|disabled|offline)\b/.test(memberStatus ?? ""))
    ) {
      syslogEventKind = "member_down";
      errorSide = "target";
      failureCategory =
        rawCode === "01070640"
          ? "Node marked DOWN (01070640)"
          : `Pool member marked DOWN${rawCode ? ` (${rawCode})` : ""}`;
    } else if (
      rawCode === "01070727" ||
      rawCode === "01070728" ||
      (rawCode === "01071682" && /\b(?:up|enabled|online)\b/.test(statusHay)) ||
      (!rawCode && /^(?:up|enabled|online)$/.test(memberStatus ?? ""))
    ) {
      syslogEventKind = "member_up";
      errorSide = "none";
      failureCategory =
        rawCode === "01070728"
          ? "Node marked UP (01070728)"
          : `Pool member marked UP${rawCode ? ` (${rawCode})` : ""}`;
    } else if (rawCode === "01071681") {
      const poolDown = /\bno available|down|unavailable\b/.test(statusHay);
      syslogEventKind = poolDown ? "pool_down" : "pool_up";
      errorSide = poolDown ? "balancer" : "none";
      failureCategory = poolDown
        ? "Pool unavailable (01071681)"
        : "Pool available (01071681)";
    } else if (
      rawCode === "010c0018" ||
      rawCode === "010c0019" ||
      rawCode === "010c0052" ||
      rawCode === "010c0053" ||
      rawCode === "010c0054" ||
      memberStatus === "ha_transition"
    ) {
      syslogEventKind = "ha_transition";
      errorSide = "balancer";
      failureCategory = `HA state transition${rawCode ? ` (${rawCode})` : ""}`;
    } else {
      return undefined;
    }

    const isSnatOrHaOnly =
      syslogEventKind === "snat_exhaustion" ||
      syslogEventKind === "ha_transition";

    return {
      family: "f5_syslog",
      sourcetype: "f5:bigip:syslog",
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(srcIp ? { srcIp } : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(memberStatus ? { memberStatus } : {}),
      ...(snatPool ? { snatPool } : {}),
      syslogEventKind,
      isSnatOrHaOnly,
      hasHealthTelemetry: true,
      schemaQualified: true,
      ...(failureCategory ? { failureCategory } : {}),
      ...(rawCode ? { errorReason: rawCode } : {}),
      bytesIn: 0,
      bytesOut: 0,
    };
  }

  if (family === "nginx") {
    if (hasInjectionOrMultivalue(row, NGINX_CRITICAL_FIELDS)) {
      return undefined;
    }

    const sourcetype: LbHealthSourcetype = NGINX_SOURCETYPES.includes(
      stRaw as (typeof NGINX_SOURCETYPES)[number],
    )
      ? (stRaw as (typeof NGINX_SOURCETYPES)[number])
      : "nginx:plus:access";

    const rawVip = asString(row.vip ?? row.dest_ip);
    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const rawPool = asString(row.pool);
    const pool = !isAbsentToken(rawPool) ? rawPool : "nginx-upstream";

    const rawUpstream = asString(row.upstream ?? row.upstream_addr);
    const parsedUpstream = !isAbsentToken(rawUpstream)
      ? parseSocketMember(rawUpstream)
      : {};
    const rawMemberIp = asString(row.member_ip);
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : parsedUpstream.ip;
    const memberName =
      !memberIp && !isAbsentToken(rawUpstream)
        ? rawUpstream.replace(/:\d{1,5}$/, "")
        : undefined;
    const memberPort =
      parsePort(row.member_port ?? row.dest_port) ?? parsedUpstream.port;

    const nginxStatus = parseHttpStatus(
      row.nginx_status ?? row.status ?? row.http_status,
    );
    const upstreamStatus = parseHttpStatus(
      row.upstream_status ?? row.upstream_http_status,
    );
    const rawWafAction = asString(row.waf_action);
    const wafAction = !isAbsentToken(rawWafAction)
      ? rawWafAction.toLowerCase()
      : undefined;
    const rawWafRule = asString(row.waf_rule);
    const wafRule = !isAbsentToken(rawWafRule) ? rawWafRule : undefined;
    const rawErrorReason = asString(row.error_reason);
    const errorReason = !isAbsentToken(rawErrorReason)
      ? rawErrorReason
      : undefined;
    const rawMethod = asString(row.http_method);
    const httpMethod = !isAbsentToken(rawMethod) ? rawMethod : undefined;

    const isWafBlock = Boolean(
      wafAction &&
      /^(?:block|blocked|deny|denied|drop|dropped|reject|rejected)$/i.test(
        wafAction,
      ),
    );
    const isNginxInternalReason = Boolean(
      errorReason &&
      /no\s+live\s+upstreams|nginx_internal|worker|limit_req|rate_limit/i.test(
        errorReason,
      ),
    );
    const isUpstreamReason = Boolean(
      errorReason &&
      !isNginxInternalReason &&
      /upstream|timed?\s*out|connection\s+refused|reset\s+by\s+peer|connect\(\)\s+failed/i.test(
        errorReason,
      ),
    );

    const isTargetError =
      (upstreamStatus !== undefined && upstreamStatus >= 500) ||
      isUpstreamReason;
    const isBalancerError =
      isWafBlock ||
      (!isTargetError &&
        ((nginxStatus !== undefined && nginxStatus >= 500) ||
          isNginxInternalReason));

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    if (isTargetError) {
      errorSide = "target";
      failureCategory =
        upstreamStatus !== undefined && upstreamStatus >= 500
          ? `NGINX upstream HTTP ${upstreamStatus}`
          : `NGINX upstream error (${errorReason})`;
    } else if (isBalancerError) {
      errorSide = "balancer";
      if (isWafBlock) {
        failureCategory = wafRule
          ? `NGINX App Protect ${wafAction} (${wafRule})`
          : `NGINX App Protect ${wafAction}`;
      } else {
        failureCategory =
          nginxStatus !== undefined && nginxStatus >= 500
            ? `NGINX ${nginxStatus}${errorReason ? ` (${errorReason})` : ""}`
            : `NGINX ingress error (${errorReason})`;
      }
    }

    const hasHealthTelemetry =
      nginxStatus !== undefined ||
      upstreamStatus !== undefined ||
      wafAction !== undefined ||
      errorReason !== undefined;

    const rawMs = asFiniteNumber(row.response_time ?? row.time_taken);
    const rawSec = asFiniteNumber(
      row.upstream_response_time ?? row.request_time,
    );
    const latencyMs =
      rawMs !== undefined && rawMs >= 0
        ? rawMs
        : rawSec !== undefined && rawSec >= 0
          ? rawSec * 1000
          : undefined;

    const tlsProtocol = formatTlsSummary(
      asString(row.tls_version),
      asString(row.ssl_protocol),
    );

    return {
      family: "nginx",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(memberName ? { memberName } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(nginxStatus !== undefined
        ? { balancerStatusCode: nginxStatus, nginxStatus }
        : {}),
      ...(upstreamStatus !== undefined
        ? { targetStatusCode: upstreamStatus, upstreamStatus }
        : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(isWafBlock ? { isWafBlock } : {}),
      hasHealthTelemetry,
      schemaQualified: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(errorReason ? { errorReason } : {}),
      ...(wafAction ? { wafAction } : {}),
      ...(wafRule ? { wafRule } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
      ...(tlsProtocol ? { tlsProtocol } : {}),
    };
  }

  if (family === "cloudflare") {
    if (hasInjectionOrMultivalue(row, CLOUDFLARE_CRITICAL_FIELDS)) {
      return undefined;
    }

    const sourcetype: LbHealthSourcetype = CLOUDFLARE_SOURCETYPES.includes(
      stRaw as (typeof CLOUDFLARE_SOURCETYPES)[number],
    )
      ? (stRaw as (typeof CLOUDFLARE_SOURCETYPES)[number])
      : "cloudflare:json";

    const rawVip = asString(row.vip ?? row.dest_ip);
    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const rawColo = asString(row.cdn_colo ?? row.EdgeColoCode);
    const cdnColo = !isAbsentToken(rawColo) ? rawColo.toUpperCase() : undefined;
    const rawPool = asString(row.pool);
    const pool = !isAbsentToken(rawPool)
      ? rawPool
      : cdnColo
        ? `colo-${cdnColo}`
        : "cloudflare-edge";

    const rawMemberIp = asString(
      row.member_ip ?? row.target_ip ?? row.OriginIP,
    );
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : undefined;
    const memberPort = parsePort(
      row.member_port ?? row.target_port ?? row.dest_port,
    );

    const edgeStatus = parseHttpStatus(
      row.edge_status ??
        row.EdgeResponseStatus ??
        row.status ??
        row.http_status,
    );
    const originStatus = parseHttpStatus(
      row.origin_status ?? row.OriginResponseStatus,
    );
    const rawWafAction = asString(row.waf_action ?? row.WAFAction);
    const wafAction = !isAbsentToken(rawWafAction)
      ? rawWafAction.toLowerCase()
      : undefined;
    const rawWafRule = asString(row.waf_rule ?? row.WAFRuleID);
    const wafRule = !isAbsentToken(rawWafRule) ? rawWafRule : undefined;
    const rawErrorReason = asString(row.error_reason);
    const errorReason = !isAbsentToken(rawErrorReason)
      ? rawErrorReason
      : undefined;
    const rawMethod = asString(row.http_method);
    const httpMethod = !isAbsentToken(rawMethod) ? rawMethod : undefined;

    const isWafBlock = Boolean(
      wafAction &&
      /^(?:block|blocked|deny|denied|drop|dropped|challenge|jschallenge|managed_challenge)$/i.test(
        wafAction,
      ),
    );
    const isCfOriginEdgeCode =
      edgeStatus !== undefined &&
      [502, 520, 521, 522, 523, 524, 525, 526].includes(edgeStatus);
    const isOriginError =
      !isWafBlock &&
      ((originStatus !== undefined && originStatus >= 500) ||
        isCfOriginEdgeCode ||
        Boolean(
          errorReason &&
          /origin|timeout|timed?\s*out|522|524|502/i.test(errorReason),
        ));
    const isEdgeError =
      isWafBlock ||
      (!isOriginError && edgeStatus !== undefined && edgeStatus >= 500);

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    if (isWafBlock) {
      errorSide = "balancer";
      failureCategory = wafRule
        ? `Cloudflare WAF ${wafAction} (${wafRule})`
        : `Cloudflare WAF ${wafAction}`;
    } else if (isOriginError) {
      errorSide = "target";
      failureCategory =
        originStatus !== undefined && originStatus >= 500
          ? `Origin HTTP ${originStatus}`
          : `Origin timeout/error (${edgeStatus ?? errorReason})`;
    } else if (isEdgeError) {
      errorSide = "balancer";
      failureCategory = errorReason
        ? `Cloudflare edge ${edgeStatus} (${errorReason})`
        : `Cloudflare edge ${edgeStatus}`;
    }

    const hasHealthTelemetry =
      edgeStatus !== undefined ||
      originStatus !== undefined ||
      wafAction !== undefined ||
      errorReason !== undefined;

    const rawMs = asFiniteNumber(
      row.response_time ??
        row.time_taken ??
        row.EdgeTimeToFirstByteMs ??
        row.OriginResponseDurationMs,
    );
    const rawSec = asFiniteNumber(row.request_time);
    const latencyMs =
      rawMs !== undefined && rawMs >= 0
        ? rawMs
        : rawSec !== undefined && rawSec >= 0
          ? rawSec * 1000
          : undefined;

    const tlsProtocol = formatTlsSummary(
      asString(row.tls_version),
      asString(row.ssl_protocol),
    );

    return {
      family: "cloudflare",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(edgeStatus !== undefined
        ? { balancerStatusCode: edgeStatus, edgeStatus }
        : {}),
      ...(originStatus !== undefined
        ? { targetStatusCode: originStatus, originStatus }
        : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(isWafBlock ? { isWafBlock } : {}),
      hasHealthTelemetry,
      schemaQualified: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(errorReason ? { errorReason } : {}),
      ...(cdnColo ? { cdnColo } : {}),
      ...(wafAction ? { wafAction } : {}),
      ...(wafRule ? { wafRule } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
      ...(tlsProtocol ? { tlsProtocol } : {}),
    };
  }

  if (family === "cisco_mcd") {
    if (hasInjectionOrMultivalue(row, CISCO_MCD_CRITICAL_FIELDS)) {
      return undefined;
    }

    const sourcetype: LbHealthSourcetype = CISCO_MCD_SOURCETYPES.includes(
      stRaw as (typeof CISCO_MCD_SOURCETYPES)[number],
    )
      ? (stRaw as (typeof CISCO_MCD_SOURCETYPES)[number])
      : "cisco:multicloud:defense:waf";

    const rawVip = asString(row.vip ?? row.gatewayName ?? row.dvc);
    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const rawPool = asString(row.pool ?? row.availabilityZone ?? row.region);
    const pool = !isAbsentToken(rawPool) ? rawPool : "mcd-gateway";

    const rawMemberIp = asString(
      row.member_ip ?? row.egressDestIp ?? row.dest_ip,
    );
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : undefined;
    const memberPort = parsePort(
      row.member_port ?? row.egressDestPort ?? row.dest_port,
    );

    const rawAction = asString(
      row.mcd_action ?? row.vendor_action ?? row.action,
    );
    const mcdAction = !isAbsentToken(rawAction)
      ? rawAction.toLowerCase()
      : undefined;
    const rawRule = asString(
      row.mcd_rule ?? row.signature ?? row.category ?? row.signature_id,
    );
    const mcdRule = !isAbsentToken(rawRule) ? rawRule : undefined;
    const statusCode = parseHttpStatus(
      row.origin_status ?? row.http_status ?? row.status,
    );
    const rawErrorReason = asString(row.error_reason);
    const errorReason = !isAbsentToken(rawErrorReason)
      ? rawErrorReason
      : undefined;
    const rawMethod = asString(row.http_method);
    const httpMethod = !isAbsentToken(rawMethod) ? rawMethod : undefined;

    const isTlsError = sourcetype === "cisco:multicloud:defense:tls_error";
    const isMcdDeny = Boolean(
      mcdAction &&
      /^(?:deny|denied|block|blocked|drop|dropped|reject|rejected|reset)$/i.test(
        mcdAction,
      ),
    );
    const isMcdBlock = isMcdDeny || isTlsError;

    const isBackendFault =
      !isMcdBlock &&
      ((statusCode !== undefined && statusCode >= 500) ||
        Boolean(
          errorReason &&
          /backend|upstream|origin|pool|internal|timeout|unavailable/i.test(
            errorReason,
          ),
        ));

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    if (isMcdBlock) {
      errorSide = "balancer";
      failureCategory =
        isTlsError && !isMcdDeny
          ? `MCD TLS error${mcdRule ? ` (${mcdRule})` : ""}`
          : `MCD edge ${mcdAction ?? "deny"}${mcdRule ? ` (${mcdRule})` : ""}`;
    } else if (isBackendFault) {
      errorSide = "target";
      failureCategory =
        statusCode !== undefined && statusCode >= 500
          ? `Internal backend HTTP ${statusCode}`
          : `Internal backend fault (${errorReason})`;
    }

    const hasHealthTelemetry =
      mcdAction !== undefined ||
      statusCode !== undefined ||
      isTlsError ||
      errorReason !== undefined;

    const rawMs = asFiniteNumber(row.response_time ?? row.time_taken);
    const latencyMs = rawMs !== undefined && rawMs >= 0 ? rawMs : undefined;

    const tlsProtocol = formatTlsSummary(
      asString(row.tls_version),
      asString(row.ssl_protocol),
    );

    return {
      family: "cisco_mcd",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(statusCode !== undefined ? { targetStatusCode: statusCode } : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(isMcdBlock ? { isMcdBlock } : {}),
      hasHealthTelemetry,
      schemaQualified: true,
      ...(failureCategory ? { failureCategory } : {}),
      ...(errorReason ? { errorReason } : {}),
      ...(mcdAction ? { mcdAction } : {}),
      ...(mcdRule ? { mcdRule } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
      ...(tlsProtocol ? { tlsProtocol } : {}),
    };
  }

  if (family === "haproxy") {
    if (hasInjectionOrMultivalue(row, HAPROXY_CRITICAL_FIELDS)) {
      return undefined;
    }

    const rawVip = asString(row.frontend_name ?? row.vip ?? row.dest_ip);
    const rawPool = asString(row.backend_name ?? row.pool);
    const rawServer = asString(row.server_name);
    if (
      isAbsentToken(rawVip) &&
      isAbsentToken(rawPool) &&
      isAbsentToken(rawServer)
    ) {
      return undefined;
    }

    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const pool = !isAbsentToken(rawPool) ? rawPool : "default-backend";

    const isNosrv = /^<NOSRV>$/i.test(rawServer);
    const rawMemberIp = asString(row.member_ip);
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : !isNosrv && !isAbsentToken(rawServer) && isIpLiteral(rawServer)
        ? normalizeLbIp(rawServer)
        : undefined;
    const memberName =
      !memberIp && !isNosrv && !isAbsentToken(rawServer)
        ? rawServer
        : undefined;
    const memberPort = parsePort(row.member_port ?? row.dest_port);

    const statusCode = parseHttpStatus(row.http_status ?? row.status);
    const termRaw = asString(row.termination_state);
    const terminationState = !isAbsentToken(termRaw) ? termRaw : undefined;
    if (terminationState && !/^[A-Za-z-]{2,4}$/.test(terminationState)) {
      return undefined;
    }
    const firstFlag = terminationState ? terminationState[0] : "-";
    const secondFlag =
      terminationState && terminationState.length >= 2
        ? terminationState[1]
        : "-";
    const hasSelectedServer = !isNosrv && Boolean(memberIp || memberName);

    const rawLatency = asFiniteNumber(row.response_time ?? row.time_taken);
    const latencyMs =
      rawLatency !== undefined && rawLatency >= 0 ? rawLatency : undefined;

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    let errorReason: string | undefined;
    let balancerStatusCode: number | undefined;
    let targetStatusCode: number | undefined;

    if (firstFlag === "R" || firstFlag === "I") {
      errorSide = "balancer";
      balancerStatusCode = statusCode;
      failureCategory =
        statusCode !== undefined
          ? `HAProxy ${statusCode} (${terminationState})`
          : `HAProxy internal (${terminationState})`;
      errorReason = `termination_state=${terminationState}`;
    } else if (statusCode !== undefined && statusCode >= 500) {
      if (
        isNosrv ||
        !hasSelectedServer ||
        HAPROXY_BALANCER_TERM_FLAGS.has(firstFlag)
      ) {
        errorSide = "balancer";
        balancerStatusCode = statusCode;
        failureCategory = `HAProxy ${statusCode}${terminationState ? ` (${terminationState})` : isNosrv ? " (<NOSRV>)" : ""}`;
        errorReason = terminationState
          ? `termination_state=${terminationState}`
          : isNosrv
            ? "<NOSRV>"
            : undefined;
      } else {
        errorSide = "target";
        targetStatusCode = statusCode;
        failureCategory = `Target HTTP ${statusCode}${terminationState && terminationState !== "----" ? ` (${terminationState})` : ""}`;
        if (terminationState && terminationState !== "----") {
          errorReason = `termination_state=${terminationState}`;
        }
      }
    } else if (
      statusCode === undefined &&
      HAPROXY_SERVER_TERM_FLAGS.has(firstFlag) &&
      hasSelectedServer &&
      (secondFlag === "C" || secondFlag === "H" || secondFlag === "D")
    ) {
      errorSide = "target";
      failureCategory = `Backend ${terminationState}`;
      errorReason = `termination_state=${terminationState}`;
    }

    const httpMethod = asString(row.http_method) || undefined;

    return {
      family: "haproxy",
      sourcetype: "haproxy:http",
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(memberName ? { memberName } : {}),
      ...(isNosrv ? { isNosrv: true } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(balancerStatusCode !== undefined ? { balancerStatusCode } : {}),
      ...(targetStatusCode !== undefined ? { targetStatusCode } : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(terminationState ? { terminationState } : {}),
      hasHealthTelemetry:
        statusCode !== undefined || terminationState !== undefined,
      schemaQualified: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(errorReason ? { errorReason } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
    };
  }

  if (family === "netscaler") {
    if (hasInjectionOrMultivalue(row, NETSCALER_CRITICAL_FIELDS)) {
      return undefined;
    }

    const rawVip = asString(row.vserver ?? row.vip ?? row.dest_ip);
    const rawPool = asString(row.servicegroup ?? row.service_name ?? row.pool);
    if (isAbsentToken(rawVip) && isAbsentToken(rawPool)) {
      return undefined;
    }

    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const pool = !isAbsentToken(rawPool) ? rawPool : "default-servicegroup";

    const rawMemberIp = asString(row.member_ip);
    const memberIp = !isAbsentToken(rawMemberIp)
      ? normalizeLbIp(rawMemberIp)
      : undefined;
    const rawServiceName = asString(row.service_name);
    const memberName =
      !memberIp && !isAbsentToken(rawServiceName) && rawServiceName !== pool
        ? rawServiceName
        : undefined;
    const memberPort = parsePort(row.member_port ?? row.dest_port);

    const httpStatus = parseHttpStatus(row.http_status ?? row.status);
    const rawStatusStr = asString(row.status);
    const rawMemberStatusStr = asString(row.member_status);
    const rawErrorReason = asString(row.error_reason);
    const errorReason = !isAbsentToken(rawErrorReason)
      ? rawErrorReason
      : undefined;

    if (
      !isAbsentToken(rawStatusStr) &&
      httpStatus === undefined &&
      !NETSCALER_UP_RE.test(rawStatusStr) &&
      !NETSCALER_DOWN_RE.test(rawStatusStr)
    ) {
      return undefined;
    }
    if (
      !isAbsentToken(rawMemberStatusStr) &&
      !NETSCALER_UP_RE.test(rawMemberStatusStr) &&
      !NETSCALER_DOWN_RE.test(rawMemberStatusStr)
    ) {
      return undefined;
    }

    const hasHealthTelemetry =
      httpStatus !== undefined ||
      (!isAbsentToken(rawStatusStr) &&
        (NETSCALER_UP_RE.test(rawStatusStr) ||
          NETSCALER_DOWN_RE.test(rawStatusStr))) ||
      (!isAbsentToken(rawMemberStatusStr) &&
        (NETSCALER_UP_RE.test(rawMemberStatusStr) ||
          NETSCALER_DOWN_RE.test(rawMemberStatusStr)));

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    let resolvedReason = errorReason;
    let balancerStatusCode: number | undefined;
    let targetStatusCode: number | undefined;

    if (httpStatus !== undefined && httpStatus >= 500) {
      if (
        (errorReason && NETSCALER_BALANCER_REASON_RE.test(errorReason)) ||
        (!memberIp &&
          isAbsentToken(asString(row.servicegroup)) &&
          isAbsentToken(asString(row.service_name)))
      ) {
        errorSide = "balancer";
        balancerStatusCode = httpStatus;
        failureCategory = errorReason
          ? `NetScaler ${httpStatus} (${errorReason})`
          : `NetScaler ${httpStatus}`;
      } else {
        errorSide = "target";
        targetStatusCode = httpStatus;
        failureCategory = `Target HTTP ${httpStatus}`;
      }
    } else if (
      !isAbsentToken(rawStatusStr) &&
      NETSCALER_DOWN_RE.test(rawStatusStr) &&
      !memberIp &&
      isAbsentToken(rawMemberStatusStr)
    ) {
      errorSide = "balancer";
      failureCategory = `NetScaler vserver ${rawStatusStr}`;
      resolvedReason = resolvedReason ?? rawStatusStr;
    } else if (
      !isAbsentToken(rawMemberStatusStr) &&
      NETSCALER_DOWN_RE.test(rawMemberStatusStr)
    ) {
      errorSide = "target";
      failureCategory = `Service member ${rawMemberStatusStr}`;
      resolvedReason = resolvedReason ?? rawMemberStatusStr;
    } else if (
      !isAbsentToken(rawStatusStr) &&
      NETSCALER_DOWN_RE.test(rawStatusStr)
    ) {
      errorSide = "target";
      failureCategory = `Service member ${rawStatusStr}`;
      resolvedReason = resolvedReason ?? rawStatusStr;
    }

    const sourcetype: LbHealthSourcetype =
      stRaw === "citrix:netscaler:ipfix" ||
      stRaw === "citrix:netscaler:ipfix:syslog" ||
      stRaw === "citrix:netscaler:syslog" ||
      stRaw === "citrix:netscaler:nitro" ||
      stRaw === "citrix:netscaler"
        ? (stRaw as LbHealthSourcetype)
        : "citrix:netscaler";

    const rawLatency = asFiniteNumber(row.response_time ?? row.time_taken);
    const latencyMs =
      rawLatency !== undefined && rawLatency >= 0 ? rawLatency : undefined;
    const tlsProtocol = formatTlsSummary(
      asString(row.tls_version),
      asString(row.ssl_protocol),
    );
    const httpMethod = asString(row.http_method) || undefined;

    return {
      family: "netscaler",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(memberName ? { memberName } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(balancerStatusCode !== undefined ? { balancerStatusCode } : {}),
      ...(targetStatusCode !== undefined ? { targetStatusCode } : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(!isAbsentToken(rawMemberStatusStr)
        ? { memberStatus: rawMemberStatusStr }
        : {}),
      hasHealthTelemetry,
      schemaQualified: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(resolvedReason ? { errorReason: resolvedReason } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
      ...(tlsProtocol ? { tlsProtocol } : {}),
    };
  }

  if (family === "f5_ltm") {
    if (hasF5InjectionOrMultivalue(row)) {
      return undefined;
    }

    const isFailedSourcetype =
      stRaw === "f5:bigip:ltm:lb:failed:irule" ||
      stRaw === "f5:bigip:ltm:failed:irule" ||
      stRaw.endsWith("failed:irule");
    const isLbFailed =
      f5Irule === "Splunk-iRule-LB_FAILED" || isFailedSourcetype;

    const sourcetype: LbHealthSourcetype =
      stRaw === "f5:bigip:ltm:lb:failed:irule"
        ? "f5:bigip:ltm:lb:failed:irule"
        : stRaw === "f5:bigip:ltm:failed:irule"
          ? "f5:bigip:ltm:failed:irule"
          : isLbFailed
            ? "f5:bigip:ltm:lb:failed:irule"
            : "f5:bigip:ltm:http:irule";

    const rawVip = asString(row.vip ?? row.dest_ip);
    const vip = !isAbsentToken(rawVip)
      ? normalizeLbIp(rawVip)
      : shortenDeviceLabel(host);
    const vipIp = isIpLiteral(vip) ? vip : undefined;
    const pool = extractF5Pool(row);

    // Authentic LB_FAILED events have no backend response leg; never trust
    // auto-extracted node/member_ip/http_status/latency on LB_FAILED rows.
    const rawMember = isLbFailed ? "" : asString(row.node ?? row.member_ip);
    const memberIp = !isAbsentToken(rawMember)
      ? normalizeLbIp(rawMember)
      : undefined;
    const memberPort = isLbFailed
      ? undefined
      : parsePort(row.node_port ?? row.member_port);

    const httpMethod = asString(row.http_method) || undefined;
    const statusCode = isLbFailed
      ? undefined
      : parseHttpStatus(row.http_status ?? row.status);
    const rawLatency = isLbFailed
      ? undefined
      : asFiniteNumber(
          row.req_elapsed_time ?? row.response_time ?? row.time_taken,
        );
    const latencyMs =
      rawLatency !== undefined && rawLatency >= 0 ? rawLatency : undefined;
    const f5BytesOut = isLbFailed ? 0 : bytesOut;

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    if (isLbFailed) {
      errorSide = "balancer";
      failureCategory = "LB_FAILED";
    } else if (statusCode !== undefined && statusCode >= 500) {
      if (memberIp) {
        errorSide = "target";
        failureCategory = `Target HTTP ${statusCode}`;
      } else {
        errorSide = "balancer";
        failureCategory = `Balancer HTTP ${statusCode}`;
      }
    }

    return {
      family: "f5_ltm",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(httpMethod ? { httpMethod } : {}),
      ...(errorSide === "balancer" && statusCode !== undefined
        ? { balancerStatusCode: statusCode }
        : {}),
      ...(errorSide === "target" && statusCode !== undefined
        ? { targetStatusCode: statusCode }
        : {}),
      errorSide,
      isLbFailed,
      isNlbTlsFailure: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(isLbFailed
        ? { errorReason: "LB_FAILED (pool selection or connect failed)" }
        : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut: f5BytesOut,
    };
  }

  if (family === "aws_alb") {
    const sourcetype: LbHealthSourcetype =
      stRaw === "aws:alb:accesslogs"
        ? "aws:alb:accesslogs"
        : "aws:elb:accesslogs";

    const rawDest = asString(row.vip ?? row.dest_ip);
    const destIp = !isAbsentToken(rawDest) ? normalizeLbIp(rawDest) : undefined;
    const vip = !isAbsentToken(elb)
      ? elb
      : (destIp ?? shortenDeviceLabel(host));
    const vipIp = destIp && isIpLiteral(destIp) ? destIp : undefined;

    const rawPool = asString(row.target_group ?? row.pool);
    const pool = !isAbsentToken(rawPool) ? rawPool : "default-target-group";

    const rawTarget = asString(row.target_ip ?? row.member_ip);
    const memberIp = !isAbsentToken(rawTarget)
      ? normalizeLbIp(rawTarget)
      : undefined;
    const memberPort = parsePort(row.target_port ?? row.member_port);

    const elbStatusCode = parseHttpStatus(row.elb_status_code);
    const targetStatusCode = parseHttpStatus(row.target_status_code);
    const rawErrorReason = asString(row.error_reason);
    const errorReason = !isAbsentToken(rawErrorReason)
      ? rawErrorReason
      : undefined;
    const rawActions = asString(row.actions_executed);
    const actionsExecuted = !isAbsentToken(rawActions) ? rawActions : undefined;

    const reqSec = asFiniteNumber(row.request_processing_time);
    const tgtSec = asFiniteNumber(row.target_processing_time);
    const respSec = asFiniteNumber(row.response_processing_time);
    const validSecs = [reqSec, tgtSec, respSec].filter(
      (v): v is number => v !== undefined && v >= 0,
    );
    const latencyMs =
      validSecs.length > 0
        ? validSecs.reduce((sum, s) => sum + s, 0) * 1000
        : undefined;

    // Explicit ALB balancer-vs-target error split:
    // - Balancer error: elb_status_code >= 500 when target_status_code is absent/`-`
    //   OR differs from elb_status_code with an ALB error_reason (or target < 500).
    // - Target error: target_status_code >= 500 (including backend 5xx propagated through ALB).
    const isBalancerError =
      elbStatusCode !== undefined &&
      elbStatusCode >= 500 &&
      (targetStatusCode === undefined ||
        (targetStatusCode !== elbStatusCode && Boolean(errorReason)) ||
        targetStatusCode < 500);
    const isTargetError =
      !isBalancerError &&
      targetStatusCode !== undefined &&
      targetStatusCode >= 500;

    let errorSide: LbErrorSide = "none";
    let failureCategory: string | undefined;
    if (isBalancerError) {
      errorSide = "balancer";
      failureCategory = errorReason
        ? `ALB ${elbStatusCode} (${errorReason})`
        : `ALB ${elbStatusCode}`;
    } else if (isTargetError) {
      errorSide = "target";
      failureCategory = `Target HTTP ${targetStatusCode}`;
    }

    const tlsProtocol = formatTlsSummary(
      asString(row.tls_version),
      asString(row.ssl_protocol),
    );

    return {
      family: "aws_alb",
      sourcetype,
      timestamp,
      host,
      vip,
      ...(vipIp ? { vipIp } : {}),
      pool,
      ...(memberIp ? { memberIp } : {}),
      ...(memberPort !== undefined ? { memberPort } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(elbStatusCode !== undefined
        ? { balancerStatusCode: elbStatusCode }
        : {}),
      ...(targetStatusCode !== undefined ? { targetStatusCode } : {}),
      errorSide,
      isLbFailed: false,
      isNlbTlsFailure: false,
      ...(failureCategory ? { failureCategory } : {}),
      ...(errorReason ? { errorReason } : {}),
      ...(actionsExecuted ? { actionsExecuted } : {}),
      ...(latencyMs !== undefined ? { latencyMs } : {}),
      bytesIn,
      bytesOut,
      ...(tlsProtocol ? { tlsProtocol } : {}),
    };
  }

  // aws_nlb
  const sourcetype: LbHealthSourcetype =
    stRaw === "aws:nlb:accesslogs"
      ? "aws:nlb:accesslogs"
      : "aws:elb:accesslogs";

  const rawDest = asString(row.dest_ip);
  const destIp = !isAbsentToken(rawDest) ? normalizeLbIp(rawDest) : undefined;
  const vip = !isAbsentToken(elb) ? elb : (destIp ?? shortenDeviceLabel(host));
  const vipIp = destIp && isIpLiteral(destIp) ? destIp : undefined;

  const rawListener = asString(row.listener);
  const pool = !isAbsentToken(rawListener) ? rawListener : "tls-listener";

  // NLB TLS access logs normally omit target_ip/target_port; keep optional support if enriched.
  const rawTarget = asString(row.target_ip);
  const memberIp = !isAbsentToken(rawTarget)
    ? normalizeLbIp(rawTarget)
    : undefined;
  const memberPort = parsePort(row.target_port);

  const rawConnMs = asFiniteNumber(row.connection_time_ms);
  const connectionTimeMs =
    rawConnMs !== undefined && rawConnMs >= 0 ? rawConnMs : undefined;
  const rawHandshakeMs = asFiniteNumber(row.handshake_time_ms);
  const handshakeTimeMs =
    rawHandshakeMs !== undefined && rawHandshakeMs >= 0
      ? rawHandshakeMs
      : undefined;
  // Use TLS handshake latency (not total idle session lifetime) for request latency SLA checks.
  const latencyMs = handshakeTimeMs;

  const rawTlsAlert = asString(row.tls_alert);
  const tlsAlert = !isAbsentToken(rawTlsAlert) ? rawTlsAlert : undefined;
  const rawVerify = asString(row.verify_status);
  const verifyStatus = !isAbsentToken(rawVerify) ? rawVerify : undefined;

  const hasTlsAlert = Boolean(tlsAlert);
  const hasFailedVerify = Boolean(
    verifyStatus && /^failed/i.test(verifyStatus),
  );
  const isNlbTlsFailure = hasTlsAlert || hasFailedVerify;
  const errorSide: LbErrorSide = isNlbTlsFailure ? "balancer" : "none";

  let failureCategory: string | undefined;
  if (isNlbTlsFailure) {
    const parts = [
      ...(tlsAlert ? [`alert:${tlsAlert}`] : []),
      ...(hasFailedVerify && verifyStatus ? [verifyStatus] : []),
    ];
    failureCategory = `NLB TLS failure (${parts.join(", ")})`;
  }

  const tlsProtocol = formatTlsSummary(
    asString(row.tls_version),
    asString(row.ssl_protocol),
  );

  return {
    family: "aws_nlb",
    sourcetype,
    timestamp,
    host,
    vip,
    ...(vipIp ? { vipIp } : {}),
    pool,
    ...(memberIp ? { memberIp } : {}),
    ...(memberPort !== undefined ? { memberPort } : {}),
    ...(srcIp ? { srcIp } : {}),
    errorSide,
    isLbFailed: false,
    isNlbTlsFailure,
    ...(failureCategory ? { failureCategory } : {}),
    ...(latencyMs !== undefined ? { latencyMs } : {}),
    ...(connectionTimeMs !== undefined ? { connectionTimeMs } : {}),
    ...(handshakeTimeMs !== undefined ? { handshakeTimeMs } : {}),
    bytesIn,
    bytesOut,
    ...(tlsProtocol ? { tlsProtocol } : {}),
    ...(tlsAlert ? { tlsAlert } : {}),
    ...(verifyStatus ? { verifyStatus } : {}),
  };
}

export interface LbHealthPoolMemberRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__`. */
  id: string;
  attention: boolean;
  family: LbHealthFamily;
  sourceLabel: string;
  shortSourceLabel: string;
  layer: LbHealthLayer;
  layerLabel: string;
  vip: string;
  vipDisplay: string;
  vipIp?: string;
  pool: string;
  poolDisplay: string;
  memberIp?: string;
  memberPort?: number;
  memberLabel: string;
  requestCount: number;
  balancerErrorCount: number;
  targetErrorCount: number;
  healthyCount: number;
  lbFailedCount: number;
  nlbTlsFailureCount: number;
  syslogMarkDownCount: number;
  syslogMarkUpCount: number;
  snatExhaustionCount: number;
  wafBlockCount: number;
  mcdBlockCount: number;
  balancerErrorPct: number;
  targetErrorPct: number;
  targetErrorsCovered: boolean;
  schemaQualified: boolean;
  p50LatencyMs?: number;
  p95LatencyMs?: number;
  avgConnectionTimeMs?: number;
  bytesIn: number;
  bytesOut: number;
  errorReasons: string[];
  tlsAlerts: string[];
  verifyStatuses: string[];
  tlsProtocols: string[];
  memberStatuses: string[];
  snatPools: string[];
  cdnColos: string[];
  wafActions: string[];
  wafRules: string[];
  mcdActions: string[];
  mcdRules: string[];
  status: ProtocolStatus;
  reasons: string[];
  findings: string[];
  indexName: string;
  sourcetypes: LbHealthSourcetype[];
  firstSeen?: number;
  lastSeen?: number;
}

export interface LbHealthInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  hasTargetTelemetry: boolean;
  kpis: ProtocolKpi[];
  distribution: ProtocolDistributionMetric[];
  rows: LbHealthPoolMemberRow[];
  matrixRows: string[];
  matrixCols: string[];
  matrixCells: ProtocolMatrixCell[];
  timelineEvents: ProtocolTimelineEvent[];
  timelineRowByEventId: Record<string, string>;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  bannerState?:
    "empty" | "partial" | "blocked" | "unavailable" | "stale_config";
  bannerReason?: string;
  checkedAt: number;
}

function percentile(
  values: readonly number[],
  pct: number,
): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.ceil((pct / 100) * sorted.length) - 1;
  const idx = Math.max(0, Math.min(sorted.length - 1, rank));
  return sorted[idx];
}

function roundMs(value: number): number {
  return value < 10 ? Math.round(value * 10) / 10 : Math.round(value);
}

function buildSparklineBuckets(
  items: readonly { timestamp?: number; value: number }[],
  earliest: number,
  latest: number,
): number[] {
  const buckets = 6;
  const span = Math.max(1, latest - earliest);
  const grouped: number[][] = Array.from({ length: buckets }, () => []);
  for (const item of items) {
    const ts = item.timestamp ?? earliest;
    const idx = Math.min(
      buckets - 1,
      Math.max(0, Math.floor(((ts - earliest) / span) * buckets)),
    );
    grouped[idx].push(item.value);
  }
  const points = grouped.map((bucket) =>
    bucket.length ? bucket.reduce((a, b) => a + b, 0) : undefined,
  );
  const present = points.filter((p): p is number => p !== undefined);
  return present.length >= 4 ? present : [];
}

function familyLabel(family: LbHealthFamily): string {
  if (family === "f5_ltm") return "F5 BIG-IP LTM iRule";
  if (family === "f5_syslog") return "F5 BIG-IP Syslog";
  if (family === "aws_alb") return "AWS ALB Access Logs";
  if (family === "haproxy") return "HAProxy HTTP";
  if (family === "netscaler") return "Citrix NetScaler";
  if (family === "nginx") return "NGINX";
  if (family === "cloudflare") return "Cloudflare";
  if (family === "cisco_mcd") return "Multicloud Defense";
  return "AWS NLB TLS Access Logs";
}

function shortSourceLabel(family: LbHealthFamily): string {
  if (family === "f5_ltm") return "F5 LTM";
  if (family === "f5_syslog") return "F5 Syslog";
  if (family === "aws_alb") return "AWS ALB";
  if (family === "aws_nlb") return "AWS NLB";
  if (family === "haproxy") return "HAProxy";
  if (family === "netscaler") return "NetScaler";
  if (family === "nginx") return "NGINX";
  if (family === "cloudflare") return "Cloudflare";
  return "Multicloud Defense";
}

function familyLayer(family: LbHealthFamily): LbHealthLayer {
  if (family === "nginx" || family === "cloudflare" || family === "cisco_mcd") {
    return "edge";
  }
  return "internal";
}

function layerLabel(family: LbHealthFamily): string {
  if (family === "cloudflare") return "Edge WAF / CDN";
  if (family === "cisco_mcd") return "Edge WAF / Gateway";
  if (family === "nginx") return "Edge / Ingress";
  return "Internal LB";
}

function resolveMemberIdentity(ev: NormalizedLbHealthEvent): {
  memberKey: string;
  memberLabel: string;
} {
  if (ev.memberIp) {
    const label = `${ev.memberIp}${ev.memberPort !== undefined ? `:${ev.memberPort}` : ""}`;
    return { memberKey: label, memberLabel: label };
  }
  if (ev.memberName) {
    const label = `${ev.memberName}${ev.memberPort !== undefined ? `:${ev.memberPort}` : ""}`;
    return { memberKey: label, memberLabel: label };
  }
  if (ev.isLbFailed) {
    return {
      memberKey: "no_member_lb_failed",
      memberLabel: "No member (LB_FAILED)",
    };
  }
  if (ev.isNosrv) {
    return {
      memberKey: "nosrv",
      memberLabel: "No server (<NOSRV>)",
    };
  }
  if (ev.family === "f5_syslog" && ev.syslogEventKind === "snat_exhaustion") {
    return {
      memberKey: "snat_pool",
      memberLabel: "(SNAT pool)",
    };
  }
  if (ev.family === "f5_syslog" && ev.syslogEventKind === "ha_transition") {
    return {
      memberKey: "ha_cluster",
      memberLabel: "(HA transition)",
    };
  }
  if (ev.family === "aws_nlb") {
    return {
      memberKey: "tls_listener",
      memberLabel: "(TLS listener)",
    };
  }
  if (ev.family === "netscaler") {
    return {
      memberKey: "servicegroup",
      memberLabel: "(servicegroup)",
    };
  }
  if (ev.family === "cloudflare") {
    return {
      memberKey: ev.isWafBlock ? "edge_waf" : "edge_pop",
      memberLabel: ev.isWafBlock ? "(edge WAF)" : "(edge PoP)",
    };
  }
  if (ev.family === "nginx") {
    return {
      memberKey: "nginx_ingress",
      memberLabel: "(NGINX ingress)",
    };
  }
  if (ev.family === "cisco_mcd") {
    return {
      memberKey: "mcd_gateway",
      memberLabel: "(MCD gateway)",
    };
  }
  return {
    memberKey: "no_target",
    memberLabel: "(no target)",
  };
}

function formatPct(pct: number): string {
  return `${pct > 0 && pct < 1 ? pct.toFixed(1) : Math.round(pct)}%`;
}

/**
 * Pure aggregation of normalized F5 BIG-IP LTM/syslog, AWS ALB/NLB, HAProxy,
 * and Citrix NetScaler events into KPIs, balancer-vs-target DistributionBar,
 * VIP/Pool/Member rows, VIP × Pool Member HeatMatrix, SwimlaneTimeline, and verdict.
 */
export function buildLbHealthAnalysis(options: {
  events: readonly { event: NormalizedLbHealthEvent; indexName: string }[];
  thresholds: ResolvedLbHealthThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
  unparsedRowCount?: number;
}): LbHealthInvestigationResult {
  const {
    events,
    thresholds,
    earliest,
    latest,
    outcomes,
    capped,
    unparsedRowCount = 0,
  } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial =
    outcomes.some((o) => o.state === "partial") || capped || anyDegraded;

  if (!events.length) {
    if (anyBlocked) {
      return {
        verdict: "Source evidence could not be read for this role.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Blocked",
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
        outcomes,
        capped,
        bannerState: "blocked",
        bannerReason:
          outcomes.find((o) => o.state === "blocked")?.detail ??
          "Access denied for one or more load balancer indexes.",
        checkedAt: nowSec,
      };
    }
    if (anyUnavailable) {
      return {
        verdict: "One or more configured sources failed in this UTC window.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unavailable",
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
        outcomes,
        capped,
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
          "Search hit row cap before matching load balancer events were found — narrow the UTC window or filter.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Capped",
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
        outcomes,
        capped,
        bannerState: "partial",
        bannerReason:
          "Search hit row cap before matching load balancer events were found — narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    if (unparsedRowCount > 0) {
      const unparsedReason = `${unparsedRowCount} ${unparsedRowCount === 1 ? "row" : "rows"} returned but could not be normalized`;
      return {
        verdict: `${unparsedReason}.`,
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unparsed",
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
        outcomes,
        capped,
        bannerState: "unavailable",
        bannerReason: unparsedReason,
        checkedAt: nowSec,
      };
    }
    return {
      verdict: "No matching load balancer events observed in this UTC window.",
      verdictStatus: "none_observed",
      coverageStatus: "none_observed",
      coverageLabel: "None observed",
      hasTargetTelemetry: false,
      kpis: [],
      distribution: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      timelineRowByEventId: {},
      outcomes,
      capped,
      bannerState: "empty",
      bannerReason: "No matching load balancer events in this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface MemberGroup {
    id: string;
    family: LbHealthFamily;
    vip: string;
    vipIp?: string;
    pool: string;
    memberIp?: string;
    memberPort?: number;
    memberLabel: string;
    events: NormalizedLbHealthEvent[];
    sourcetypes: Set<LbHealthSourcetype>;
    indexName: string;
  }

  const groups = new Map<string, MemberGroup>();

  for (const entry of events) {
    const ev = entry.event;
    const { memberKey, memberLabel } = resolveMemberIdentity(ev);
    const key = `${ev.family}\0${ev.vip}\0${ev.pool}\0${memberKey}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        id: makeLbHealthRowId(ev.family, ev.vip, ev.pool, memberKey),
        family: ev.family,
        vip: ev.vip,
        ...(ev.vipIp ? { vipIp: ev.vipIp } : {}),
        pool: ev.pool,
        ...(ev.memberIp ? { memberIp: ev.memberIp } : {}),
        ...(ev.memberPort !== undefined ? { memberPort: ev.memberPort } : {}),
        memberLabel,
        events: [],
        sourcetypes: new Set<LbHealthSourcetype>(),
        indexName: entry.indexName,
      };
      groups.set(key, group);
    } else if (!group.vipIp && ev.vipIp) {
      group.vipIp = ev.vipIp;
    }
    group.events.push(ev);
    group.sourcetypes.add(ev.sourcetype);
  }

  const rows: LbHealthPoolMemberRow[] = [];

  for (const group of groups.values()) {
    const requestCount = group.events.length;
    const balancerErrorCount = group.events.filter(
      (e) => e.errorSide === "balancer",
    ).length;
    const targetErrorCount = group.events.filter(
      (e) => e.errorSide === "target",
    ).length;
    const healthyCount = requestCount - balancerErrorCount - targetErrorCount;
    const lbFailedCount = group.events.filter((e) => e.isLbFailed).length;
    const nlbTlsFailureCount = group.events.filter(
      (e) => e.isNlbTlsFailure,
    ).length;
    const syslogMarkDownCount = group.events.filter(
      (e) =>
        e.syslogEventKind === "member_down" ||
        e.syslogEventKind === "pool_down",
    ).length;
    const syslogMarkUpCount = group.events.filter(
      (e) =>
        e.syslogEventKind === "member_up" || e.syslogEventKind === "pool_up",
    ).length;
    const snatExhaustionCount = group.events.filter(
      (e) => e.syslogEventKind === "snat_exhaustion",
    ).length;
    const haTransitionCount = group.events.filter(
      (e) => e.syslogEventKind === "ha_transition",
    ).length;
    const wafBlockCount = group.events.filter((e) => e.isWafBlock).length;
    const mcdBlockCount = group.events.filter((e) => e.isMcdBlock).length;
    const balancerHttpErrCount = Math.max(
      0,
      balancerErrorCount -
        lbFailedCount -
        nlbTlsFailureCount -
        snatExhaustionCount -
        haTransitionCount -
        wafBlockCount -
        mcdBlockCount,
    );

    const balancerErrorPct = (balancerErrorCount / requestCount) * 100;
    const targetErrorPct = (targetErrorCount / requestCount) * 100;
    const totalErrorPct =
      ((balancerErrorCount + targetErrorCount) / requestCount) * 100;

    const targetErrorsCovered =
      group.family !== "aws_nlb" &&
      group.events.some(
        (e) =>
          e.hasHealthTelemetry !== false &&
          !e.isSnatOrHaOnly &&
          e.family !== "aws_nlb",
      );
    const allLackHealthTelemetry = group.events.every(
      (e) => e.hasHealthTelemetry === false,
    );
    const schemaQualified = group.events.every(
      (e) => e.schemaQualified !== false,
    );

    const latencies = group.events
      .map((e) => e.latencyMs)
      .filter((v): v is number => v !== undefined);
    const p50Raw = percentile(latencies, 50);
    const p95Raw = percentile(latencies, 95);
    const p50LatencyMs = p50Raw !== undefined ? roundMs(p50Raw) : undefined;
    const p95LatencyMs = p95Raw !== undefined ? roundMs(p95Raw) : undefined;

    const connTimes = group.events
      .map((e) => e.connectionTimeMs)
      .filter((v): v is number => v !== undefined);
    const avgConnectionTimeMs = connTimes.length
      ? roundMs(connTimes.reduce((a, b) => a + b, 0) / connTimes.length)
      : undefined;

    const bytesIn = group.events.reduce((sum, e) => sum + e.bytesIn, 0);
    const bytesOut = group.events.reduce((sum, e) => sum + e.bytesOut, 0);

    const reasonCounts = new Map<string, number>();
    const alertCounts = new Map<string, number>();
    const verifyCounts = new Map<string, number>();
    const tlsProtocols = new Set<string>();
    const memberStatusCounts = new Map<string, number>();
    const snatPoolCounts = new Map<string, number>();
    const cdnColoCounts = new Map<string, number>();
    const wafActionCounts = new Map<string, number>();
    const wafRuleCounts = new Map<string, number>();
    const mcdActionCounts = new Map<string, number>();
    const mcdRuleCounts = new Map<string, number>();

    for (const ev of group.events) {
      if (ev.errorReason) {
        reasonCounts.set(
          ev.errorReason,
          (reasonCounts.get(ev.errorReason) ?? 0) + 1,
        );
      }
      if (ev.tlsAlert) {
        alertCounts.set(ev.tlsAlert, (alertCounts.get(ev.tlsAlert) ?? 0) + 1);
      }
      if (ev.verifyStatus) {
        verifyCounts.set(
          ev.verifyStatus,
          (verifyCounts.get(ev.verifyStatus) ?? 0) + 1,
        );
      }
      if (ev.tlsProtocol) {
        tlsProtocols.add(ev.tlsProtocol);
      }
      if (ev.memberStatus) {
        memberStatusCounts.set(
          ev.memberStatus,
          (memberStatusCounts.get(ev.memberStatus) ?? 0) + 1,
        );
      }
      if (ev.snatPool) {
        snatPoolCounts.set(
          ev.snatPool,
          (snatPoolCounts.get(ev.snatPool) ?? 0) + 1,
        );
      }
      if (ev.cdnColo) {
        cdnColoCounts.set(ev.cdnColo, (cdnColoCounts.get(ev.cdnColo) ?? 0) + 1);
      }
      if (ev.wafAction) {
        wafActionCounts.set(
          ev.wafAction,
          (wafActionCounts.get(ev.wafAction) ?? 0) + 1,
        );
      }
      if (ev.wafRule) {
        wafRuleCounts.set(ev.wafRule, (wafRuleCounts.get(ev.wafRule) ?? 0) + 1);
      }
      if (ev.mcdAction) {
        mcdActionCounts.set(
          ev.mcdAction,
          (mcdActionCounts.get(ev.mcdAction) ?? 0) + 1,
        );
      }
      if (ev.mcdRule) {
        mcdRuleCounts.set(ev.mcdRule, (mcdRuleCounts.get(ev.mcdRule) ?? 0) + 1);
      }
    }

    const sortTop = (m: Map<string, number>) =>
      [...m.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .slice(0, 5)
        .map(([k, count]) => (count > 1 ? `${k} (${count})` : k));

    const errorReasons = sortTop(reasonCounts);
    const tlsAlerts = sortTop(alertCounts);
    const verifyStatuses = sortTop(verifyCounts);
    const memberStatuses = sortTop(memberStatusCounts);
    const snatPools = sortTop(snatPoolCounts);
    const cdnColos = sortTop(cdnColoCounts);
    const wafActions = sortTop(wafActionCounts);
    const wafRules = sortTop(wafRuleCounts);
    const mcdActions = sortTop(mcdActionCounts);
    const mcdRules = sortTop(mcdRuleCounts);

    const reasons: string[] = [];
    const findings: string[] = [];

    if (lbFailedCount >= thresholds.lbFailedWarnCount) {
      reasons.push(
        `F5 LB_FAILED × ${lbFailedCount} (≥ ${thresholds.lbFailedWarnCount})`,
      );
      findings.push(
        `Balancer failure: ${lbFailedCount} Splunk-iRule-LB_FAILED ${lbFailedCount === 1 ? "event" : "events"} (pool selection or member connect failed)`,
      );
    }

    if (nlbTlsFailureCount > 0) {
      const detail = [...tlsAlerts, ...verifyStatuses]
        .filter((s) => !/^Success\b/i.test(s))
        .slice(0, 2)
        .join(", ");
      reasons.push(
        `NLB TLS failure × ${nlbTlsFailureCount}${detail ? ` (${detail})` : ""}`,
      );
      findings.push(
        `NLB TLS listener failure: ${nlbTlsFailureCount} failed TLS ${nlbTlsFailureCount === 1 ? "connection" : "connections"}${detail ? ` (${detail})` : ""}`,
      );
    }

    if (snatExhaustionCount > 0) {
      const snatDetail = snatPools[0];
      reasons.push(
        `F5 SNAT exhaustion × ${snatExhaustionCount}${snatDetail ? ` (${snatDetail})` : ""}`,
      );
      findings.push(
        `SNAT port exhaustion: ${snatExhaustionCount} f5:bigip:syslog 01010029 ${snatExhaustionCount === 1 ? "event" : "events"}${snatDetail ? ` on ${snatDetail}` : ""}`,
      );
    }

    if (haTransitionCount > 0) {
      reasons.push(`F5 HA transition × ${haTransitionCount}`);
      findings.push(
        `HA state transition: ${haTransitionCount} f5:bigip:syslog HA ${haTransitionCount === 1 ? "event" : "events"}`,
      );
    }

    if (syslogMarkDownCount > 0) {
      reasons.push(`F5 member DOWN × ${syslogMarkDownCount}`);
      findings.push(
        `Pool member mark-down: ${syslogMarkDownCount} f5:bigip:syslog mark-down ${syslogMarkDownCount === 1 ? "event" : "events"}`,
      );
    }

    if (syslogMarkUpCount > 0) {
      findings.push(
        `Pool member mark-up: ${syslogMarkUpCount} f5:bigip:syslog recovery ${syslogMarkUpCount === 1 ? "event" : "events"}`,
      );
    }

    if (wafBlockCount > 0) {
      const ruleDetail = wafRules[0];
      const coloDetail = cdnColos[0];
      const prefix =
        group.family === "nginx" ? "NGINX App Protect block" : "Edge WAF block";
      reasons.push(
        `${prefix} × ${wafBlockCount}${ruleDetail ? ` (${ruleDetail})` : ""}`,
      );
      findings.push(
        `${prefix}: ${wafBlockCount} of ${requestCount} requests blocked at edge${ruleDetail ? ` — rule: ${ruleDetail}` : ""}${coloDetail ? ` (colo ${coloDetail})` : ""}`,
      );
    }

    if (mcdBlockCount > 0) {
      const ruleDetail = mcdRules[0];
      reasons.push(
        `MCD edge block × ${mcdBlockCount}${ruleDetail ? ` (${ruleDetail})` : ""}`,
      );
      findings.push(
        `Multicloud Defense edge block: ${mcdBlockCount} of ${requestCount} events denied at MCD gateway${ruleDetail ? ` (${ruleDetail})` : ""}`,
      );
    }

    if (
      balancerHttpErrCount > 0 &&
      balancerErrorPct >= thresholds.errorRateWarnPct
    ) {
      const topReason = errorReasons[0];
      const isEdgeProxy = familyLayer(group.family) === "edge";
      reasons.push(
        `${isEdgeProxy ? "Edge proxy errors" : "Balancer errors"} ${formatPct(balancerErrorPct)} (${balancerHttpErrCount}/${requestCount})${topReason ? ` · ${topReason}` : ""}`,
      );
      findings.push(
        `${isEdgeProxy ? "Edge proxy 5xx" : "Balancer-side 5xx"}: ${balancerHttpErrCount} of ${requestCount} requests (${formatPct(balancerErrorPct)})${topReason ? ` — top reason: ${topReason}` : ""}`,
      );
    }

    const nonSyslogTargetErrs = Math.max(
      0,
      targetErrorCount -
        (group.family === "f5_syslog" ? syslogMarkDownCount : 0),
    );
    if (
      nonSyslogTargetErrs > 0 &&
      targetErrorPct >= thresholds.errorRateWarnPct
    ) {
      reasons.push(
        `Target errors ${formatPct(targetErrorPct)} (${nonSyslogTargetErrs}/${requestCount})`,
      );
      findings.push(
        `Backend target errors: ${nonSyslogTargetErrs} of ${requestCount} events (${formatPct(targetErrorPct)})`,
      );
    }

    if (
      reasons.length === 0 &&
      balancerErrorCount + targetErrorCount > 0 &&
      totalErrorPct >= thresholds.errorRateWarnPct
    ) {
      reasons.push(
        `Combined error rate ${formatPct(totalErrorPct)} (${balancerErrorCount} balancer, ${targetErrorCount} target)`,
      );
      findings.push(
        `Combined error rate ${formatPct(totalErrorPct)}: ${balancerErrorCount} balancer and ${targetErrorCount} target errors across ${requestCount} requests`,
      );
    }

    if (
      p95LatencyMs !== undefined &&
      p95LatencyMs >= thresholds.latencyWarnMs
    ) {
      reasons.push(
        `p95 latency ${p95LatencyMs} ms (≥ ${thresholds.latencyWarnMs} ms)`,
      );
      findings.push(
        `High latency: p95 ${p95LatencyMs} ms (p50 ${p50LatencyMs ?? p95LatencyMs} ms)`,
      );
    }

    if (allLackHealthTelemetry) {
      findings.push(
        "Health status not covered: observed events omit status and member_status telemetry (schema unqualified).",
      );
    }

    const attention = reasons.length > 0;
    const status: ProtocolStatus = attention
      ? "attention"
      : allLackHealthTelemetry
        ? "not_covered"
        : "ok";

    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t): t is number => t !== undefined);

    rows.push({
      id: group.id,
      attention,
      family: group.family,
      sourceLabel: familyLabel(group.family),
      shortSourceLabel: shortSourceLabel(group.family),
      layer: familyLayer(group.family),
      layerLabel: layerLabel(group.family),
      vip: group.vip,
      vipDisplay: shortenBalancerLabel(group.vip),
      ...(group.vipIp ? { vipIp: group.vipIp } : {}),
      pool: group.pool,
      poolDisplay: shortenPoolLabel(group.pool),
      ...(group.memberIp ? { memberIp: group.memberIp } : {}),
      ...(group.memberPort !== undefined
        ? { memberPort: group.memberPort }
        : {}),
      memberLabel: group.memberLabel,
      requestCount,
      balancerErrorCount,
      targetErrorCount,
      healthyCount,
      lbFailedCount,
      nlbTlsFailureCount,
      syslogMarkDownCount,
      syslogMarkUpCount,
      snatExhaustionCount,
      wafBlockCount,
      mcdBlockCount,
      balancerErrorPct,
      targetErrorPct,
      targetErrorsCovered,
      schemaQualified,
      ...(p50LatencyMs !== undefined ? { p50LatencyMs } : {}),
      ...(p95LatencyMs !== undefined ? { p95LatencyMs } : {}),
      ...(avgConnectionTimeMs !== undefined ? { avgConnectionTimeMs } : {}),
      bytesIn,
      bytesOut,
      errorReasons,
      tlsAlerts,
      verifyStatuses,
      tlsProtocols: [...tlsProtocols],
      memberStatuses,
      snatPools,
      cdnColos,
      wafActions,
      wafRules,
      mcdActions,
      mcdRules,
      status,
      reasons,
      findings,
      indexName: group.indexName,
      sourcetypes: [...group.sourcetypes],
      ...(timestamps.length ? { firstSeen: Math.min(...timestamps) } : {}),
      ...(timestamps.length ? { lastSeen: Math.max(...timestamps) } : {}),
    });
  }

  rows.sort((a, b) => {
    if (a.attention !== b.attention) return a.attention ? -1 : 1;
    const aHard =
      a.lbFailedCount +
      a.nlbTlsFailureCount +
      a.snatExhaustionCount +
      a.syslogMarkDownCount;
    const bHard =
      b.lbFailedCount +
      b.nlbTlsFailureCount +
      b.snatExhaustionCount +
      b.syslogMarkDownCount;
    if (bHard !== aHard) return bHard - aHard;
    const aErr = a.balancerErrorCount + a.targetErrorCount;
    const bErr = b.balancerErrorCount + b.targetErrorCount;
    if (bErr !== aErr) return bErr - aErr;
    if ((b.p95LatencyMs ?? 0) !== (a.p95LatencyMs ?? 0)) {
      return (b.p95LatencyMs ?? 0) - (a.p95LatencyMs ?? 0);
    }
    if (b.requestCount !== a.requestCount)
      return b.requestCount - a.requestCount;
    return a.id.localeCompare(b.id);
  });

  // 4 single-metric KPI tiles
  const totalRequests = rows.reduce((sum, r) => sum + r.requestCount, 0);
  const totalBalancerErrors = rows.reduce(
    (sum, r) => sum + r.balancerErrorCount,
    0,
  );
  const targetCoveredRows = rows.filter((r) => r.targetErrorsCovered);
  const totalTargetErrors = targetCoveredRows.reduce(
    (sum, r) => sum + r.targetErrorCount,
    0,
  );
  const totalHealthy = rows.reduce((sum, r) => sum + r.healthyCount, 0);
  const hasTargetTelemetry = targetCoveredRows.length > 0;
  const allRowsNotCovered = rows.every((r) => r.status === "not_covered");

  const allLatencies = events
    .map((e) => e.event.latencyMs)
    .filter((v): v is number => v !== undefined);
  const overallP95Raw = percentile(allLatencies, 95);
  const overallP95Ms =
    overallP95Raw !== undefined ? roundMs(overallP95Raw) : undefined;

  const reqSpark = buildSparklineBuckets(
    events.map((e) => ({ timestamp: e.event.timestamp, value: 1 })),
    earliest,
    latest,
  );
  const balSpark = buildSparklineBuckets(
    events.map((e) => ({
      timestamp: e.event.timestamp,
      value: e.event.errorSide === "balancer" ? 1 : 0,
    })),
    earliest,
    latest,
  );
  const tgtSpark = buildSparklineBuckets(
    events
      .filter(
        (e) =>
          e.event.family !== "aws_nlb" &&
          e.event.hasHealthTelemetry !== false &&
          !e.event.isSnatOrHaOnly,
      )
      .map((e) => ({
        timestamp: e.event.timestamp,
        value: e.event.errorSide === "target" ? 1 : 0,
      })),
    earliest,
    latest,
  );
  const latencySpark = buildSparklineBuckets(
    events
      .filter((e) => e.event.latencyMs !== undefined)
      .map((e) => ({
        timestamp: e.event.timestamp,
        value: e.event.latencyMs ?? 0,
      })),
    earliest,
    latest,
  );

  const latencyStatus: ProtocolStatus =
    overallP95Ms !== undefined
      ? overallP95Ms >= thresholds.latencyWarnMs
        ? "attention"
        : "ok"
      : anyPartial || capped
        ? "unknown"
        : "not_covered";

  const latencyValue =
    overallP95Ms !== undefined
      ? formatDurationMs(overallP95Ms)
      : anyPartial || capped
        ? "Unknown"
        : "Not covered";

  const kpis: ProtocolKpi[] = [
    {
      id: "requests",
      label: "Requests",
      value: formatCount(totalRequests),
      unit: totalRequests === 1 ? "req" : "reqs",
      status: totalRequests > 0 ? "ok" : "none_observed",
      ...(reqSpark.length ? { sparkline: reqSpark } : {}),
    },
    {
      id: "balancer-errors",
      label: "Balancer Errors",
      value: formatCount(totalBalancerErrors),
      unit: totalBalancerErrors === 1 ? "balancer err" : "balancer errs",
      status: totalBalancerErrors > 0 ? "attention" : "ok",
      ...(balSpark.length ? { sparkline: balSpark } : {}),
    },
    {
      id: "target-errors",
      label: "Target Errors",
      value: hasTargetTelemetry
        ? formatCount(totalTargetErrors)
        : "Not covered",
      ...(hasTargetTelemetry
        ? { unit: totalTargetErrors === 1 ? "target err" : "target errs" }
        : {}),
      status: !hasTargetTelemetry
        ? "not_covered"
        : totalTargetErrors > 0
          ? "attention"
          : "ok",
      ...(hasTargetTelemetry && tgtSpark.length ? { sparkline: tgtSpark } : {}),
    },
    {
      id: "latency-p95",
      label: "Latency p95",
      value: latencyValue,
      status: latencyStatus,
      ...(latencySpark.length ? { sparkline: latencySpark } : {}),
    },
  ];

  // DistributionBar: Balancer Errors vs Target Errors vs Healthy
  const maxSplit = Math.max(totalRequests, 1);
  const distribution: ProtocolDistributionMetric[] = [
    {
      id: "balancer-errors",
      label: "Balancer Errors",
      p50: totalBalancerErrors,
      p95: totalBalancerErrors,
      max: maxSplit,
      unit: "reqs",
      status: totalBalancerErrors > 0 ? "attention" : "ok",
    },
    {
      id: "target-errors",
      label: "Target Errors",
      p50: totalTargetErrors,
      p95: totalTargetErrors,
      max: maxSplit,
      unit: "reqs",
      status: !hasTargetTelemetry
        ? "not_covered"
        : totalTargetErrors > 0
          ? "attention"
          : "ok",
    },
    {
      id: "healthy",
      label: "Healthy",
      p50: totalHealthy,
      p95: totalHealthy,
      max: maxSplit,
      unit: "reqs",
      status: allRowsNotCovered ? "not_covered" : "ok",
    },
  ];

  // HeatMatrix: VIP / Balancer × Pool Member
  interface MatrixBucket {
    vipCol: string;
    memberCol: string;
    rows: LbHealthPoolMemberRow[];
    requests: number;
    balancerErrors: number;
    targetErrors: number;
    lbFailed: number;
    nlbTlsFailures: number;
    snatExhaustions: number;
    syslogMarkDowns: number;
    wafBlocks: number;
    mcdBlocks: number;
    maxP95LatencyMs: number;
  }

  const matrixBuckets = new Map<string, MatrixBucket>();
  const flaggedVips = new Set<string>();
  const flaggedMembers = new Set<string>();

  for (const row of rows) {
    const vipLabel = shortenDeviceLabel(row.vipDisplay);
    const memberCol = row.memberIp
      ? row.memberLabel
      : `${row.poolDisplay} · ${row.memberLabel}`;
    const key = `${vipLabel}\0${memberCol}`;
    const bucket = matrixBuckets.get(key) ?? {
      vipCol: vipLabel,
      memberCol,
      rows: [],
      requests: 0,
      balancerErrors: 0,
      targetErrors: 0,
      lbFailed: 0,
      nlbTlsFailures: 0,
      snatExhaustions: 0,
      syslogMarkDowns: 0,
      wafBlocks: 0,
      mcdBlocks: 0,
      maxP95LatencyMs: 0,
    };
    bucket.rows.push(row);
    bucket.requests += row.requestCount;
    bucket.balancerErrors += row.balancerErrorCount;
    bucket.targetErrors += row.targetErrorCount;
    bucket.lbFailed += row.lbFailedCount;
    bucket.nlbTlsFailures += row.nlbTlsFailureCount;
    bucket.snatExhaustions += row.snatExhaustionCount;
    bucket.syslogMarkDowns += row.syslogMarkDownCount;
    bucket.wafBlocks += row.wafBlockCount;
    bucket.mcdBlocks += row.mcdBlockCount;
    bucket.maxP95LatencyMs = Math.max(
      bucket.maxP95LatencyMs,
      row.p95LatencyMs ?? 0,
    );
    matrixBuckets.set(key, bucket);
    if (row.attention) {
      flaggedVips.add(vipLabel);
      flaggedMembers.add(memberCol);
    }
  }

  const matrixCells: ProtocolMatrixCell[] = [];
  for (const bucket of matrixBuckets.values()) {
    const anyAttention = bucket.rows.some((r) => r.attention);
    const allBucketNotCovered = bucket.rows.every(
      (r) => r.status === "not_covered",
    );
    const status: ProtocolStatus = anyAttention
      ? "attention"
      : allBucketNotCovered
        ? "not_covered"
        : "ok";
    let value = `${formatCount(bucket.requests)} ${bucket.requests === 1 ? "req" : "reqs"}`;
    if (bucket.lbFailed > 0 && bucket.targetErrors > 0) {
      value = `LB_FAILED (${bucket.lbFailed}) · Target (${bucket.targetErrors})`;
    } else if (bucket.lbFailed > 0) {
      value = `LB_FAILED (${bucket.lbFailed})`;
    } else if (bucket.snatExhaustions > 0) {
      value = `SNAT exhaust (${bucket.snatExhaustions})`;
    } else if (bucket.syslogMarkDowns > 0) {
      value = `Member DOWN (${bucket.syslogMarkDowns})`;
    } else if (bucket.nlbTlsFailures > 0) {
      value = `TLS fail (${bucket.nlbTlsFailures})`;
    } else if (bucket.mcdBlocks > 0) {
      value = `MCD block (${bucket.mcdBlocks})`;
    } else if (bucket.wafBlocks > 0) {
      value = `Edge WAF (${bucket.wafBlocks})`;
    } else if (bucket.balancerErrors > 0 && bucket.targetErrors > 0) {
      value = `Bal ${bucket.balancerErrors} · Target ${bucket.targetErrors}`;
    } else if (bucket.balancerErrors > 0) {
      value = `Bal err (${bucket.balancerErrors})`;
    } else if (bucket.targetErrors > 0) {
      value = `Target 5xx (${bucket.targetErrors})`;
    } else if (
      anyAttention &&
      bucket.maxP95LatencyMs >= thresholds.latencyWarnMs
    ) {
      value = `p95 ${formatDurationMs(bucket.maxP95LatencyMs)}`;
    }

    const sortedRows = [...bucket.rows].sort((a, b) =>
      a.attention === b.attention ? 0 : a.attention ? -1 : 1,
    );
    const topDetails = sortedRows
      .flatMap((r) => r.reasons)
      .filter(Boolean)
      .slice(0, 3);

    matrixCells.push({
      row: bucket.vipCol,
      col: bucket.memberCol,
      status,
      value,
      count: bucket.requests,
      detail: topDetails.length
        ? topDetails.join("; ")
        : `${bucket.requests} requests, 0 balancer/target errors`,
      itemId: sortedRows[0]?.id,
    });
  }

  const matrixRows = [...new Set(matrixCells.map((c) => c.row))].sort(
    (a, b) => {
      const aFlag = flaggedVips.has(a);
      const bFlag = flaggedVips.has(b);
      if (aFlag !== bFlag) return aFlag ? -1 : 1;
      return a.localeCompare(b);
    },
  );
  const matrixCols = [...new Set(matrixCells.map((c) => c.col))].sort(
    (a, b) => {
      const aFlag = flaggedMembers.has(a);
      const bFlag = flaggedMembers.has(b);
      if (aFlag !== bFlag) return aFlag ? -1 : 1;
      return a.localeCompare(b);
    },
  );

  // SwimlaneTimeline of failures and F5 syslog state transitions
  const timelineEntries: {
    event: ProtocolTimelineEvent;
    rowId: string;
  }[] = [];

  for (let i = 0; i < events.length; i += 1) {
    const ev = events[i].event;
    if (
      ev.timestamp === undefined ||
      (ev.errorSide === "none" && !ev.syslogEventKind)
    ) {
      continue;
    }
    const { memberKey } = resolveMemberIdentity(ev);
    const rowId = makeLbHealthRowId(ev.family, ev.vip, ev.pool, memberKey);
    const lane = `${shortenDeviceLabel(shortenBalancerLabel(ev.vip))} · ${shortenPoolLabel(ev.pool)}`;
    const memberSuffix = ev.memberIp
      ? ` on ${ev.memberIp}${ev.memberPort !== undefined ? `:${ev.memberPort}` : ""}`
      : ev.memberName
        ? ` on ${ev.memberName}${ev.memberPort !== undefined ? `:${ev.memberPort}` : ""}`
        : ev.snatPool
          ? ` (${ev.snatPool})`
          : "";
    const label = `${ev.failureCategory ?? "Load balancer event"}${memberSuffix}`;
    const isOkTransition =
      ev.syslogEventKind === "member_up" || ev.syslogEventKind === "pool_up";

    timelineEntries.push({
      event: {
        id: `lb_${i}_${ev.timestamp}`,
        lane,
        timestamp: ev.timestamp,
        kind: isOkTransition ? "ok" : "attention",
        label,
        detail: `${ev.vip} · ${ev.pool} — ${label}`,
      },
      rowId,
    });
  }

  timelineEntries.sort((a, b) => a.event.timestamp - b.event.timestamp);
  const boundedTimeline = timelineEntries.slice(0, 128);
  const timelineEvents = boundedTimeline.map((e) => e.event);
  const timelineRowByEventId: Record<string, string> = {};
  for (const item of boundedTimeline) {
    timelineRowByEventId[item.event.id] = item.rowId;
  }

  // Single-sentence plain-language verdict above the fold
  const flaggedRows = rows.filter((r) => r.attention);
  const totalLbFailed = rows.reduce((sum, r) => sum + r.lbFailedCount, 0);
  const totalNlbTlsFailures = rows.reduce(
    (sum, r) => sum + r.nlbTlsFailureCount,
    0,
  );
  const totalSnatExhaustions = rows.reduce(
    (sum, r) => sum + r.snatExhaustionCount,
    0,
  );
  const totalSyslogMarkDown = rows.reduce(
    (sum, r) => sum + r.syslogMarkDownCount,
    0,
  );
  const totalWafBlocks = rows.reduce((sum, r) => sum + r.wafBlockCount, 0);
  const totalMcdBlocks = rows.reduce((sum, r) => sum + r.mcdBlockCount, 0);

  let verdict: string;
  let verdictStatus: ProtocolStatus;

  if (rows.length === 0) {
    verdict = "No load-balancer observations were returned for this window.";
    verdictStatus = "none_observed";
  } else if (flaggedRows.length > 0) {
    const highlights: string[] = [];
    if (totalLbFailed > 0) {
      highlights.push(`${totalLbFailed} F5 LB_FAILED`);
    }
    if (totalSnatExhaustions > 0) {
      highlights.push(`${totalSnatExhaustions} F5 SNAT exhaustion`);
    }
    if (totalSyslogMarkDown > 0) {
      highlights.push(`${totalSyslogMarkDown} F5 member DOWN`);
    }
    if (totalNlbTlsFailures > 0) {
      highlights.push(`${totalNlbTlsFailures} NLB TLS`);
    }
    if (totalWafBlocks > 0) {
      highlights.push(`${totalWafBlocks} edge WAF`);
    }
    if (totalMcdBlocks > 0) {
      highlights.push(`${totalMcdBlocks} MCD edge`);
    }
    const lead = flaggedRows[0];
    if (!highlights.length && lead.reasons.length) {
      highlights.push(lead.reasons[0]);
    }
    const highlightText = highlights.length
      ? ` (${highlights.join(", ")})`
      : "";
    if (!hasTargetTelemetry) {
      verdict = `${flaggedRows.length} of ${rows.length} ${rows.length === 1 ? "listener needs" : "listeners need"} attention: ${totalBalancerErrors} balancer/TLS ${totalBalancerErrors === 1 ? "failure" : "failures"}${highlightText}.`;
    } else {
      verdict = `${flaggedRows.length} of ${rows.length} ${rows.length === 1 ? "member needs" : "members need"} attention: ${totalBalancerErrors} balancer vs ${totalTargetErrors} target ${totalBalancerErrors + totalTargetErrors === 1 ? "error" : "errors"}${highlightText}.`;
    }
    verdictStatus = "attention";
  } else if (allRowsNotCovered) {
    verdict = `${rows.length} of ${rows.length} ${rows.length === 1 ? "member" : "members"} observed without status telemetry (schema unqualified — health status not covered).`;
    verdictStatus = "not_covered";
  } else if (!hasTargetTelemetry) {
    verdict = `${rows.length} of ${rows.length} ${rows.length === 1 ? "listener" : "listeners"} healthy across ${formatCount(totalRequests)} TLS connections with 0 TLS alerts or verification failures.`;
    verdictStatus = "ok";
  } else {
    verdict = `${rows.length} of ${rows.length} ${rows.length === 1 ? "member" : "members"} healthy across ${formatCount(totalRequests)} requests with 0 balancer or target errors.`;
    verdictStatus = "ok";
  }
  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus =
    anyPartial || unparsedRowCount > 0
      ? "attention"
      : allRowsNotCovered
        ? "not_covered"
        : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel = `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;

  let bannerState: LbHealthInvestigationResult["bannerState"];
  let bannerReason: string | undefined;

  if (anyPartial || unparsedRowCount > 0) {
    bannerState = "partial";
    bannerReason = anyBlocked
      ? `One or more sources denied access (${blockedDetail ?? "access denied"}); results are incomplete.`
      : anyUnavailable
        ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); results are incomplete.`
        : unparsedRowCount > 0 && !capped
          ? `${unparsedRowCount} ${unparsedRowCount === 1 ? "row" : "rows"} returned could not be normalized; results may be incomplete.`
          : "Sample capped at 256 rows — narrow the UTC window or filter.";
  }

  return {
    verdict,
    verdictStatus,
    coverageStatus,
    coverageLabel,
    hasTargetTelemetry,
    kpis,
    distribution,
    rows,
    matrixRows,
    matrixCols,
    matrixCells,
    timelineEvents,
    timelineRowByEventId,
    outcomes,
    capped,
    ...(bannerState ? { bannerState, bannerReason } : {}),
    checkedAt: nowSec,
  };
}

export interface InvestigateLbHealthOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

function targetAllowedFamily(
  target: LbHealthSearchTarget,
): LbHealthFamily | undefined {
  if (target === "f5_ltm") return "f5_ltm";
  if (target === "aws_alb") return "aws_alb";
  if (target === "aws_nlb") return "aws_nlb";
  if (target === "haproxy") return "haproxy";
  if (target === "netscaler") return "netscaler";
  if (target === "f5_syslog") return "f5_syslog";
  if (target === "nginx") return "nginx";
  if (target === "cloudflare") return "cloudflare";
  if (target === "cisco_mcd") return "cisco_mcd";
  return undefined;
}

function resolveLbHealthSearchTargets(
  sourceKind: LbHealthSourceKind,
): LbHealthSearchTarget[] {
  if (sourceKind === "auto") {
    return [
      "f5_ltm",
      "aws_elb",
      "haproxy",
      "netscaler",
      "f5_syslog",
      "nginx",
      "cloudflare",
      "cisco_mcd",
    ];
  }
  if (sourceKind === "f5_icontrol") {
    return [];
  }
  return [sourceKind];
}

/**
 * Executes the on-demand Load Balancer Pool Health investigation across configured
 * `lb_health` profiles (F5 BIG-IP LTM/syslog, AWS ALB/NLB, HAProxy, Citrix NetScaler),
 * verifying the `adm_protocol_profiles` fingerprint before committing results.
 */
export async function investigateLbHealth(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateLbHealthOptions = {},
): Promise<LbHealthInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "lb_health",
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
      hasTargetTelemetry: false,
      kpis: [],
      distribution: [],
      rows: [],
      matrixRows: [],
      matrixCols: [],
      matrixCells: [],
      timelineEvents: [],
      timelineRowByEventId: {},
      outcomes: [],
      capped: false,
      bannerState: "unavailable",
      bannerReason: `No lb_health profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async (): Promise<LbHealthInvestigationResult> => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedLbHealthEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    let unparsedRowCount = 0;
    const chosenThresholds = resolveLbHealthThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const sk = resolveLbHealthThresholds(profile).sourceKind;
      if (sk === "f5_icontrol") {
        outcomes.push({
          source: profile.source,
          profile: profile.id,
          state: "unavailable",
          detail:
            "F5 iControl REST (Splunkbase 2680 v7.0.1) is unqualified: package archive not extracted in research/extracted/ and field schema is not verified.",
        });
        continue;
      }

      const targets = resolveLbHealthSearchTargets(sk);
      // Serial on purpose: optionalJobs admits one search per source, and the
      // queue deadline starts at enqueue, so Promise.all fan-out queues later
      // targets behind earlier ones and triggers false 60s queue timeouts.
      const targetResults: Array<{
        target: LbHealthSearchTarget;
        res: Awaited<ReturnType<typeof runBoundedProtocolSearch>>;
      }> = [];
      for (const target of targets) {
        signal.throwIfAborted();
        const spl = buildLbHealthSearch({
          index: profile.index,
          target,
          filter: request.filter,
          maxRows: MAX_INPUT_ROWS,
        });
        const res = await runBoundedProtocolSearch(client, {
          lens: "lb_health",
          profile,
          spl,
          earliest: profileRequest.earliest,
          latest: profileRequest.latest,
          signal,
          keySuffix: target,
        });
        targetResults.push({ target, res });
      }

      for (const { target, res } of targetResults) {
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        const expectedFamily = targetAllowedFamily(target);
        for (const row of res.rows) {
          const norm = normalizeLbHealthRow(row, expectedFamily);
          if (!norm) {
            unparsedRowCount += 1;
            continue;
          }
          if (expectedFamily && norm.family !== expectedFamily) continue;
          collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    const allIcontrolUnqualified =
      collected.length === 0 &&
      scoped.every(
        (p) => resolveLbHealthThresholds(p).sourceKind === "f5_icontrol",
      );

    if (allIcontrolUnqualified) {
      return {
        verdict:
          "F5 iControl REST (Splunkbase 2680 v7.0.1) is not covered — package archive is not extracted and field schema is unqualified.",
        verdictStatus: "not_covered",
        coverageStatus: "not_covered",
        coverageLabel: "Not covered",
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
        outcomes,
        capped: false,
        bannerState: "unavailable",
        bannerReason:
          "F5 iControl REST (Splunkbase 2680 v7.0.1) is unqualified (Splunk_TA_f5-bigip archive absent under research/extracted/); no iControl fields were invented or queried.",
        checkedAt: Math.floor(Date.now() / 1000),
      };
    }

    return buildLbHealthAnalysis({
      events: collected,
      thresholds: chosenThresholds,
      earliest: request.earliest,
      latest: request.latest,
      outcomes,
      capped,
      unparsedRowCount,
    });
  };

  if (options.skipConfigRecheck || !configuration.fingerprint) {
    return runProfiles();
  }

  const validators: Partial<Record<ProtocolLensId, LensProfileValidator>> = {
    ...options.profileValidators,
    lb_health: validateLbHealthExtra,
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
        hasTargetTelemetry: false,
        kpis: [],
        distribution: [],
        rows: [],
        matrixRows: [],
        matrixCols: [],
        matrixCells: [],
        timelineEvents: [],
        timelineRowByEventId: {},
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
 * Hub "Check all" summary runner for `lb_health`.
 */
export async function summarizeLbHealth(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateLbHealthOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateLbHealth(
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
    lens: "lb_health",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
