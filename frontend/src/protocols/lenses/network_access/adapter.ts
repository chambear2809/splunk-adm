import { literal } from "../../../data/evidence";
import { buildProtocolSearchUrl } from "../../shared/filterSpl";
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
  DEFAULT_NETWORK_ACCESS_THRESHOLDS,
  validateNetworkAccessExtra,
  type NetworkAccessExtraConfig,
  type NetworkAccessSourceKind,
  type ResolvedNetworkAccessThresholds,
} from "./validate";

export {
  DEFAULT_NETWORK_ACCESS_THRESHOLDS,
  validateNetworkAccessExtra,
  type NetworkAccessExtraConfig,
  type NetworkAccessSourceKind,
  type ResolvedNetworkAccessThresholds,
};

export type NetworkAccessConcreteKind = Exclude<
  NetworkAccessSourceKind,
  "auto"
>;

export const SOURCE_KIND_LABELS: Record<NetworkAccessConcreteKind, string> = {
  ise_syslog: "ISE Syslog (SC4S)",
  ise_monitoring: "ISE Monitoring / pxGrid",
};

/**
 * Operational fields projected for Overview & Matrix searches.
 * Strictly excludes `LENS_ROW_EXPANSION_ONLY_FIELDS.network_access`,
 * `calling_station_id`, `src_user`, and all globally forbidden fields.
 */
export const NETWORK_ACCESS_OVERVIEW_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "ise_event",
  "message_code",
  "status",
  "nas_ip",
  "nas_port",
  "nas_port_id",
  "device",
  "switch",
  "interface",
  "vlan",
  "ssid",
  "auth_protocol",
  "failure_reason",
  "policy",
  "dacl",
  "sgt",
  "descr",
] as const;

/**
 * Fields projected ONLY during explicit opt-in single-row drawer expansion.
 * `src_user` is globally forbidden and is NEVER included even here.
 */
export const NETWORK_ACCESS_EXPANSION_FIELDS = [
  "_time",
  "host",
  "sourcetype",
  "nas_ip",
  "nas_port_id",
  "framed_ip",
  "message_code",
  "status",
  "failure_reason",
  "auth_protocol",
  "user_name",
  "user",
  "username",
  "x_user",
  "src_mac",
  "src_ip",
  "calling_station_id",
] as const;

const ISE_AUTH_MESSAGE_CODES = [
  "5200",
  "5231",
  "5232",
  "5233",
  "5236",
  "5400",
  "5405",
  "5411",
  "5417",
  "5434",
  "5435",
  "5440",
  "11213",
  "11504",
  "12508",
  "12514",
  "12516",
  "12552",
  "12561",
] as const;

const ISE_PASSED_CODES = new Set<string>([
  "5200",
  "5231",
  "5232",
  "5233",
  "5236",
]);

const ISE_FAILED_CODES = new Set<string>([
  "5400",
  "5405",
  "5411",
  "5417",
  "5434",
  "5435",
  "5440",
  "11213",
  "11504",
  "11520",
  "12508",
  "12514",
  "12516",
  "12552",
  "12561",
]);

const ISE_CERT_ERROR_CODES = new Set<string>([
  "12508",
  "12514",
  "12515",
  "12516",
  "12517",
  "12520",
]);

const MESSAGE_CODE_DESCRIPTIONS: Record<string, string> = {
  "5200": "Authentication succeeded",
  "5400": "Authentication failed",
  "5405": "RADIUS request dropped",
  "5411": "Supplicant stopped responding",
  "5417": "Dynamic authorization failed",
  "5434": "Endpoint repeated auth failures",
  "5435": "Unknown AAA client / NAS",
  "5440": "Endpoint abandoned EAP session",
  "11213": "RADIUS access request failed",
  "11504": "Prepared EAP-Failure",
  "11520": "Prepared inner EAP-Failure",
  "12508": "EAP-TLS handshake failed",
  "12514": "EAP-TLS unknown CA in client chain",
  "12516": "EAP-TLS expired client certificate",
  "12552": "EAP authentication failed",
  "12561": "EAP-TLS authentication failed",
};

export function resolveNetworkAccessThresholds(
  profile?: BaseProtocolProfile,
): ResolvedNetworkAccessThresholds {
  const extra = profile?.extra as NetworkAccessExtraConfig | undefined;
  const sourceKind: NetworkAccessSourceKind =
    extra?.sourceKind === "ise_syslog" ||
    extra?.sourceKind === "ise_monitoring" ||
    extra?.sourceKind === "auto"
      ? extra.sourceKind
      : DEFAULT_NETWORK_ACCESS_THRESHOLDS.sourceKind;
  const failWarnCount =
    typeof extra?.failWarnCount === "number" &&
    Number.isInteger(extra.failWarnCount) &&
    extra.failWarnCount >= 1 &&
    extra.failWarnCount <= 100_000
      ? extra.failWarnCount
      : DEFAULT_NETWORK_ACCESS_THRESHOLDS.failWarnCount;
  return { sourceKind, failWarnCount };
}

/**
 * Produces a URL-safe row ID matching `^[A-Za-z0-9._:/-]{1,128}$` (and `ITEM_ID`),
 * using `__` as separator and never `->`.
 */
export function makeNetworkAccessRowId(
  nasSwitch: string,
  nasPort: string,
  reasonKey: string,
  sourceKind?: string,
  indexName?: string,
): string {
  const cleanPart = (val: string) =>
    val.replace(/[^A-Za-z0-9._:/-]/g, "_") || "unknown";
  const prefix = [sourceKind, indexName].filter((v): v is string => Boolean(v));
  const parts = [
    ...prefix.map(cleanPart),
    cleanPart(nasSwitch),
    cleanPart(nasPort),
    cleanPart(reasonKey),
  ];
  const sanitized = parts.join("__");
  const base = /^[A-Za-z0-9]/.test(sanitized) ? sanitized : `na_${sanitized}`;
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

function buildEndpointSrcPredicates(
  filter: ProtocolFilter | undefined,
  srcFields: readonly string[],
): string[] {
  if (!filter?.src || !srcFields.length) return [];
  const src = literal(filter.src, 128);
  return [`(${srcFields.map((f) => `${f}="${src}"`).join(" OR ")})`];
}

export type NetworkAccessOutcomeFilter = "all" | "failure" | "non_failure";

const SYSLOG_NAS_FIELDS = [
  "NetworkDeviceName",
  "Device_Name",
  "Device_IP_Address",
  "NAS_IP_Address",
  "nas_ip",
  "switch",
  "device",
  "host",
] as const;

const SYSLOG_PORT_FIELDS = [
  "NAS_Port_Id",
  "src_int",
  "nas_port_id",
  "interface",
  "NAS_Port",
] as const;

const SYSLOG_SRC_FIELDS = [
  "Framed_IP_Address",
  "Remote_Address",
  "framed_ip",
] as const;

const MONITORING_NAS_FIELDS = [
  "network_device_name",
  "networkDeviceName",
  "nas_ip_address",
  "nasIpAddress",
  "ise_host",
  "host",
] as const;

const MONITORING_PORT_FIELDS = [
  "nas_port_id",
  "nasPortId",
  "interface",
] as const;

const MONITORING_SRC_FIELDS = ["framed_ip", "framed_ip_address"] as const;

/**
 * Builds the Overview/Matrix bounded SPL for SC4S / Catalyst TA `cisco:ise:syslog`.
 * Never projects identity fields, `_raw`, `ConfigChangeData`, or `OpenApiResponse`.
 */
export function buildNetworkAccessSyslogSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
  outcomeFilter?: NetworkAccessOutcomeFilter;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const outcomeFilter = options.outcomeFilter ?? "all";
  const codeList = ISE_AUTH_MESSAGE_CODES.map((c) => `"${c}"`).join(", ");
  const passedCodeList = [...ISE_PASSED_CODES].map((c) => `"${c}"`).join(", ");
  const failedCodeList = [...ISE_FAILED_CODES].map((c) => `"${c}"`).join(", ");
  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cisco:ise:syslog"`,
    `(MESSAGE_CODE IN (${codeList}) OR log_type IN ("Passed_Authentications", "Failed_Attempts", "RADIUS-Failed-Attempt"))`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      SYSLOG_NAS_FIELDS,
      SYSLOG_PORT_FIELDS,
    ),
    ...buildEndpointSrcPredicates(options.filter, SYSLOG_SRC_FIELDS),
  ];
  if (outcomeFilter === "failure") {
    predicates.push(
      `(MESSAGE_CODE IN (${failedCodeList}) OR log_type IN ("Failed_Attempts", "RADIUS-Failed-Attempt") OR FailureReason=* OR OpenSSLErrorMessage=* OR AuthenticationStatus="Failed" OR AuthenticationStatus="failed" OR AuthenticationStatus="failure")`,
    );
  } else if (outcomeFilter === "non_failure") {
    predicates.push(
      `NOT (MESSAGE_CODE IN (${failedCodeList}) OR log_type IN ("Failed_Attempts", "RADIUS-Failed-Attempt"))`,
    );
  }
  const preHeadWhere =
    outcomeFilter === "failure"
      ? `| eval _adm_mc=coalesce(message_code, MESSAGE_CODE) ` +
        `| where NOT (_adm_mc IN (${passedCodeList}) OR log_type=="Passed_Authentications" OR lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success") `
      : outcomeFilter === "non_failure"
        ? `| eval _adm_mc=coalesce(message_code, MESSAGE_CODE), _adm_fr=coalesce(failure_reason, FailureReason, reason, OpenSSLErrorMessage) ` +
          `| where NOT (_adm_mc IN (${failedCodeList}) OR log_type IN ("Failed_Attempts", "RADIUS-Failed-Attempt") OR lower(AuthenticationStatus)=="failed" OR lower(AuthenticationStatus)=="failure" OR (isnotnull(_adm_fr) AND NOT (_adm_mc IN (${passedCodeList}) OR log_type=="Passed_Authentications" OR lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success"))) `
        : "";
  const tableClause = buildAllowedFieldsClause(
    "network_access",
    NETWORK_ACCESS_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    preHeadWhere +
    `| head ${headLimit} ` +
    `| eval message_code=coalesce(message_code, MESSAGE_CODE), ` +
    `ise_event=coalesce(ise_event, log_type, MESSAGE_CLASS), ` +
    `nas_ip=coalesce(nas_ip, Device_IP_Address, NAS_IP_Address), ` +
    `switch=coalesce(switch, NetworkDeviceName, Device_Name, Device_IP_Address, host), ` +
    `device=coalesce(device, NetworkDeviceName, Device_Name, Device_IP_Address, host), ` +
    `nas_port_id=coalesce(nas_port_id, NAS_Port_Id, src_int), ` +
    `interface=coalesce(interface, NAS_Port_Id, src_int), ` +
    `nas_port=coalesce(nas_port, NAS_Port), ` +
    `failure_reason=coalesce(failure_reason, FailureReason, reason, OpenSSLErrorMessage), ` +
    `auth_protocol=coalesce(auth_protocol, EapAuthentication, AuthenticationMethod, authentication_method), ` +
    `policy=coalesce(policy, AuthorizationPolicyMatchedRule, SelectedAuthorizationProfiles), ` +
    `vlan=coalesce(vlan, Tunnel_Private_Group_ID), ` +
    `sgt=coalesce(sgt, security_group_tag, CTS_Security_Group), ` +
    `dacl=coalesce(dacl, Airespace_ACL_Name, Filter_Id), ` +
    `ssid=coalesce(ssid, SSID, Called_Station_SSID), ` +
    `status=coalesce(status, case(message_code IN ("5200","5231","5232","5233","5236"), "success", message_code IN ("5400","5405","5411","5417","5434","5435","5440","11213","11504","11520","12508","12514","12516","12552","12561"), "failure", lower(AuthenticationStatus)=="failed" OR lower(AuthenticationStatus)=="failure", "failure", lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success", "success", log_type=="Passed_Authentications", "success", log_type=="Failed_Attempts" OR log_type=="RADIUS-Failed-Attempt", "failure", isnotnull(failure_reason), "failure", true(), null())) ` +
    tableClause
  );
}

/**
 * Builds the Overview/Matrix bounded SPL for optional Catalyst TA
 * `cisco:ise:monitoring` and `cisco:ise:pxgrid` inputs without identity fields.
 * Restricts events to authentication/RADIUS-failure datasets or auth-outcome
 * fields so pxGrid session, profiler, and health payloads do not flood results.
 */
export function buildNetworkAccessMonitoringSearch(options: {
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
  outcomeFilter?: NetworkAccessOutcomeFilter;
}): string {
  const index = literal(options.index, 80);
  const headLimit = Math.max(1, Math.trunc(options.maxRows)) + 1;
  const outcomeFilter = options.outcomeFilter ?? "all";
  const predicates: string[] = [
    `index=${index}`,
    `((sourcetype="cisco:ise:monitoring" (ise_dataset="monitoring_auth_status" OR passed=* OR failed=* OR failure_reason=* OR failureReason=* OR AuthenticationStatus=*)) OR (sourcetype="cisco:ise:pxgrid" (ise_service="com.cisco.ise.radius" OR ise_service="pxgrid_radius_failures" OR passed=* OR failed=* OR failure_reason=* OR failureReason=*)))`,
    ...buildDeviceAndIfacePredicates(
      options.filter,
      MONITORING_NAS_FIELDS,
      MONITORING_PORT_FIELDS,
    ),
    ...buildEndpointSrcPredicates(options.filter, MONITORING_SRC_FIELDS),
  ];
  if (outcomeFilter === "failure") {
    predicates.push(
      `(failed=true OR failed=1 OR failure_reason=* OR failureReason=* OR cause=* OR ise_service="pxgrid_radius_failures" OR AuthenticationStatus="Failed" OR AuthenticationStatus="failed" OR AuthenticationStatus="failure")`,
    );
  }
  const preHeadWhere =
    outcomeFilter === "failure"
      ? `| where (lower(failed)=="true" OR failed==1 OR lower(AuthenticationStatus)=="failed" OR lower(AuthenticationStatus)=="failure" OR (NOT (lower(passed)=="true" OR passed==1 OR lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success") AND (isnotnull(failure_reason) OR isnotnull(failureReason) OR isnotnull(cause) OR ise_service=="pxgrid_radius_failures"))) `
      : outcomeFilter === "non_failure"
        ? `| where NOT (lower(failed)=="true" OR failed==1 OR lower(AuthenticationStatus)=="failed" OR lower(AuthenticationStatus)=="failure" OR (NOT (lower(passed)=="true" OR passed==1 OR lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success") AND (isnotnull(failure_reason) OR isnotnull(failureReason) OR isnotnull(cause) OR ise_service=="pxgrid_radius_failures"))) `
        : "";
  const tableClause = buildAllowedFieldsClause(
    "network_access",
    NETWORK_ACCESS_OVERVIEW_FIELDS,
  );
  return (
    `search ${predicates.join(" ")} ` +
    preHeadWhere +
    `| head ${headLimit} ` +
    `| eval ise_event=coalesce(ise_event, ise_dataset, ise_service), ` +
    `nas_ip=coalesce(nas_ip, nas_ip_address, nasIpAddress), ` +
    `nas_port_id=coalesce(nas_port_id, nasPortId), ` +
    `interface=coalesce(interface, nas_port_id, nasPortId), ` +
    `switch=coalesce(switch, network_device_name, networkDeviceName, nas_ip_address, nasIpAddress, ise_host, host), ` +
    `device=coalesce(device, switch, nas_ip, host), ` +
    `auth_protocol=coalesce(auth_protocol, authentication_method, authProtocol), ` +
    `failure_reason=coalesce(failure_reason, failureReason, cause), ` +
    `message_code=coalesce(message_code, code), ` +
    `policy=coalesce(policy, selected_azn_profiles), ` +
    `status=coalesce(status, if(lower(failed)=="true" OR failed==1 OR lower(AuthenticationStatus)=="failed" OR lower(AuthenticationStatus)=="failure", "failure", if(lower(passed)=="true" OR passed==1 OR lower(AuthenticationStatus)=="passed" OR lower(AuthenticationStatus)=="success", "success", if(isnotnull(failure_reason) OR ise_event=="pxgrid_radius_failures", "failure", null())))) ` +
    tableClause
  );
}

const UNSAFE_REASON_TEXT_RE = /["';|$`\\*?=<>\r\n]/;

function extractSafeReasonTokens(rawReason: string | undefined): string[] {
  const trimmed = rawReason?.trim();
  if (!trimmed || trimmed === "Passed" || trimmed === "Unknown") return [];
  if (UNSAFE_REASON_TEXT_RE.test(trimmed)) {
    throw new Error("Invalid network_access failureReason filter.");
  }
  if (trimmed.endsWith("...")) return [];
  const matches = trimmed.match(/[A-Za-z0-9][A-Za-z0-9._:/@-]{0,63}/g) ?? [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const token of matches) {
    const safe = literal(token, 64);
    if (!seen.has(safe)) {
      seen.add(safe);
      out.push(safe);
      if (out.length >= 4) break;
    }
  }
  return out;
}

/**
 * Builds an explicit single-row opt-in drawer expansion SPL query that projects
 * ISE identity fields (`user_name`, `src_mac`, `src_ip`, `calling_station_id`, etc.)
 * using `includeRowExpansion: true`. NEVER includes `src_user`.
 * Scoped to the selected row's NAS/port, active filters, outcome status, message code(s), and/or failure reason.
 */
export function buildNetworkAccessRowExpansionSearch(options: {
  index: string;
  sourceKind: NetworkAccessConcreteKind;
  nasSwitch: string;
  nasIp?: string;
  nasPort?: string;
  messageCodes?: readonly string[];
  outcomeStatus?: "success" | "failure";
  failureReason?: string;
  filter?: ProtocolFilter;
  includeRowExpansion: true;
  maxRows?: number;
}): string {
  if (options.includeRowExpansion !== true) {
    throw new Error(
      "network_access identity fields require explicit single-row expansion opt-in.",
    );
  }
  const index = literal(options.index, 80);
  const headLimit =
    Math.min(16, Math.max(1, Math.trunc(options.maxRows ?? 16))) + 1;
  const tableClause = buildAllowedFieldsClause(
    "network_access",
    NETWORK_ACCESS_EXPANSION_FIELDS,
    { includeRowExpansion: true },
  );

  const nasTargets = [
    ...new Set(
      [options.nasIp, options.nasSwitch].filter((v): v is string =>
        Boolean(v && v !== "unknown-nas"),
      ),
    ),
  ];
  const codes = (options.messageCodes ?? []).filter(Boolean);
  const reasonTokens = extractSafeReasonTokens(options.failureReason);
  const outcomeStatus = options.outcomeStatus;

  if (nasTargets.length === 0) {
    throw new Error(
      "network_access row expansion requires a concrete NAS switch or IP.",
    );
  }

  const codeList = ISE_AUTH_MESSAGE_CODES.map((c) => `"${c}"`).join(", ");
  const passedCodeList = [...ISE_PASSED_CODES].map((c) => `"${c}"`).join(", ");
  const failedCodeList = [...ISE_FAILED_CODES].map((c) => `"${c}"`).join(", ");

  if (options.sourceKind === "ise_monitoring") {
    const predicates: string[] = [
      `index=${index}`,
      `((sourcetype="cisco:ise:monitoring" (ise_dataset="monitoring_auth_status" OR passed=* OR failed=* OR failure_reason=* OR failureReason=* OR AuthenticationStatus=*)) OR (sourcetype="cisco:ise:pxgrid" (ise_service="com.cisco.ise.radius" OR ise_service="pxgrid_radius_failures" OR passed=* OR failed=* OR failure_reason=* OR failureReason=*)))`,
    ];
    if (nasTargets.length) {
      const nasExprs = nasTargets.flatMap((v) => {
        const safe = literal(v, 128);
        return [
          `nas_ip_address="${safe}"`,
          `nasIpAddress="${safe}"`,
          `network_device_name="${safe}"`,
          `networkDeviceName="${safe}"`,
          `host="${safe}"`,
        ];
      });
      predicates.push(`(${nasExprs.join(" OR ")})`);
    }
    if (options.nasPort && options.nasPort !== "any-port") {
      const safePort = literal(options.nasPort, 128);
      predicates.push(`(nas_port_id="${safePort}" OR nasPortId="${safePort}")`);
    }
    predicates.push(
      ...buildDeviceAndIfacePredicates(
        options.filter,
        MONITORING_NAS_FIELDS,
        MONITORING_PORT_FIELDS,
      ),
      ...buildEndpointSrcPredicates(options.filter, MONITORING_SRC_FIELDS),
    );
    if (outcomeStatus === "failure") {
      predicates.push(
        `(failed="true" OR failed=1 OR status="failure" OR status="failed" OR failure_reason=* OR failureReason=* OR cause=* OR code IN (${failedCodeList}) OR message_code IN (${failedCodeList}))`,
      );
    } else if (outcomeStatus === "success") {
      predicates.push(
        `(passed="true" OR passed=1 OR status="success" OR status="passed" OR code IN (${passedCodeList}) OR message_code IN (${passedCodeList}))`,
      );
    }
    if (codes.length) {
      const quotedCodes = codes.map((c) => `"${literal(c, 16)}"`).join(", ");
      predicates.push(
        `(code IN (${quotedCodes}) OR message_code IN (${quotedCodes}))`,
      );
    }
    if (reasonTokens.length) {
      for (const tok of reasonTokens) {
        predicates.push(
          `(failure_reason="*${tok}*" OR failureReason="*${tok}*" OR cause="*${tok}*")`,
        );
      }
    }
    return (
      `search ${predicates.join(" ")} ` +
      `| head ${headLimit} ` +
      `| eval nas_ip=coalesce(nas_ip, nas_ip_address, nasIpAddress), ` +
      `nas_port_id=coalesce(nas_port_id, nasPortId), ` +
      `framed_ip=coalesce(framed_ip, framed_ip_address), ` +
      `message_code=coalesce(message_code, code), ` +
      `failure_reason=coalesce(failure_reason, failureReason, cause), ` +
      `auth_protocol=coalesce(auth_protocol, authentication_method, authProtocol), ` +
      `user_name=coalesce(user_name, username), ` +
      `status=coalesce(status, if(lower(passed)=="true" OR passed==1, "success", if(lower(failed)=="true" OR failed==1 OR isnotnull(failure_reason), "failure", null()))) ` +
      tableClause
    );
  }

  const predicates: string[] = [
    `index=${index}`,
    `sourcetype="cisco:ise:syslog"`,
    `(MESSAGE_CODE IN (${codeList}) OR log_type IN ("Passed_Authentications", "Failed_Attempts", "RADIUS-Failed-Attempt"))`,
  ];
  if (nasTargets.length) {
    const nasExprs = nasTargets.flatMap((v) => {
      const safe = literal(v, 128);
      return [
        `Device_IP_Address="${safe}"`,
        `NAS_IP_Address="${safe}"`,
        `NetworkDeviceName="${safe}"`,
        `Device_Name="${safe}"`,
        `host="${safe}"`,
      ];
    });
    predicates.push(`(${nasExprs.join(" OR ")})`);
  }
  if (options.nasPort && options.nasPort !== "any-port") {
    const safePort = literal(options.nasPort, 128);
    predicates.push(
      `(NAS_Port_Id="${safePort}" OR src_int="${safePort}" OR NAS_Port="${safePort}")`,
    );
  }
  predicates.push(
    ...buildDeviceAndIfacePredicates(
      options.filter,
      SYSLOG_NAS_FIELDS,
      SYSLOG_PORT_FIELDS,
    ),
    ...buildEndpointSrcPredicates(options.filter, SYSLOG_SRC_FIELDS),
  );
  if (outcomeStatus === "failure") {
    predicates.push(
      `(status="failure" OR status="failed" OR AuthenticationStatus="Failed" OR AuthenticationStatus="Failure" OR log_type="Failed_Attempts" OR log_type="RADIUS-Failed-Attempt" OR FailureReason=* OR failure_reason=* OR reason=* OR OpenSSLErrorMessage=* OR MESSAGE_CODE IN (${failedCodeList}) OR message_code IN (${failedCodeList}))`,
    );
  } else if (outcomeStatus === "success") {
    predicates.push(
      `(status="success" OR status="passed" OR AuthenticationStatus="Passed" OR AuthenticationStatus="Success" OR log_type="Passed_Authentications" OR MESSAGE_CODE IN (${passedCodeList}) OR message_code IN (${passedCodeList}))`,
    );
  }
  if (codes.length) {
    const quotedCodes = codes.map((c) => `"${literal(c, 16)}"`).join(", ");
    predicates.push(
      `(MESSAGE_CODE IN (${quotedCodes}) OR message_code IN (${quotedCodes}))`,
    );
  }
  if (reasonTokens.length) {
    for (const tok of reasonTokens) {
      predicates.push(
        `(FailureReason="*${tok}*" OR failure_reason="*${tok}*" OR reason="*${tok}*" OR OpenSSLErrorMessage="*${tok}*")`,
      );
    }
  }
  return (
    `search ${predicates.join(" ")} ` +
    `| head ${headLimit} ` +
    `| eval nas_ip=coalesce(nas_ip, Device_IP_Address, NAS_IP_Address), ` +
    `nas_port_id=coalesce(nas_port_id, NAS_Port_Id, src_int), ` +
    `framed_ip=coalesce(framed_ip, Framed_IP_Address), ` +
    `message_code=coalesce(message_code, MESSAGE_CODE), ` +
    `failure_reason=coalesce(failure_reason, FailureReason, reason, OpenSSLErrorMessage), ` +
    `auth_protocol=coalesce(auth_protocol, EapAuthentication, AuthenticationMethod), ` +
    `user_name=coalesce(user_name, OriginalUserName, UserName, 'User-Name', User_Name, x_user, PortalUser, User), ` +
    `src_mac=coalesce(src_mac, MacAddress), ` +
    `src_ip=coalesce(src_ip, Framed_IP_Address, Remote_Address), ` +
    `calling_station_id=coalesce(calling_station_id, 'Calling-Station-ID'), ` +
    `status=coalesce(status, case(message_code IN (${passedCodeList}), "success", isnotnull(failure_reason), "failure", true(), null())) ` +
    tableClause
  );
}

/**
 * Builds a `literal()`-quoted `/app/splunk_adm/search?...` deep link for raw events,
 * aligned with the summary predicate fields (`Device_Name`, `NAS_IP_Address`, `src_int`, etc.),
 * auth message-code/dataset predicates, and outcome scope.
 */
export function buildNetworkAccessRawEventsUrl(options: {
  index: string;
  sourceKind: NetworkAccessConcreteKind;
  sourcetypes: readonly string[];
  nasSwitch: string;
  nasIp?: string;
  nasPort?: string;
  messageCodes?: readonly string[];
  outcomeStatus?: "success" | "failure";
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
}): string {
  const index = literal(options.index, 80);
  const sts = options.sourcetypes.filter(Boolean);
  const codeList = ISE_AUTH_MESSAGE_CODES.map((c) => `"${c}"`).join(", ");
  const passedCodeList = [...ISE_PASSED_CODES].map((c) => `"${c}"`).join(", ");
  const failedCodeList = [...ISE_FAILED_CODES].map((c) => `"${c}"`).join(", ");

  const monitoringClause =
    '(sourcetype="cisco:ise:monitoring" (ise_dataset="monitoring_auth_status" OR passed=* OR failed=* OR failure_reason=* OR failureReason=* OR AuthenticationStatus=*))';
  const pxgridClause =
    '(sourcetype="cisco:ise:pxgrid" (ise_service="com.cisco.ise.radius" OR ise_service="pxgrid_radius_failures" OR passed=* OR failed=* OR failure_reason=* OR failureReason=*))';

  let stClause: string;
  if (options.sourceKind === "ise_monitoring") {
    if (sts.length) {
      const clauses = sts.map((s) =>
        s === "cisco:ise:monitoring"
          ? monitoringClause
          : s === "cisco:ise:pxgrid"
            ? pxgridClause
            : `sourcetype="${literal(s, 80)}"`,
      );
      stClause = clauses.length > 1 ? `(${clauses.join(" OR ")})` : clauses[0];
    } else {
      stClause = `(${monitoringClause} OR ${pxgridClause})`;
    }
  } else {
    stClause = sts.length
      ? `(${sts.map((s) => `sourcetype="${literal(s, 80)}"`).join(" OR ")})`
      : `sourcetype="cisco:ise:syslog"`;
  }

  const nasFields =
    options.sourceKind === "ise_monitoring"
      ? MONITORING_NAS_FIELDS
      : SYSLOG_NAS_FIELDS;
  const portFields =
    options.sourceKind === "ise_monitoring"
      ? MONITORING_PORT_FIELDS
      : SYSLOG_PORT_FIELDS;
  const srcFields =
    options.sourceKind === "ise_monitoring"
      ? MONITORING_SRC_FIELDS
      : SYSLOG_SRC_FIELDS;

  const predicates: string[] = [`index=${index}`, stClause];
  if (options.sourceKind === "ise_syslog") {
    predicates.push(
      `(MESSAGE_CODE IN (${codeList}) OR log_type IN ("Passed_Authentications", "Failed_Attempts", "RADIUS-Failed-Attempt"))`,
    );
  }
  const nasTargets = [
    ...new Set(
      [options.nasIp, options.nasSwitch].filter((v): v is string =>
        Boolean(v && v !== "unknown-nas"),
      ),
    ),
  ];
  if (nasTargets.length) {
    predicates.push(
      `(${nasTargets
        .flatMap((v) => {
          const s = literal(v, 128);
          return nasFields.map((f) => `${f}="${s}"`);
        })
        .join(" OR ")})`,
    );
  }
  if (options.nasPort && options.nasPort !== "any-port") {
    const portLit = literal(options.nasPort, 128);
    predicates.push(
      `(${portFields.map((f) => `${f}="${portLit}"`).join(" OR ")})`,
    );
  }
  predicates.push(
    ...buildDeviceAndIfacePredicates(options.filter, nasFields, portFields),
    ...buildEndpointSrcPredicates(options.filter, srcFields),
  );
  if (options.outcomeStatus === "failure") {
    if (options.sourceKind === "ise_monitoring") {
      predicates.push(
        `(failed="true" OR failed=true OR failed=1 OR status="failure" OR status="failed" OR AuthenticationStatus="Failed" OR AuthenticationStatus="failed" OR AuthenticationStatus="failure" OR failure_reason=* OR failureReason=* OR cause=* OR code IN (${failedCodeList}) OR message_code IN (${failedCodeList}) OR ise_service="pxgrid_radius_failures")`,
      );
    } else {
      predicates.push(
        `(status="failure" OR status="failed" OR AuthenticationStatus="Failed" OR AuthenticationStatus="Failure" OR log_type="Failed_Attempts" OR log_type="RADIUS-Failed-Attempt" OR FailureReason=* OR failure_reason=* OR reason=* OR OpenSSLErrorMessage=* OR MESSAGE_CODE IN (${failedCodeList}) OR message_code IN (${failedCodeList}))`,
        `NOT (MESSAGE_CODE IN (${passedCodeList}) OR message_code IN (${passedCodeList}) OR log_type="Passed_Authentications" OR AuthenticationStatus="Passed" OR AuthenticationStatus="passed" OR AuthenticationStatus="Success" OR AuthenticationStatus="success")`,
      );
    }
  } else if (options.outcomeStatus === "success") {
    if (options.sourceKind === "ise_monitoring") {
      predicates.push(
        `(passed="true" OR passed=true OR passed=1 OR status="success" OR status="passed" OR AuthenticationStatus="Passed" OR AuthenticationStatus="passed" OR AuthenticationStatus="Success" OR AuthenticationStatus="success" OR code IN (${passedCodeList}) OR message_code IN (${passedCodeList}))`,
      );
    } else {
      predicates.push(
        `(status="success" OR status="passed" OR AuthenticationStatus="Passed" OR AuthenticationStatus="Success" OR log_type="Passed_Authentications" OR MESSAGE_CODE IN (${passedCodeList}) OR message_code IN (${passedCodeList}))`,
        `NOT (MESSAGE_CODE IN (${failedCodeList}) OR message_code IN (${failedCodeList}) OR log_type IN ("Failed_Attempts", "RADIUS-Failed-Attempt"))`,
      );
    }
  }
  const codes = (options.messageCodes ?? []).filter(Boolean);
  if (codes.length) {
    const quotedCodes = codes.map((c) => `"${literal(c, 16)}"`).join(", ");
    predicates.push(
      options.sourceKind === "ise_monitoring"
        ? `(code IN (${quotedCodes}) OR message_code IN (${quotedCodes}))`
        : `(MESSAGE_CODE IN (${quotedCodes}) OR message_code IN (${quotedCodes}))`,
    );
  }

  const q = `search ${predicates.join(" ")}`;
  const params = new URLSearchParams({
    q,
    earliest: String(Math.trunc(options.earliest)),
    latest: String(Math.trunc(options.latest)),
  });
  return buildProtocolSearchUrl(params);
}

export type AuthFamily = "dot1x" | "mab" | "other";

export interface NormalizedNetworkAccessEvent {
  sourceKind: NetworkAccessConcreteKind;
  sourceLabel: string;
  sourcetype: string;
  timestamp: number;
  nasSwitch: string;
  nasIp?: string;
  nasPort: string;
  authFamily: AuthFamily;
  authProtocol: string;
  messageCode?: string;
  iseEvent?: string;
  status: "success" | "failure" | "unknown";
  failureReason?: string;
  rawFailureReason?: string;
  reasonKey: string;
  isCertError: boolean;
  policy?: string;
  vlan?: string;
  dacl?: string;
  sgt?: string;
  ssid?: string;
  nativeDetails: string[];
}

export interface NetworkAccessRow {
  /** URL-safe ID matching `^[A-Za-z0-9._:/-]{1,128}$` using `__` (never `->`). */
  id: string;
  attention: boolean;
  sourceKind: NetworkAccessConcreteKind;
  sourceLabel: string;
  nasSwitch: string;
  nasIp?: string;
  nasPort: string;
  authSummary: string;
  policySummary?: string;
  reason: string;
  reasonKey: string;
  rawFailureReasons?: string[];
  isCertError: boolean;
  messageCodes: string[];
  failureCount: number;
  passedCount: number;
  eventCount: number;
  sourcetypes: string[];
  nativeDetails: string[];
  status: ProtocolStatus;
  reasons: string[];
  indexName: string;
  firstSeen?: number;
  lastSeen?: number;
}

export interface NetworkAccessIdentityEntry {
  userName?: string;
  srcMac?: string;
  srcIp?: string;
  callingStationId?: string;
  framedIp?: string;
  authProtocol?: string;
  status?: string;
}

export interface NetworkAccessRowExpansionResult {
  rowId: string;
  entries: NetworkAccessIdentityEntry[];
  capped: boolean;
  outcome: ProtocolSourceOutcome;
}

export interface NetworkAccessInvestigationResult {
  verdict: string;
  verdictStatus: ProtocolStatus;
  coverageStatus: ProtocolStatus;
  coverageLabel: string;
  kpis: ProtocolKpi[];
  rows: NetworkAccessRow[];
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

function detectSourceKind(
  row: ProtocolRow,
  hint?: NetworkAccessConcreteKind,
): NetworkAccessConcreteKind {
  const st = asString(row.sourcetype).toLowerCase();
  if (st === "cisco:ise:monitoring" || st === "cisco:ise:pxgrid") {
    return "ise_monitoring";
  }
  if (st === "cisco:ise:syslog") return "ise_syslog";
  if (hint) return hint;
  if (
    row.ise_dataset !== undefined ||
    row.nas_ip_address !== undefined ||
    row.nasIpAddress !== undefined
  ) {
    return "ise_monitoring";
  }
  return "ise_syslog";
}

function classifyAuthProtocol(
  rawMethod: string,
  rawEap: string,
  messageCode: string,
): { authFamily: AuthFamily; authProtocol: string } {
  const combined = `${rawEap} ${rawMethod}`.trim();
  const lower = combined.toLowerCase();
  if (/\bmab\b|mac.?auth|lookup/i.test(lower)) {
    return { authFamily: "mab", authProtocol: "MAB" };
  }
  if (
    /\bdot1x\b|802\.1x|\beap\b|\bpeap\b|\btls\b|\bfast\b|\bttls\b/i.test(
      lower,
    ) ||
    messageCode.startsWith("125") ||
    messageCode.startsWith("115")
  ) {
    if (rawEap) return { authFamily: "dot1x", authProtocol: rawEap };
    if (/eap-tls/i.test(lower) || messageCode.startsWith("125")) {
      return { authFamily: "dot1x", authProtocol: "EAP-TLS" };
    }
    return { authFamily: "dot1x", authProtocol: "802.1X" };
  }
  if (combined) {
    return { authFamily: "other", authProtocol: combined };
  }
  return { authFamily: "other", authProtocol: "RADIUS" };
}

function shortenFailureReason(reason: string, messageCode: string): string {
  const cleaned = reason
    .replace(/^\d+\s+/, "")
    .replace(/\s+because of an\s+/i, ": ")
    .replace(/\s+in the client certificates chain$/i, "")
    .trim();
  if (!cleaned) {
    return (
      MESSAGE_CODE_DESCRIPTIONS[messageCode] ??
      (messageCode ? `Code ${messageCode}` : "Auth failure")
    );
  }
  if (/unknown CA/i.test(cleaned)) return "EAP-TLS unknown CA";
  if (/expired certificate/i.test(cleaned)) return "EAP-TLS expired cert";
  if (/EAP-TLS handshake failed/i.test(cleaned)) {
    return "EAP-TLS handshake failed";
  }
  if (/Supplicant stopped responding/i.test(cleaned)) {
    return "Supplicant timeout";
  }
  if (/abandoned EAP/i.test(cleaned)) return "EAP abandoned";
  if (/Could not locate Network Device/i.test(cleaned)) {
    return "Unknown AAA client";
  }
  if (/RADIUS Request dropped/i.test(cleaned)) return "RADIUS dropped";
  return cleaned.length > 48 ? `${cleaned.slice(0, 45)}...` : cleaned;
}

/**
 * Normalizes one ISE syslog or Monitoring/pxGrid event into an identity-free
 * operational record. NEVER reads or retains user, MAC, station ID, `src_ip`,
 * `src_user`, `login`, `password`, or `_raw`.
 */
export function normalizeNetworkAccessRow(
  row: ProtocolRow,
  hintKind?: NetworkAccessConcreteKind,
): NormalizedNetworkAccessEvent | undefined {
  const kind = detectSourceKind(row, hintKind);
  const sourcetype =
    asString(row.sourcetype) ||
    (kind === "ise_monitoring" ? "cisco:ise:monitoring" : "cisco:ise:syslog");
  const timestamp = asEpochSeconds(row._time) ?? 0;

  const messageCode = asString(
    row.message_code ?? row.MESSAGE_CODE ?? row.code,
  );
  const iseEvent = asString(
    row.ise_event ?? row.log_type ?? row.ise_dataset ?? row.ise_service,
  );
  const nasIp =
    asString(
      row.nas_ip ??
        row.Device_IP_Address ??
        row.NAS_IP_Address ??
        row.nas_ip_address ??
        row.nasIpAddress,
    ) || undefined;
  const nasSwitch =
    asString(
      row.switch ??
        row.NetworkDeviceName ??
        row.Device_Name ??
        row.network_device_name ??
        row.networkDeviceName ??
        row.device ??
        nasIp ??
        row.ise_host ??
        row.host,
    ) || "unknown-nas";
  const nasPort =
    asString(
      row.nas_port_id ??
        row.NAS_Port_Id ??
        row.src_int ??
        row.interface ??
        row.nasPortId ??
        row.nas_port ??
        row.NAS_Port,
    ) || "any-port";

  const rawFailure = asString(
    row.failure_reason ??
      row.FailureReason ??
      row.reason ??
      row.OpenSSLErrorMessage ??
      row.failureReason ??
      row.cause,
  );
  const rawMethod = asString(
    row.auth_protocol ??
      row.AuthenticationMethod ??
      row.authentication_method ??
      row.authProtocol,
  );
  const rawEap = asString(row.EapAuthentication);
  const { authFamily, authProtocol } = classifyAuthProtocol(
    rawMethod,
    rawEap,
    messageCode,
  );

  const rawStatus = asString(
    row.status ?? row.AuthenticationStatus,
  ).toLowerCase();
  const passedFlag =
    row.passed === true || asString(row.passed).toLowerCase() === "true";
  const failedFlag =
    row.failed === true || asString(row.failed).toLowerCase() === "true";

  let status: "success" | "failure" | "unknown";
  if (
    rawStatus === "failure" ||
    rawStatus === "failed" ||
    failedFlag ||
    ISE_FAILED_CODES.has(messageCode) ||
    iseEvent === "Failed_Attempts" ||
    iseEvent === "RADIUS-Failed-Attempt"
  ) {
    status = "failure";
  } else if (
    rawStatus === "success" ||
    rawStatus === "passed" ||
    passedFlag ||
    ISE_PASSED_CODES.has(messageCode) ||
    iseEvent === "Passed_Authentications"
  ) {
    status = "success";
  } else if (rawFailure) {
    status = "failure";
  } else {
    status = "unknown";
  }

  const isCertError =
    ISE_CERT_ERROR_CODES.has(messageCode) ||
    /\b(?:cert(?:ificate)?|eap-?tls|unknown ca|expired|ssl\/tls|handshake)\b/i.test(
      rawFailure,
    );

  const failureReason =
    status === "failure"
      ? shortenFailureReason(rawFailure, messageCode)
      : undefined;
  const reasonKey =
    status === "failure"
      ? (failureReason ?? "Auth failure")
      : status === "success"
        ? "Passed"
        : "Unknown";

  const policy =
    asString(
      row.policy ??
        row.AuthorizationPolicyMatchedRule ??
        row.SelectedAuthorizationProfiles ??
        row.selected_azn_profiles,
    ) || undefined;
  const vlan = asString(row.vlan ?? row.Tunnel_Private_Group_ID) || undefined;
  const dacl =
    asString(row.dacl ?? row.Airespace_ACL_Name ?? row.Filter_Id) || undefined;
  const sgt =
    asString(row.sgt ?? row.security_group_tag ?? row.CTS_Security_Group) ||
    undefined;
  const ssid =
    asString(row.ssid ?? row.SSID ?? row.Called_Station_SSID) || undefined;

  const nativeDetails: string[] = [];
  if (messageCode) nativeDetails.push(`MESSAGE_CODE: ${messageCode}`);
  if (iseEvent) nativeDetails.push(`ise_event: ${iseEvent}`);
  if (rawFailure) nativeDetails.push(`FailureReason: ${rawFailure}`);
  if (authProtocol) nativeDetails.push(`auth_protocol: ${authProtocol}`);
  if (policy) nativeDetails.push(`policy: ${policy}`);
  if (vlan) nativeDetails.push(`vlan: ${vlan}`);
  if (dacl) nativeDetails.push(`dacl: ${dacl}`);
  if (sgt) nativeDetails.push(`sgt: ${sgt}`);
  if (ssid) nativeDetails.push(`ssid: ${ssid}`);

  const safeRawFailure =
    rawFailure && !UNSAFE_REASON_TEXT_RE.test(rawFailure)
      ? rawFailure
      : undefined;

  return {
    sourceKind: kind,
    sourceLabel: SOURCE_KIND_LABELS[kind],
    sourcetype,
    timestamp,
    nasSwitch,
    ...(nasIp ? { nasIp } : {}),
    nasPort,
    authFamily,
    authProtocol,
    ...(messageCode ? { messageCode } : {}),
    ...(iseEvent ? { iseEvent } : {}),
    status,
    ...(failureReason ? { failureReason } : {}),
    ...(status === "failure" && safeRawFailure
      ? { rawFailureReason: safeRawFailure }
      : {}),
    reasonKey,
    isCertError,
    ...(policy ? { policy } : {}),
    ...(vlan ? { vlan } : {}),
    ...(dacl ? { dacl } : {}),
    ...(sgt ? { sgt } : {}),
    ...(ssid ? { ssid } : {}),
    nativeDetails,
  };
}

function buildSparklineBuckets(
  events: readonly NormalizedNetworkAccessEvent[],
  earliest: number,
  latest: number,
  extract: (ev: NormalizedNetworkAccessEvent) => number,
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

/**
 * Pure aggregation of identity-free ISE auth events into Overview rows (keyed by
 * NAS switch, port, and FailureReason), KPIs, Switch × Failure Reason/Auth HeatMatrix,
 * SwimlaneTimeline, and single-sentence verdict above the fold.
 */
export function buildNetworkAccessAnalysis(options: {
  events: readonly { event: NormalizedNetworkAccessEvent; indexName: string }[];
  thresholds: ResolvedNetworkAccessThresholds;
  earliest: number;
  latest: number;
  outcomes: ProtocolSourceOutcome[];
  capped: boolean;
}): NetworkAccessInvestigationResult {
  const { events, thresholds, earliest, latest, outcomes, capped } = options;
  const nowSec = Math.floor(Date.now() / 1000);

  const anyBlocked = outcomes.some((o) => o.state === "blocked");
  const anyUnavailable = outcomes.some((o) => o.state === "unavailable");
  const anyPartialOutcome = outcomes.some((o) => o.state === "partial");
  const anyDegraded = anyBlocked || anyUnavailable;
  const anyPartial = anyPartialOutcome || capped || anyDegraded;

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
          "Search hit row cap before network access events could be confirmed.",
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
          "Search hit row cap with zero matching ISE auth rows; narrow the UTC window or filter.",
        checkedAt: nowSec,
      };
    }
    return {
      verdict:
        "No 802.1X, MAB, or RADIUS events observed in configured sources.",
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
        "No matching ISE authentication or failure events observed in configured sources for this UTC window.",
      checkedAt: nowSec,
    };
  }

  interface GroupBucket {
    id: string;
    sourceKind: NetworkAccessConcreteKind;
    sourceLabel: string;
    nasSwitch: string;
    nasIp?: string;
    nasPort: string;
    reasonKey: string;
    indexName: string;
    events: NormalizedNetworkAccessEvent[];
  }

  const groups = new Map<string, GroupBucket>();
  for (const entry of events) {
    const ev = entry.event;
    const id = makeNetworkAccessRowId(
      ev.nasSwitch,
      ev.nasPort,
      ev.reasonKey,
      ev.sourceKind,
      entry.indexName,
    );
    const existing = groups.get(id);
    if (existing) {
      existing.events.push(ev);
      if (!existing.nasIp && ev.nasIp) existing.nasIp = ev.nasIp;
    } else {
      groups.set(id, {
        id,
        sourceKind: ev.sourceKind,
        sourceLabel: ev.sourceLabel,
        nasSwitch: ev.nasSwitch,
        ...(ev.nasIp ? { nasIp: ev.nasIp } : {}),
        nasPort: ev.nasPort,
        reasonKey: ev.reasonKey,
        indexName: entry.indexName,
        events: [ev],
      });
    }
  }

  const rows: NetworkAccessRow[] = [];
  for (const group of groups.values()) {
    const failureCount = group.events.filter(
      (e) => e.status === "failure",
    ).length;
    const passedCount = group.events.filter(
      (e) => e.status === "success",
    ).length;
    const eventCount = group.events.length;
    const attention = failureCount >= thresholds.failWarnCount;
    const status: ProtocolStatus = attention
      ? "attention"
      : failureCount === 0 && passedCount === 0
        ? "not_covered"
        : anyPartial
          ? "unknown"
          : "ok";

    const authProtocols = [...new Set(group.events.map((e) => e.authProtocol))];
    const authSummary = authProtocols.join(" / ");
    const messageCodes = [
      ...new Set(
        group.events
          .map((e) => e.messageCode)
          .filter((c): c is string => Boolean(c)),
      ),
    ];
    const rawFailureReasons = [
      ...new Set(
        group.events
          .map((e) => e.rawFailureReason)
          .filter((r): r is string => Boolean(r)),
      ),
    ];
    const policies = [
      ...new Set(
        group.events
          .map((e) => e.policy)
          .filter((p): p is string => Boolean(p)),
      ),
    ];
    const vlans = [
      ...new Set(
        group.events.map((e) => e.vlan).filter((v): v is string => Boolean(v)),
      ),
    ];
    const policyParts: string[] = [];
    if (policies.length) policyParts.push(policies[0]);
    if (vlans.length) policyParts.push(`VLAN ${vlans[0]}`);
    const policySummary = policyParts.length
      ? policyParts.join(" · ")
      : undefined;

    const isCertError = group.events.some((e) => e.isCertError);
    const rowReasons: string[] = [];
    if (attention) {
      rowReasons.push(
        `${failureCount} ${failureCount === 1 ? "failure" : "failures"} on ${group.nasSwitch} (${group.nasPort}): ${group.reasonKey}`,
      );
      if (isCertError) {
        rowReasons.push(
          "Certificate/EAP-TLS handshake failure observed; check client cert trust chain or expiry.",
        );
      }
    } else if (failureCount > 0) {
      rowReasons.push(
        `${failureCount} ${failureCount === 1 ? "failure" : "failures"} below warn threshold (${thresholds.failWarnCount}).`,
      );
    } else if (passedCount > 0) {
      rowReasons.push(
        `${passedCount} passed ${authSummary} ${passedCount === 1 ? "auth" : "auths"} observed.`,
      );
    } else {
      rowReasons.push(
        `${eventCount} ${authSummary} ${eventCount === 1 ? "event" : "events"} observed without pass/fail outcome telemetry (not covered).`,
      );
    }

    const timestamps = group.events
      .map((e) => e.timestamp)
      .filter((t) => t > 0);
    const sourcetypes = [...new Set(group.events.map((e) => e.sourcetype))];
    const nativeDetails = [
      ...new Set(group.events.flatMap((e) => e.nativeDetails)),
    ].slice(0, 12);

    rows.push({
      id: group.id,
      attention,
      sourceKind: group.sourceKind,
      sourceLabel: group.sourceLabel,
      nasSwitch: group.nasSwitch,
      ...(group.nasIp ? { nasIp: group.nasIp } : {}),
      nasPort: group.nasPort,
      authSummary,
      ...(policySummary ? { policySummary } : {}),
      reason: group.reasonKey,
      reasonKey: group.reasonKey,
      ...(rawFailureReasons.length ? { rawFailureReasons } : {}),
      isCertError,
      messageCodes,
      failureCount,
      passedCount,
      eventCount,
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
    if (a.failureCount !== b.failureCount) {
      return b.failureCount - a.failureCount;
    }
    if (a.eventCount !== b.eventCount) return b.eventCount - a.eventCount;
    return (
      a.nasSwitch.localeCompare(b.nasSwitch) ||
      a.nasPort.localeCompare(b.nasPort) ||
      a.reason.localeCompare(b.reason)
    );
  });

  // 4 single-metric KPIs with units
  const allEvents = events.map((e) => e.event);
  const failedEvents = allEvents.filter((e) => e.status === "failure");
  const passedEvents = allEvents.filter((e) => e.status === "success");
  const unknownEvents = allEvents.filter((e) => e.status === "unknown");
  const totalFailed = failedEvents.length;
  const totalPassed = passedEvents.length;
  const totalClassified = totalFailed + totalPassed;
  const nasWithFailures = new Set(failedEvents.map((e) => e.nasSwitch)).size;

  const reasonCounts = new Map<string, number>();
  for (const ev of failedEvents) {
    reasonCounts.set(ev.reasonKey, (reasonCounts.get(ev.reasonKey) ?? 0) + 1);
  }
  const topReasonEntry = [...reasonCounts.entries()].sort(
    (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
  )[0];
  const topReasonCount = topReasonEntry?.[1] ?? 0;
  const topReasonLabel = topReasonEntry?.[0];

  const dot1xCount = allEvents.filter((e) => e.authFamily === "dot1x").length;
  const mabCount = allEvents.filter((e) => e.authFamily === "mab").length;
  const mixTotal = dot1xCount + mabCount;
  const dot1xPct = mixTotal > 0 ? Math.round((dot1xCount / mixTotal) * 100) : 0;
  const mabPct = mixTotal > 0 ? 100 - dot1xPct : 0;

  const failSpark = buildSparklineBuckets(allEvents, earliest, latest, (e) =>
    e.status === "failure" ? 1 : 0,
  );
  const topReasonSpark = topReasonLabel
    ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
        e.status === "failure" && e.reasonKey === topReasonLabel ? 1 : 0,
      )
    : [];
  const dot1xSpark =
    mixTotal > 0
      ? buildSparklineBuckets(allEvents, earliest, latest, (e) =>
          e.authFamily === "dot1x" ? 1 : 0,
        )
      : [];

  const flaggedRows = rows.filter((r) => r.attention);
  const capPrefix = capped ? "≥ " : "";
  const capHintSuffix = capped ? " (lower bound; sample capped)" : "";

  const kpis: ProtocolKpi[] = [
    {
      id: "failed-auths",
      label: "Failed Auths",
      value:
        totalClassified > 0
          ? `${capPrefix}${formatCount(totalFailed)}`
          : "Not covered",
      ...(totalClassified > 0
        ? { unit: totalFailed === 1 ? "failure" : "failures" }
        : {}),
      status:
        totalClassified === 0
          ? "not_covered"
          : flaggedRows.length > 0
            ? "attention"
            : capped
              ? "unknown"
              : "ok",
      ...(capped
        ? { hint: `Failed authentication attempts${capHintSuffix}` }
        : {}),
      ...(totalClassified > 0 && failSpark.length
        ? { sparkline: failSpark }
        : {}),
    },
    {
      id: "nas-failures",
      label: "NAS w/ Failures",
      value:
        totalClassified > 0
          ? `${capPrefix}${formatCount(nasWithFailures)}`
          : "Not covered",
      ...(totalClassified > 0
        ? { unit: nasWithFailures === 1 ? "switch" : "switches" }
        : {}),
      status:
        totalClassified === 0
          ? "not_covered"
          : nasWithFailures > 0 && flaggedRows.length > 0
            ? "attention"
            : capped
              ? "unknown"
              : "ok",
      ...(capped
        ? { hint: `NAS switches reporting auth failures${capHintSuffix}` }
        : {}),
      ...(totalClassified > 0 && failSpark.length
        ? { sparkline: failSpark }
        : {}),
    },
    {
      id: "top-reason",
      label: "Top Failure",
      value:
        totalClassified > 0
          ? `${capPrefix}${formatCount(topReasonCount)}`
          : "Not covered",
      ...(totalClassified > 0
        ? { unit: topReasonCount === 1 ? "failure" : "failures" }
        : {}),
      status:
        totalClassified === 0
          ? "not_covered"
          : topReasonCount >= thresholds.failWarnCount
            ? "attention"
            : capped
              ? "unknown"
              : "ok",
      ...(topReasonLabel || capped
        ? {
            hint: topReasonLabel
              ? `${topReasonLabel}${capHintSuffix}`
              : `Top failure count${capHintSuffix}`,
          }
        : {}),
      ...(totalClassified > 0 && topReasonSpark.length
        ? { sparkline: topReasonSpark }
        : {}),
    },
    {
      id: "auth-mix",
      label: "802.1X Share",
      value: mixTotal > 0 ? `${dot1xPct}%` : "Not covered",
      ...(mixTotal > 0 ? { unit: `802.1X (${mabPct}% MAB)` } : {}),
      status: mixTotal > 0 ? (capped ? "unknown" : "ok") : "not_covered",
      ...(capped
        ? {
            hint: "Sample capped at 256 rows; 802.1X/MAB share may not reflect all events.",
          }
        : {}),
      ...(dot1xSpark.length ? { sparkline: dot1xSpark } : {}),
    },
  ];

  // Matrix: Switch × Failure Reason / Auth Profile
  const switchOrder = new Map<string, { attention: boolean; fails: number }>();
  const colOrder = new Map<string, { attention: boolean; fails: number }>();
  const colLabelFor = (r: NetworkAccessRow) =>
    r.failureCount > 0
      ? r.reason
      : r.passedCount > 0
        ? `Passed (${r.authSummary})`
        : `Unclassified (${r.authSummary})`;

  for (const r of rows) {
    const sw = switchOrder.get(r.nasSwitch) ?? { attention: false, fails: 0 };
    sw.attention = sw.attention || r.attention;
    sw.fails += r.failureCount;
    switchOrder.set(r.nasSwitch, sw);

    const col = colLabelFor(r);
    const prevCol = colOrder.get(col) ?? { attention: false, fails: 0 };
    prevCol.attention = prevCol.attention || r.attention;
    prevCol.fails += r.failureCount;
    colOrder.set(col, prevCol);
  }

  const matrixRows = [...switchOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].fails - a[1].fails ||
        a[0].localeCompare(b[0]),
    )
    .map(([sw]) => sw);

  const matrixCols = [...colOrder.entries()]
    .sort(
      (a, b) =>
        (a[1].attention === b[1].attention ? 0 : a[1].attention ? -1 : 1) ||
        b[1].fails - a[1].fails ||
        a[0].localeCompare(b[0]),
    )
    .map(([col]) => col);

  const cellBuckets = new Map<string, NetworkAccessRow[]>();
  for (const r of rows) {
    const key = `${r.nasSwitch}\0${colLabelFor(r)}`;
    const list = cellBuckets.get(key) ?? [];
    list.push(r);
    cellBuckets.set(key, list);
  }

  const matrixCells: ProtocolMatrixCell[] = [];
  for (const groupRows of cellBuckets.values()) {
    const lead = groupRows[0];
    const col = colLabelFor(lead);
    const anyAttention = groupRows.some((r) => r.attention);
    const allNotCovered = groupRows.every((r) => r.status === "not_covered");
    const totalCount = groupRows.reduce(
      (acc, r) => acc + (r.failureCount > 0 ? r.failureCount : r.eventCount),
      0,
    );
    matrixCells.push({
      row: lead.nasSwitch,
      col,
      status: anyAttention
        ? "attention"
        : allNotCovered
          ? "not_covered"
          : anyPartial
            ? "unknown"
            : "ok",
      value: formatCount(totalCount),
      count: totalCount,
      detail: groupRows
        .map((r) => `${r.nasPort}: ${r.reason} (${formatCount(r.eventCount)})`)
        .join("; "),
      itemId: lead.id,
    });
  }

  // SwimlaneTimeline grouped by NAS switch
  const timelineEvents: ProtocolTimelineEvent[] = events
    .filter(({ event }) => event.timestamp > 0)
    .slice(0, 64)
    .map(({ event, indexName }, idx) => {
      const rowId = makeNetworkAccessRowId(
        event.nasSwitch,
        event.nasPort,
        event.reasonKey,
        event.sourceKind,
        indexName,
      );
      const kind: ProtocolTimelineEvent["kind"] =
        event.status === "failure"
          ? "attention"
          : event.status === "success"
            ? "ok"
            : "neutral";
      return {
        id: `${rowId}\u001f${idx}`,
        lane: event.nasSwitch,
        timestamp: event.timestamp,
        kind,
        label:
          event.status === "failure"
            ? `${event.nasPort}: ${event.reasonKey}`
            : event.status === "success"
              ? `${event.nasPort}: Passed (${event.authProtocol})`
              : `${event.nasPort}: Unclassified (${event.authProtocol})`,
        detail: `${event.sourceLabel} · ${event.nasSwitch} · ${event.nasPort}`,
      };
    });

  // Single-sentence plain-language verdict above the fold
  let verdict: string;
  let verdictStatus: ProtocolStatus;
  const certErrorCount = failedEvents.filter((e) => e.isCertError).length;

  if (totalFailed > 0) {
    const failNoun = totalFailed === 1 ? "failed auth" : "failed auths";
    const detailPart =
      certErrorCount > 0
        ? `${certErrorCount} EAP-TLS cert ${certErrorCount === 1 ? "error" : "errors"}`
        : topReasonLabel
          ? `${topReasonCount} ${topReasonLabel}`
          : "auth rejections";
    verdict = `${formatCount(totalFailed)} ${failNoun} on ${formatCount(nasWithFailures)} NAS: ${detailPart}.`;
    verdictStatus = flaggedRows.length > 0 ? "attention" : "ok";
  } else if (totalPassed > 0) {
    const nasCount = new Set(passedEvents.map((e) => e.nasSwitch)).size;
    verdict =
      unknownEvents.length > 0
        ? `${formatCount(totalPassed)} ${totalPassed === 1 ? "authentication" : "authentications"} passed across ${formatCount(nasCount)} NAS (${formatCount(unknownEvents.length)} unclassified).`
        : `All ${formatCount(totalPassed)} authentications passed across ${formatCount(nasCount)} NAS.`;
    verdictStatus = "ok";
  } else {
    const nasCount = new Set(allEvents.map((e) => e.nasSwitch)).size;
    verdict = `${formatCount(allEvents.length)} network access ${allEvents.length === 1 ? "event" : "events"} across ${formatCount(nasCount)} NAS lacked pass/fail classification — auth health is not covered.`;
    verdictStatus = anyDegraded ? "unknown" : "not_covered";
  }

  ({ verdict, verdictStatus } = qualifyVerdictForDegradedSources(
    verdict,
    verdictStatus,
    anyPartial,
    outcomes,
  ));

  const coverageStatus: ProtocolStatus = anyPartial
    ? "attention"
    : totalClassified === 0
      ? "not_covered"
      : "ok";
  const activeCount = outcomes.filter(
    (o) => o.state === "complete" || o.state === "partial",
  ).length;
  const coverageLabel =
    !anyPartial && totalClassified === 0
      ? "Not covered"
      : `${activeCount} ${activeCount === 1 ? "source" : "sources"}`;

  const blockedDetail = outcomes.find((o) => o.state === "blocked")?.detail;
  const unavailableDetail = outcomes.find(
    (o) => o.state === "unavailable",
  )?.detail;
  const partialReason = anyBlocked
    ? `One or more sources denied access (${blockedDetail ?? "access denied"}); network access visibility is incomplete.`
    : anyUnavailable
      ? `One or more sources failed (${unavailableDetail ?? "search unavailable"}); network access visibility is incomplete.`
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

export interface InvestigateNetworkAccessOptions {
  skipConfigRecheck?: boolean;
  profileValidators?: Partial<Record<ProtocolLensId, LensProfileValidator>>;
}

export function resolveSourcesForProfile(
  thresholds: ResolvedNetworkAccessThresholds,
): NetworkAccessConcreteKind[] {
  if (thresholds.sourceKind !== "auto") {
    return [thresholds.sourceKind];
  }
  return ["ise_syslog", "ise_monitoring"];
}

export function buildSearchForKind(options: {
  kind: NetworkAccessConcreteKind;
  index: string;
  filter?: ProtocolFilter;
  maxRows: number;
  outcomeFilter?: NetworkAccessOutcomeFilter;
}): string {
  switch (options.kind) {
    case "ise_syslog":
      return buildNetworkAccessSyslogSearch(options);
    case "ise_monitoring":
      return buildNetworkAccessMonitoringSearch(options);
  }
}

/**
 * Executes the on-demand 802.1X / MAB / RADIUS investigation across configured
 * `network_access` profiles, strictly excluding identity fields from Overview/Matrix.
 */
export async function investigateNetworkAccess(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options: InvestigateNetworkAccessOptions = {},
): Promise<NetworkAccessInvestigationResult> {
  const scoped = selectActiveProfiles(
    configuration.profiles,
    "network_access",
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
      bannerReason: `No network_access profile configured for scope "${request.scope}".`,
      checkedAt: Math.floor(Date.now() / 1000),
    };
  }

  const runProfiles = async () => {
    const outcomes: ProtocolSourceOutcome[] = [];
    const collected: {
      event: NormalizedNetworkAccessEvent;
      indexName: string;
    }[] = [];
    let capped = false;
    const primaryThresholds = resolveNetworkAccessThresholds(scoped[0]);

    for (const profile of scoped) {
      const profileRequest = { ...request, ...profile.selectionWindow };
      signal.throwIfAborted();
      const thresholds = resolveNetworkAccessThresholds(profile);
      const kinds = resolveSourcesForProfile(thresholds);

      const searchPlans = kinds.flatMap((kind) => [
        { kind, outcomeFilter: "failure" as const },
        { kind, outcomeFilter: "non_failure" as const },
      ]);

      const perKindResults = await Promise.all(
        searchPlans.map(async ({ kind, outcomeFilter }) => {
          signal.throwIfAborted();
          const spl = buildSearchForKind({
            kind,
            index: profile.index,
            filter: request.filter,
            maxRows: 256,
            outcomeFilter,
          });
          const res = await runBoundedProtocolSearch(client, {
            lens: "network_access",
            profile,
            spl,
            earliest: profileRequest.earliest,
            latest: profileRequest.latest,
            signal,
            keySuffix: `${kind}_${outcomeFilter}`,
          });
          return { kind, outcomeFilter, res };
        }),
      );

      for (const { kind, outcomeFilter, res } of perKindResults) {
        outcomes.push(res.outcome);
        if (res.capped) capped = true;
        for (const row of res.rows) {
          const norm = normalizeNetworkAccessRow(row, kind);
          if (!norm) continue;
          if (outcomeFilter === "failure" && norm.status !== "failure") {
            continue;
          }
          if (outcomeFilter === "non_failure" && norm.status === "failure") {
            continue;
          }
          collected.push({ event: norm, indexName: profile.index });
        }
      }
    }

    return buildNetworkAccessAnalysis({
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
    network_access: validateNetworkAccessExtra,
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
export async function fetchNetworkAccessRowExpansion(
  client: SearchClient,
  options: {
    profile: BaseProtocolProfile;
    row: Pick<
      NetworkAccessRow,
      "id" | "sourceKind" | "nasSwitch" | "nasIp" | "nasPort" | "messageCodes"
    > &
      Partial<
        Pick<
          NetworkAccessRow,
          "failureCount" | "passedCount" | "reason" | "rawFailureReasons"
        >
      >;
    filter?: ProtocolFilter;
    earliest: number;
    latest: number;
    signal: AbortSignal;
  },
): Promise<NetworkAccessRowExpansionResult> {
  const outcomeStatus =
    (options.row.failureCount ?? 0) > 0 && (options.row.passedCount ?? 0) === 0
      ? "failure"
      : (options.row.passedCount ?? 0) > 0 &&
          (options.row.failureCount ?? 0) === 0
        ? "success"
        : undefined;
  const failureReason =
    outcomeStatus === "failure"
      ? options.row.rawFailureReasons?.[0]
      : undefined;
  const spl = buildNetworkAccessRowExpansionSearch({
    index: options.profile.index,
    sourceKind: options.row.sourceKind,
    nasSwitch: options.row.nasSwitch,
    nasIp: options.row.nasIp,
    nasPort: options.row.nasPort,
    messageCodes: options.row.messageCodes,
    ...(outcomeStatus ? { outcomeStatus } : {}),
    ...(failureReason ? { failureReason } : {}),
    ...(options.filter ? { filter: options.filter } : {}),
    includeRowExpansion: true,
    maxRows: 16,
  });
  const res = await runBoundedProtocolSearch(client, {
    lens: "network_access",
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
  const entries: NetworkAccessIdentityEntry[] = [];
  for (const r of res.rows) {
    const userName =
      asString(r.user_name) ||
      asString(r.username) ||
      asString(r.user) ||
      asString(r.x_user) ||
      undefined;
    const srcMac = asString(r.src_mac) || undefined;
    const srcIp = asString(r.src_ip) || undefined;
    const callingStationId = asString(r.calling_station_id) || undefined;
    const framedIp = asString(r.framed_ip) || undefined;
    const authProtocol = asString(r.auth_protocol) || undefined;
    const status = asString(r.status) || undefined;
    if (!userName && !srcMac && !srcIp && !callingStationId && !framedIp) {
      continue;
    }
    const dedup = `${userName ?? ""}|${srcMac ?? ""}|${srcIp ?? ""}|${callingStationId ?? ""}|${framedIp ?? ""}`;
    if (seen.has(dedup)) continue;
    seen.add(dedup);
    entries.push({
      ...(userName ? { userName } : {}),
      ...(srcMac ? { srcMac } : {}),
      ...(srcIp ? { srcIp } : {}),
      ...(callingStationId ? { callingStationId } : {}),
      ...(framedIp ? { framedIp } : {}),
      ...(authProtocol ? { authProtocol } : {}),
      ...(status ? { status } : {}),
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
 * Hub "Check all" summary runner for `network_access`.
 * Downgrades degraded/capped summaries: `ok` -> `attention`, `none_observed` -> `unknown`.
 */
export async function summarizeNetworkAccess(
  client: SearchClient,
  request: ProtocolRequest,
  configuration: ProtocolConfiguration,
  signal: AbortSignal,
  options?: InvestigateNetworkAccessOptions,
): Promise<ProtocolLensSummary> {
  const result = await investigateNetworkAccess(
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
    lens: "network_access",
    status,
    verdict: result.verdict,
    checkedAt: result.checkedAt,
    capped: result.capped,
    outcomes: result.outcomes,
  };
}
