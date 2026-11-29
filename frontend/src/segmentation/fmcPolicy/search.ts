import { isObject, literal, normalizeIp, validText } from "../../data/evidence";
import { parseCidr } from "../model";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_POLICY_BASIS,
  FMC_POLICY_INTENT_LABEL,
  FMC_POLICY_SOURCETYPE,
  type FmcNetworkSelector,
  type FmcPolicyRule,
  type FmcPolicySearchOptions,
  type FmcPolicySnapshotMetadata,
  type FmcPortSelector,
  type FmcRuleAction,
} from "./types";

export const FMC_POLICY_DEFAULT_MAX_ROWS = 256;
export const FMC_POLICY_MAX_ROWS = 10000;
/**
 * Default limits.conf [spath] extraction_cutoff. Bare `| spath` extracts only
 * this many leading bytes, so larger policy events may silently lose rules.
 */
export const FMC_SPATH_EXTRACTION_CUTOFF_BYTES = 5000;

/**
 * Exact UTF-8 byte length of `_raw` in SPL (since `len()` counts Unicode code points
 * rather than bytes, while `limits.conf [spath] extraction_cutoff` is in bytes).
 */
export const FMC_EVENT_BYTES_EVAL =
  'len(replace(replace(replace(_raw,"[\\x{0080}-\\x{07FF}]","xx"),"[\\x{0800}-\\x{FFFF}]","xxx"),"[\\x{10000}-\\x{10FFFF}]","xxxx"))';
const MAX_EPOCH_SECONDS = 253402300799;
const INDEX_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/;

/**
 * Strict allowlist of projected fields for `cisco:sfw:policy` queries.
 * Excludes raw event text, credentials, tokens, cookies, URL lists, and
 * user-identity fields. Sensitive condition families (URLs, user/ISE identity)
 * are reduced in SPL via `| eval` to boolean presence flags
 * (`adm_has_url_condition`, `adm_has_user_condition`) prior to `| table`.
 */
export const FMC_POLICY_PROJECTED_FIELDS = [
  "_time",
  "_indextime",
  "host",
  "source",
  "sourcetype",
  "index",
  "id",
  "name",
  "type",
  "domain_uuid",
  "policy_id",
  "policy_name",
  "rule_id",
  "rule_name",
  "rule_index",
  "ruleIndex",
  "section",
  "category",
  "enabled",
  "action",
  "protocol",
  "source_zones",
  "destination_zones",
  "source_networks",
  "destination_networks",
  "source_ports",
  "destination_ports",
  "applications",
  "application_filters",
  "vlan_tags",
  "time_range",
  "time_ranges",
  "sgt",
  "source_sgt",
  "destination_sgt",
  "security_group_tags",
  "unmodelled_conditions",
  "adm_has_url_condition",
  "adm_has_user_condition",
  "adm_event_bytes",
  "log_begin",
  "log_end",
  "send_events_to_fmc",
  "defaultAction.action",
  "defaultAction.type",
  "defaultAction.id",
  "metadata.domain.name",
  "sourceZones.objects{}.name",
  "destinationZones.objects{}.name",
  "sourceNetworks.objects{}.name",
  "sourceNetworks.literals{}.value",
  "destinationNetworks.objects{}.name",
  "destinationNetworks.literals{}.value",
  "sourcePorts.objects{}.name",
  "sourcePorts.literals{}.port",
  "sourcePorts.literals{}.protocol",
  "destinationPorts.objects{}.name",
  "destinationPorts.literals{}.port",
  "destinationPorts.literals{}.protocol",
  "applications.applications{}.name",
  "applications.applicationFilters{}.name",
  "applications.inlineApplicationFilters{}.name",
  "vlanTags.objects{}.name",
  "vlanTags.literals{}.startTag",
  "vlanTags.literals{}.endTag",
  "timeRangeObjects{}.name",
  "sourceSecurityGroupTags.objects{}.name",
  "destinationSecurityGroupTags.objects{}.name",
  "rules{}.id",
  "rules{}.name",
  "rules{}.ruleIndex",
  "rules{}.rule_index",
  "rules{}.action",
  "rules{}.enabled",
  "rules{}.section",
  "rules{}.sourceZones.objects{}.name",
  "rules{}.destinationZones.objects{}.name",
  "rules{}.sourceNetworks.objects{}.name",
  "rules{}.sourceNetworks.literals{}.value",
  "rules{}.destinationNetworks.objects{}.name",
  "rules{}.destinationNetworks.literals{}.value",
  "rules{}.sourcePorts.objects{}.name",
  "rules{}.sourcePorts.literals{}.port",
  "rules{}.sourcePorts.literals{}.protocol",
  "rules{}.destinationPorts.objects{}.name",
  "rules{}.destinationPorts.literals{}.port",
  "rules{}.destinationPorts.literals{}.protocol",
  "rules{}.applications.applications{}.name",
  "rules{}.applications.applicationFilters{}.name",
  "rules{}.applications.inlineApplicationFilters{}.name",
  "rules{}.vlanTags.objects{}.name",
  "rules{}.vlanTags.literals{}.startTag",
  "rules{}.vlanTags.literals{}.endTag",
  "rules{}.timeRangeObjects{}.name",
  "rules{}.sourceSecurityGroupTags.objects{}.name",
  "rules{}.destinationSecurityGroupTags.objects{}.name",
] as const;

const URL_CONDITION_EVAL =
  `if((isnotnull(urls) AND urls!="") OR (isnotnull(url_categories) AND url_categories!="") OR ` +
  `isnotnull('urls.objects{}.name') OR isnotnull('urls.literals{}.url') OR isnotnull('urls.urlCategoriesWithReputation{}.category.name') OR ` +
  `isnotnull('rules{}.urls.objects{}.name') OR isnotnull('rules{}.urls.literals{}.url') OR isnotnull('rules{}.urls.urlCategoriesWithReputation{}.category.name'), 1, 0)`;

const USER_CONDITION_EVAL =
  `if((isnotnull(users) AND users!="") OR (isnotnull(user) AND user!="") OR (isnotnull(src_user) AND src_user!="") OR (isnotnull(dest_user) AND dest_user!="") OR ` +
  `(isnotnull(sourceUsers) AND sourceUsers!="") OR (isnotnull(destinationUsers) AND destinationUsers!="") OR ` +
  `(isnotnull(iseAttributes) AND iseAttributes!="") OR (isnotnull(ise_attributes) AND ise_attributes!="") OR ` +
  `isnotnull('users.objects{}.name') OR isnotnull('users.users{}.name') OR isnotnull('users.groups{}.name') OR ` +
  `isnotnull('sourceUsers.users{}.name') OR isnotnull('destinationUsers.users{}.name') OR ` +
  `isnotnull('rules{}.users.objects{}.name') OR isnotnull('rules{}.users.users{}.name') OR isnotnull('rules{}.sourceUsers.users{}.name') OR isnotnull('rules{}.destinationUsers.users{}.name') OR ` +
  `isnotnull('rules{}.iseAttributes.objects{}.name'), 1, 0)`;

const COLLECTION_CAVEAT =
  "Cisco Security Cloud sbg_sfw_api_input deletes prior events before polling and omits explicit event timestamps, so _time reflects Splunk receipt time rather than an immutable policy archive or FTD packet enforcement.";

function validateIndexes(index: string | readonly string[]): string[] {
  const list = typeof index === "string" ? [index] : [...index];
  if (!list.length || list.length > 16) {
    throw new Error("Configure between 1 and 16 FMC policy indexes.");
  }
  const seen = new Set<string>();
  const validated: string[] = [];
  for (const raw of list) {
    const safe = literal(raw, 80);
    if (
      safe === "unconfigured_optional" ||
      safe === "unconfigured_dns" ||
      !INDEX_NAME_RE.test(safe)
    ) {
      throw new Error(
        `FMC policy index selector "${safe}" is unconfigured or invalid.`,
      );
    }
    if (!seen.has(safe)) {
      seen.add(safe);
      validated.push(safe);
    }
  }
  return validated;
}

/**
 * Build a bounded, allowlisted SPL query against `cisco:sfw:policy` for
 * configured Access Control Policy intent. Never queries `cisco:sfw:estreamer`
 * and never projects `_raw` (only its length, `adm_event_bytes`, so the
 * parser can fail closed on events beyond the spath extraction cutoff).
 */
export function buildFmcPolicySearch(options: FmcPolicySearchOptions): string {
  if (options.schemaQualified !== true) {
    throw new Error(
      "FMC policy schema is not qualified (adm_fmc_policy_schema_qualified=0).",
    );
  }

  const indexes = validateIndexes(options.index);
  if (
    !Number.isFinite(options.earliest) ||
    !Number.isFinite(options.latest) ||
    options.earliest < 0 ||
    options.latest <= options.earliest ||
    options.latest > MAX_EPOCH_SECONDS
  ) {
    throw new Error("FMC policy search requires a valid bounded time window.");
  }

  const maxRows = options.maxRows ?? FMC_POLICY_DEFAULT_MAX_ROWS;
  if (
    !Number.isInteger(maxRows) ||
    maxRows < 1 ||
    maxRows > FMC_POLICY_MAX_ROWS
  ) {
    throw new Error(
      `FMC policy maxRows must be an integer between 1 and ${FMC_POLICY_MAX_ROWS}.`,
    );
  }

  const indexClause =
    indexes.length === 1
      ? `index="${indexes[0]}"`
      : `(${indexes.map((name) => `index="${name}"`).join(" OR ")})`;

  const filters: string[] = [
    indexClause,
    `earliest=${Math.floor(options.earliest)}`,
    `latest=${Math.ceil(options.latest)}`,
    `sourcetype="${FMC_POLICY_SOURCETYPE}"`,
  ];

  if (options.authorities !== undefined) {
    if (!options.authorities.length || options.authorities.length > 32) {
      throw new Error("FMC policy authorities must contain 1 to 32 hosts.");
    }
    const hosts = options.authorities
      .map((host) => `"${literal(host, 253)}"`)
      .join(",");
    filters.push(`host IN (${hosts})`);
  }

  if (options.policyName !== undefined) {
    const safePolicy = literal(options.policyName, 128);
    filters.push(`(policy_name="${safePolicy}" OR name="${safePolicy}")`);
  }

  const headLimit = maxRows + 1;
  return (
    `search ${filters.join(" ")} ` +
    `| head ${headLimit} ` +
    `| spath ` +
    `| eval adm_has_url_condition=${URL_CONDITION_EVAL}, adm_has_user_condition=${USER_CONDITION_EVAL}, adm_event_bytes=${FMC_EVENT_BYTES_EVAL} ` +
    `| table ${FMC_POLICY_PROJECTED_FIELDS.join(" ")}`
  );
}

function asArray(value: unknown): string[] {
  if (value === undefined || value === null || value === "") return [];
  if (Array.isArray(value)) {
    return value
      .flatMap((entry) =>
        typeof entry === "string" || typeof entry === "number"
          ? [String(entry)]
          : [],
      )
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (typeof value === "string") {
    return value
      .split(/[,\n|]+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeAction(raw: unknown): {
  action: FmcRuleAction;
  rawAction: string;
  missing: boolean;
} {
  if (typeof raw !== "string" || !raw.trim()) {
    return { action: "other", rawAction: "MISSING", missing: true };
  }
  const rawAction = raw.trim().toUpperCase();
  switch (rawAction) {
    case "ALLOW":
      return { action: "allow", rawAction, missing: false };
    case "TRUST":
      return { action: "trust", rawAction, missing: false };
    case "BLOCK":
    case "BLOCK_RESET":
    case "BLOCK_INTERACTIVE":
    case "BLOCK_RESET_INTERACTIVE":
    case "DENY":
      return { action: "deny", rawAction, missing: false };
    case "MONITOR":
      return { action: "monitor", rawAction, missing: false };
    default:
      return { action: "other", rawAction, missing: false };
  }
}

function parseNetworkToken(token: string): FmcNetworkSelector {
  const trimmed = token.trim();
  const lower = trimmed.toLowerCase();
  if (lower === "any") {
    return { kind: "any", label: trimmed, family: "all" };
  }
  if (lower === "any-ipv4" || trimmed === "0.0.0.0/0") {
    return { kind: "any", label: trimmed, family: "ipv4" };
  }
  if (lower === "any-ipv6" || trimmed === "::/0") {
    return { kind: "any", label: trimmed, family: "ipv6" };
  }
  if (trimmed.includes("/")) {
    const parsed = parseCidr(trimmed);
    if (typeof parsed !== "string") {
      return { kind: "cidr", cidr: trimmed };
    }
    return { kind: "named_object", name: trimmed };
  }
  try {
    const ip = normalizeIp(trimmed);
    if (!ip.includes(":")) {
      return { kind: "cidr", cidr: `${ip}/32`, label: trimmed };
    }
  } catch {
    // Not a literal IP; treat as an unexpanded FMC network object name.
  }
  return { kind: "named_object", name: trimmed };
}

function parseNetworkField(
  flatValue: unknown,
  literalValues: unknown,
  objectNames: unknown,
): FmcNetworkSelector {
  const tokens = [
    ...asArray(flatValue),
    ...asArray(literalValues),
    ...asArray(objectNames),
  ];
  if (!tokens.length) {
    return { kind: "named_object", name: "unparsed" };
  }
  const items = tokens.map(parseNetworkToken);
  if (items.length === 1) return items[0];
  return { kind: "list", items };
}

function parsePortToken(
  token: string,
  fallbackProto?: string,
): FmcPortSelector {
  const trimmed = token.trim();
  if (!trimmed || trimmed.toLowerCase() === "any") {
    return { kind: "any" };
  }
  const protoPrefix = /^(tcp|udp|sctp|icmp)\/(.+)$/i.exec(trimmed);
  const protoText = (protoPrefix?.[1] ?? fallbackProto ?? "any").toLowerCase();
  const portExpr = (protoPrefix?.[2] ?? trimmed).trim();
  const protocol: "tcp" | "udp" | "sctp" | "icmp" | "any" =
    protoText === "tcp" ||
    protoText === "udp" ||
    protoText === "sctp" ||
    protoText === "icmp"
      ? protoText
      : "any";

  if (portExpr.toLowerCase() === "any") {
    return { kind: "port", protocol, from: 1, to: 65535, label: trimmed };
  }
  const rangeMatch = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(portExpr);
  if (rangeMatch) {
    const from = Number(rangeMatch[1]);
    const to = rangeMatch[2] ? Number(rangeMatch[2]) : from;
    if (
      Number.isInteger(from) &&
      Number.isInteger(to) &&
      from >= 1 &&
      to <= 65535 &&
      from <= to
    ) {
      return { kind: "port", protocol, from, to, label: trimmed };
    }
  }
  return { kind: "named_port", name: trimmed };
}

function parsePortField(
  flatPorts: unknown,
  literalPorts: unknown,
  literalProtocols: unknown,
  objectNames: unknown,
  fallbackProtocol: unknown,
): FmcPortSelector {
  const protoDefault = asArray(fallbackProtocol)[0];
  const litPorts = asArray(literalPorts);
  const litProtos = asArray(literalProtocols);
  const items: FmcPortSelector[] = [];

  for (const token of asArray(flatPorts)) {
    items.push(parsePortToken(token, protoDefault));
  }
  for (let i = 0; i < litPorts.length; i++) {
    items.push(parsePortToken(litPorts[i], litProtos[i] ?? protoDefault));
  }
  for (const name of asArray(objectNames)) {
    items.push(
      name.toLowerCase() === "any"
        ? { kind: "any" }
        : { kind: "named_port", name },
    );
  }

  if (!items.length) {
    if (protoDefault && protoDefault.toLowerCase() !== "any") {
      return parsePortToken("any", protoDefault);
    }
    return { kind: "any" };
  }
  return items.length === 1 ? items[0] : { kind: "list", items };
}

function parseBool(value: unknown, defaultValue: boolean): boolean {
  if (typeof value === "boolean") return value;
  if (value === 1 || value === "1" || value === "true" || value === "True") {
    return true;
  }
  if (value === 0 || value === "0" || value === "false" || value === "False") {
    return false;
  }
  return defaultValue;
}

function parseNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && /^\d+(?:\.\d+)?$/.test(value.trim())) {
    return Number(value.trim());
  }
  return undefined;
}

function extractNestedNames(container: unknown): string[] {
  if (!isObject(container) || !Array.isArray(container.objects)) return [];
  return container.objects
    .filter((item): item is Record<string, unknown> => isObject(item))
    .map((item) => item.name)
    .filter(
      (name): name is string =>
        typeof name === "string" && name.trim().length > 0,
    );
}

function extractNestedLiterals(container: unknown): string[] {
  if (!isObject(container) || !Array.isArray(container.literals)) return [];
  return container.literals
    .filter((item): item is Record<string, unknown> => isObject(item))
    .map((item) => item.value)
    .filter(
      (val): val is string => typeof val === "string" && val.trim().length > 0,
    );
}

function extractNestedPortLiterals(container: unknown): {
  ports: string[];
  protocols: string[];
} {
  if (!isObject(container) || !Array.isArray(container.literals)) {
    return { ports: [], protocols: [] };
  }
  const ports: string[] = [];
  const protocols: string[] = [];
  for (const item of container.literals) {
    if (!isObject(item)) continue;
    const port =
      typeof item.port === "string" || typeof item.port === "number"
        ? String(item.port).trim()
        : "";
    const proto =
      typeof item.protocol === "string" ? item.protocol.trim() : "any";
    if (port) {
      ports.push(port);
      protocols.push(proto);
    } else if (proto && proto.toLowerCase() !== "any") {
      ports.push("any");
      protocols.push(proto);
    }
  }
  return { ports, protocols };
}

/** Collapse identical Splunk multivalue fields; conflicting values stay unknown. */
function firstMatchingText(value: unknown, max: number): string | undefined {
  const candidates = Array.isArray(value) ? value : [value];
  const texts = [
    ...new Set(
      candidates
        .map((item) =>
          typeof item === "string" || typeof item === "number"
            ? String(item).trim()
            : "",
        )
        .filter((item) => validText(item, max)),
    ),
  ];
  return texts.length === 1 ? texts[0] : undefined;
}

function parseEpochSeconds(value: unknown): number | undefined {
  const num = parseNumber(value);
  if (num !== undefined) return num;
  if (typeof value === "string" && value.trim().length >= 10) {
    const ms = Date.parse(value.trim());
    if (Number.isFinite(ms)) return ms / 1000;
  }
  return undefined;
}

function hasNonEmptyEntries(value: unknown): boolean {
  if (
    value === undefined ||
    value === null ||
    value === "" ||
    value === false ||
    value === 0 ||
    value === "0" ||
    value === "false"
  ) {
    return false;
  }
  if (typeof value === "string") {
    const trimmed = value.trim().toLowerCase();
    return trimmed.length > 0 && trimmed !== "any" && trimmed !== "none";
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return true;
  }
  if (Array.isArray(value)) {
    return value.some(hasNonEmptyEntries);
  }
  if (isObject(value)) {
    return Object.values(value).some(hasNonEmptyEntries);
  }
  return false;
}

function hasRestrictedSourcePorts(raw: Record<string, unknown>): boolean {
  const tokens = [
    ...asArray(raw.source_ports),
    ...asArray(raw["sourcePorts.objects{}.name"]),
    ...extractNestedNames(raw.sourcePorts),
  ];
  if (tokens.some((t) => t.trim().toLowerCase() !== "any")) {
    return true;
  }
  const nestedPorts = extractNestedPortLiterals(raw.sourcePorts);
  const litPorts = [
    ...asArray(raw["sourcePorts.literals{}.port"]),
    ...nestedPorts.ports,
  ];
  const litProtos = [
    ...asArray(raw["sourcePorts.literals{}.protocol"]),
    ...nestedPorts.protocols,
  ];
  if (
    litPorts.some((p) => {
      const lower = p.trim().toLowerCase();
      return lower !== "any" && lower !== "1-65535";
    })
  ) {
    return true;
  }
  if (
    litProtos.some((p) => p.trim().toLowerCase() !== "any") &&
    (litPorts.length > 0 || tokens.length > 0)
  ) {
    return true;
  }
  return false;
}

/**
 * Detect match conditions present on the rule that Atlas does not evaluate
 * (applications, URLs, users/ISE, SGTs, VLAN tags, source ports, time ranges).
 * Intrusion and file policies (`ipsPolicy`, `filePolicy`) do not alter packet
 * match selection and are intentionally excluded.
 */
function detectUnmodelledConditions(raw: Record<string, unknown>): string[] {
  const conditions = new Set<string>();

  if (
    hasNonEmptyEntries(raw.applications) ||
    hasNonEmptyEntries(raw.application_filters) ||
    hasNonEmptyEntries(raw["applications.applications{}.name"]) ||
    hasNonEmptyEntries(raw["applications.applicationFilters{}.name"]) ||
    hasNonEmptyEntries(raw["applications.inlineApplicationFilters{}.name"])
  ) {
    conditions.add("applications");
  }

  if (
    parseBool(raw.adm_has_url_condition, false) ||
    hasNonEmptyEntries(raw.urls) ||
    hasNonEmptyEntries(raw.url_categories) ||
    hasNonEmptyEntries(raw["urls.objects{}.name"]) ||
    hasNonEmptyEntries(raw["urls.literals{}.url"]) ||
    hasNonEmptyEntries(raw["urls.urlCategoriesWithReputation{}.category.name"])
  ) {
    conditions.add("urls");
  }

  if (
    parseBool(raw.adm_has_user_condition, false) ||
    hasNonEmptyEntries(raw.users) ||
    hasNonEmptyEntries(raw.user) ||
    hasNonEmptyEntries(raw.src_user) ||
    hasNonEmptyEntries(raw.dest_user) ||
    hasNonEmptyEntries(raw.sourceUsers) ||
    hasNonEmptyEntries(raw.destinationUsers) ||
    hasNonEmptyEntries(raw.iseAttributes) ||
    hasNonEmptyEntries(raw.ise_attributes) ||
    hasNonEmptyEntries(raw["users.objects{}.name"]) ||
    hasNonEmptyEntries(raw["users.users{}.name"]) ||
    hasNonEmptyEntries(raw["users.groups{}.name"]) ||
    hasNonEmptyEntries(raw["sourceUsers.users{}.name"]) ||
    hasNonEmptyEntries(raw["destinationUsers.users{}.name"]) ||
    hasNonEmptyEntries(raw["iseAttributes.objects{}.name"])
  ) {
    conditions.add("users_ise");
  }

  if (
    hasNonEmptyEntries(raw.sgt) ||
    hasNonEmptyEntries(raw.source_sgt) ||
    hasNonEmptyEntries(raw.destination_sgt) ||
    hasNonEmptyEntries(raw.security_group_tags) ||
    hasNonEmptyEntries(raw.sourceSecurityGroupTags) ||
    hasNonEmptyEntries(raw.destinationSecurityGroupTags) ||
    hasNonEmptyEntries(raw["sourceSecurityGroupTags.objects{}.name"]) ||
    hasNonEmptyEntries(raw["destinationSecurityGroupTags.objects{}.name"])
  ) {
    conditions.add("sgt");
  }

  if (
    hasNonEmptyEntries(raw.vlan_tags) ||
    hasNonEmptyEntries(raw.vlanTags) ||
    hasNonEmptyEntries(raw["vlanTags.objects{}.name"]) ||
    hasNonEmptyEntries(raw["vlanTags.literals{}.startTag"]) ||
    hasNonEmptyEntries(raw["vlanTags.literals{}.endTag"])
  ) {
    conditions.add("vlan_tags");
  }

  if (hasRestrictedSourcePorts(raw)) {
    conditions.add("source_ports");
  }

  if (
    hasNonEmptyEntries(raw.time_range) ||
    hasNonEmptyEntries(raw.time_ranges) ||
    hasNonEmptyEntries(raw.timeRangeObjects) ||
    hasNonEmptyEntries(raw["timeRangeObjects{}.name"])
  ) {
    conditions.add("time_ranges");
  }

  for (const extra of [
    ...asArray(raw.unmodelled_conditions),
    ...asArray(raw.unmodelledConditions),
  ]) {
    if (validText(extra, 64)) {
      conditions.add(extra);
    }
  }

  return [...conditions];
}

function normalizeSingleRuleRow(
  raw: Record<string, unknown>,
  fallbackIndex: number,
  options: { fromOrderedArray?: boolean } = {},
): {
  rule?: FmcPolicyRule;
  warnings: string[];
  rejectedReason?: string;
} {
  const warnings: string[] = [];
  const policyId =
    firstMatchingText(raw.policy_id, 255) ?? firstMatchingText(raw.id, 255);
  const policyName =
    firstMatchingText(raw.policy_name, 255) ?? firstMatchingText(raw.name, 255);
  const ruleId =
    firstMatchingText(raw.rule_id, 255) ?? firstMatchingText(raw.id, 255);
  const ruleName =
    firstMatchingText(raw.rule_name, 255) ?? firstMatchingText(raw.name, 255);

  const hasExplicitRuleIdentity =
    raw.rule_id !== undefined ||
    raw.rule_name !== undefined ||
    raw.action !== undefined;
  if (!hasExplicitRuleIdentity) {
    return {
      warnings,
      rejectedReason:
        "Policy row lacked rule_id, rule_name, and rule action (not a rule record).",
    };
  }

  if (!policyName && !ruleName) {
    return {
      warnings,
      rejectedReason: "FMC policy row lacked both policy_name and rule_name.",
    };
  }

  const { action, rawAction, missing } = normalizeAction(raw.action);
  if (missing && !ruleName && !ruleId) {
    return {
      warnings,
      rejectedReason: "FMC policy row lacked both rule name/id and action.",
    };
  }

  let actionReason: string | undefined;
  if (missing) {
    actionReason = `Rule "${ruleName ?? ruleId ?? `rule-${fallbackIndex}`}" is missing an action; marked action="other" (fail-closed).`;
    warnings.push(actionReason);
  } else if (action === "other") {
    actionReason = `Rule "${ruleName ?? ruleId ?? `rule-${fallbackIndex}`}" has unrecognized action "${rawAction}"; marked action="other" (fail-closed).`;
    warnings.push(actionReason);
  }

  const explicitRuleIndex = parseNumber(raw.rule_index ?? raw.ruleIndex);
  const unordered =
    explicitRuleIndex === undefined && options.fromOrderedArray !== true;
  const ruleIndex = explicitRuleIndex ?? fallbackIndex;
  if (unordered) {
    warnings.push(
      `Rule "${ruleName ?? ruleId ?? `rule-${fallbackIndex}`}" in policy "${policyName ?? policyId ?? "unnamed-policy"}" is missing rule_index; marked unordered (policy evaluation fails closed to unknown_placement).`,
    );
  }

  const nestedDestPorts = extractNestedPortLiterals(raw.destinationPorts);
  const unmodelledConditions = detectUnmodelledConditions(raw);
  const section = firstMatchingText(raw.section, 64);
  const authority = firstMatchingText(raw.host, 255);
  const receiptTime = parseEpochSeconds(raw._time);
  const indexedTime = parseEpochSeconds(raw._indextime);

  return {
    warnings,
    rule: {
      policyId: policyId ?? policyName ?? `policy-${fallbackIndex}`,
      policyName: policyName ?? policyId ?? "unnamed-policy",
      ruleId: ruleId ?? ruleName ?? `rule-${ruleIndex}`,
      ruleName: ruleName ?? ruleId ?? `rule-${ruleIndex}`,
      ruleIndex,
      ...(unordered ? { unordered: true } : {}),
      ...(section ? { section } : {}),
      enabled: parseBool(raw.enabled, true),
      action,
      rawAction,
      ...(actionReason ? { actionReason } : {}),
      sourceZones: [
        ...asArray(raw.source_zones),
        ...asArray(raw["sourceZones.objects{}.name"]),
        ...extractNestedNames(raw.sourceZones),
      ],
      destinationZones: [
        ...asArray(raw.destination_zones),
        ...asArray(raw["destinationZones.objects{}.name"]),
        ...extractNestedNames(raw.destinationZones),
      ],
      source: parseNetworkField(
        raw.source_networks,
        [
          ...asArray(raw["sourceNetworks.literals{}.value"]),
          ...extractNestedLiterals(raw.sourceNetworks),
        ],
        [
          ...asArray(raw["sourceNetworks.objects{}.name"]),
          ...extractNestedNames(raw.sourceNetworks),
        ],
      ),
      destination: parseNetworkField(
        raw.destination_networks,
        [
          ...asArray(raw["destinationNetworks.literals{}.value"]),
          ...extractNestedLiterals(raw.destinationNetworks),
        ],
        [
          ...asArray(raw["destinationNetworks.objects{}.name"]),
          ...extractNestedNames(raw.destinationNetworks),
        ],
      ),
      ports: parsePortField(
        raw.destination_ports,
        [
          ...asArray(raw["destinationPorts.literals{}.port"]),
          ...nestedDestPorts.ports,
        ],
        [
          ...asArray(raw["destinationPorts.literals{}.protocol"]),
          ...nestedDestPorts.protocols,
        ],
        [
          ...asArray(raw["destinationPorts.objects{}.name"]),
          ...extractNestedNames(raw.destinationPorts),
        ],
        raw.protocol,
      ),
      ...(unmodelledConditions.length > 0 ? { unmodelledConditions } : {}),
      ...(raw.log_begin !== undefined
        ? { logBegin: parseBool(raw.log_begin, false) }
        : {}),
      ...(raw.log_end !== undefined
        ? { logEnd: parseBool(raw.log_end, false) }
        : {}),
      basis: FMC_POLICY_BASIS,
      isObservedEnforcement: false,
      runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
      intentLabel: FMC_POLICY_INTENT_LABEL,
      ...(authority ? { authority } : {}),
      ...(receiptTime !== undefined ? { receiptTime } : {}),
      ...(indexedTime !== undefined ? { indexedTime } : {}),
    },
  };
}

const RULES_MV_PREFIX = "rules{}.";
/**
 * Scalar per-rule columns: one value per rule, so index i is rule i. Nested
 * columns (e.g. `rules{}.sourceNetworks.literals{}.value`) hold one value per
 * nested object across all rules and can never be attributed to a rule.
 */
const CORE_RULE_MV_SUFFIXES = new Set([
  "id",
  "name",
  "ruleIndex",
  "rule_index",
  "action",
  "enabled",
  "section",
]);

const FLATTENED_CONDITIONS_UNMODELLED = "flattened_rule_conditions";

function hasFlattenedRulesColumns(row: Record<string, unknown>): boolean {
  return Object.keys(row).some((key) => {
    if (!key.startsWith(RULES_MV_PREFIX)) return false;
    const val = row[key];
    return val !== undefined && val !== null && val !== "";
  });
}

function toFlattenedColumnArray(
  value: unknown,
  isCore: boolean,
): string[] | undefined {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }
  if (Array.isArray(value)) {
    if (value.length === 0 && !isCore) return undefined;
    return value.map((item) =>
      item === undefined || item === null ? "" : String(item).trim(),
    );
  }
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return [String(value).trim()];
  }
  return undefined;
}

function ruleSignature(rule: FmcPolicyRule): string {
  return JSON.stringify({
    ruleIndex: rule.ruleIndex,
    unordered: Boolean(rule.unordered),
    section: rule.section ?? "",
    enabled: rule.enabled,
    action: rule.action,
    rawAction: rule.rawAction,
    sourceZones: rule.sourceZones,
    destinationZones: rule.destinationZones,
    source: rule.source,
    destination: rule.destination,
    ports: rule.ports,
    unmodelledConditions: rule.unmodelledConditions ?? [],
  });
}

function snapshotSortOrder(
  a: { receiptTime?: number; indexedTime?: number; rowOrder: number },
  b: { receiptTime?: number; indexedTime?: number; rowOrder: number },
): number {
  const ta = a.receiptTime ?? a.indexedTime ?? -Infinity;
  const tb = b.receiptTime ?? b.indexedTime ?? -Infinity;
  if (ta !== tb) return ta - tb;
  const ia = a.indexedTime ?? -Infinity;
  const ib = b.indexedTime ?? -Infinity;
  if (ia !== ib) return ia - ib;
  // Splunk returns newest first, so the lower row order is the newer row.
  return b.rowOrder - a.rowOrder;
}

/**
 * Parse `cisco:sfw:policy` rows returned by Splunk or synthetic fixtures into
 * normalized `FmcPolicyRule` records. Never labels snapshots as enforcement.
 */
export function parseFmcPolicyRows(
  rows: readonly Record<string, unknown>[],
  options: { maxRows?: number; schemaQualified?: boolean } = {},
): {
  rules: FmcPolicyRule[];
  metadata: FmcPolicySnapshotMetadata;
  rejected: number;
  warnings: string[];
} {
  const maxRows = options.maxRows ?? FMC_POLICY_DEFAULT_MAX_ROWS;
  const truncated = rows.length > maxRows;
  const bounded = rows.slice(0, maxRows);
  const warnings: string[] = [];
  let rejected = 0;

  interface SnapshotBatch {
    snapshotKey: string;
    policyName: string;
    authority?: string;
    receiptTime?: number;
    indexedTime?: number;
    rowOrder: number;
    rules: FmcPolicyRule[];
    warnings: string[];
  }

  interface RuleCandidate {
    rule: FmcPolicyRule;
    rowOrder: number;
    warnings: string[];
  }

  const snapshotBatches: SnapshotBatch[] = [];
  const flatCandidates: RuleCandidate[] = [];

  bounded.forEach((row, index) => {
    if (!isObject(row)) {
      rejected += 1;
      return;
    }

    const rowAuthority = firstMatchingText(row.host, 255);
    const rowReceiptTime = parseEpochSeconds(row._time);
    const rowIndexedTime = parseEpochSeconds(row._indextime);
    const rawBytes = parseNumber(
      Array.isArray(row.adm_event_bytes)
        ? row.adm_event_bytes[0]
        : row.adm_event_bytes,
    );
    const incompleteReason =
      rawBytes !== undefined && rawBytes > FMC_SPATH_EXTRACTION_CUTOFF_BYTES
        ? `event is ${rawBytes} bytes, beyond the ${FMC_SPATH_EXTRACTION_CUTOFF_BYTES}-byte spath extraction_cutoff`
        : undefined;
    const markIncomplete = (rules: FmcPolicyRule[]): FmcPolicyRule[] =>
      incompleteReason
        ? rules.map((r) => ({
            ...r,
            snapshotIncompleteReason: incompleteReason,
          }))
        : rules;
    if (incompleteReason) {
      const label =
        firstMatchingText(row.name, 255) ??
        firstMatchingText(row.policy_name, 255) ??
        `row ${index + 1}`;
      warnings.push(
        `FMC policy event "${label}" ${incompleteReason}; rules may be missing, so the policy fails closed to unknown_placement.`,
      );
    }

    if (Array.isArray(row.rules)) {
      const policyId =
        firstMatchingText(row.id, 255) ??
        firstMatchingText(row.policy_id, 255) ??
        `policy-${index + 1}`;
      const policyName =
        firstMatchingText(row.name, 255) ??
        firstMatchingText(row.policy_name, 255) ??
        policyId;
      const batchRules: FmcPolicyRule[] = [];
      const batchWarnings: string[] = [];
      for (let i = 0; i < row.rules.length; i++) {
        const nested = row.rules[i];
        if (!isObject(nested)) {
          rejected += 1;
          continue;
        }
        const merged: Record<string, unknown> = {
          ...nested,
          policy_id: policyId,
          policy_name: policyName,
          rule_id: nested.id ?? nested.rule_id,
          rule_name: nested.name ?? nested.rule_name,
          host: row.host,
          _time: row._time,
          _indextime: row._indextime,
          ...(nested.adm_has_url_condition === undefined &&
          row.adm_has_url_condition !== undefined
            ? { adm_has_url_condition: row.adm_has_url_condition }
            : {}),
          ...(nested.adm_has_user_condition === undefined &&
          row.adm_has_user_condition !== undefined
            ? { adm_has_user_condition: row.adm_has_user_condition }
            : {}),
        };
        const normalized = normalizeSingleRuleRow(merged, i + 1, {
          fromOrderedArray: true,
        });
        batchWarnings.push(...normalized.warnings);
        if (normalized.rule) batchRules.push(normalized.rule);
        else rejected += 1;
      }
      snapshotBatches.push({
        snapshotKey: `${rowAuthority ?? ""}\u0000${policyId}`,
        policyName,
        authority: rowAuthority,
        receiptTime: rowReceiptTime,
        indexedTime: rowIndexedTime,
        rowOrder: index,
        rules: markIncomplete(batchRules),
        warnings: batchWarnings,
      });
      return;
    }

    if (hasFlattenedRulesColumns(row)) {
      const policyId =
        firstMatchingText(row.id, 255) ??
        firstMatchingText(row.policy_id, 255) ??
        `policy-${index + 1}`;
      const policyName =
        firstMatchingText(row.name, 255) ??
        firstMatchingText(row.policy_name, 255) ??
        policyId;

      const columns: Array<{ suffix: string; values: string[] }> = [];
      let nestedColumns = 0;
      for (const [key, val] of Object.entries(row)) {
        if (!key.startsWith(RULES_MV_PREFIX)) continue;
        const suffix = key.slice(RULES_MV_PREFIX.length);
        const isCore = CORE_RULE_MV_SUFFIXES.has(suffix);
        const arr = toFlattenedColumnArray(val, isCore);
        if (arr === undefined) continue;
        if (isCore) columns.push({ suffix, values: arr });
        else nestedColumns += 1;
      }

      if (!columns.length) {
        rejected += 1;
        warnings.push(
          `Rejected FMC policy event "${policyName}": flattened rules{}.* had no per-rule id/name/index/action/enabled columns.`,
        );
        return;
      }

      const coreCol = columns[0];
      const expectedCount = coreCol.values.length;
      const mismatched = columns.find((c) => c.values.length !== expectedCount);
      if (expectedCount === 0 || mismatched) {
        rejected += 1;
        const detail = mismatched
          ? `column "rules{}.${mismatched.suffix}" length (${mismatched.values.length}) disagrees with "rules{}.${coreCol.suffix}" (${expectedCount})`
          : `rule count is 0`;
        warnings.push(
          `Rejected FMC policy event "${policyName}": flattened rules{}.* arrays are misaligned (${detail}).`,
        );
        return;
      }

      const batchRules: FmcPolicyRule[] = [];
      const batchWarnings: string[] = [];
      for (let i = 0; i < expectedCount; i++) {
        const merged: Record<string, unknown> = {
          policy_id: policyId,
          policy_name: policyName,
          host: row.host,
          _time: row._time,
          _indextime: row._indextime,
          ...(row.adm_has_url_condition !== undefined
            ? { adm_has_url_condition: row.adm_has_url_condition }
            : {}),
          ...(row.adm_has_user_condition !== undefined
            ? { adm_has_user_condition: row.adm_has_user_condition }
            : {}),
        };
        for (const col of columns) {
          const val = col.values[i];
          if (col.suffix === "id") merged.rule_id = val;
          else if (col.suffix === "name") merged.rule_name = val;
          else merged[col.suffix] = val;
        }
        merged.unmodelled_conditions = FLATTENED_CONDITIONS_UNMODELLED;
        const normalized = normalizeSingleRuleRow(merged, i + 1, {
          fromOrderedArray: false,
        });
        batchWarnings.push(...normalized.warnings);
        if (normalized.rule) batchRules.push(normalized.rule);
        else rejected += 1;
      }
      batchWarnings.push(
        `FMC policy event "${policyName}" was flattened to rules{}.* columns; rule match conditions${nestedColumns ? ` (${nestedColumns} nested column(s))` : ""} cannot be attributed per rule and are treated as unknown.`,
      );

      snapshotBatches.push({
        snapshotKey: `${rowAuthority ?? ""}\u0000${policyId}`,
        policyName,
        authority: rowAuthority,
        receiptTime: rowReceiptTime,
        indexedTime: rowIndexedTime,
        rowOrder: index,
        rules: markIncomplete(batchRules),
        warnings: batchWarnings,
      });
      return;
    }

    const normalized = normalizeSingleRuleRow(row, index + 1, {
      fromOrderedArray: false,
    });
    if (normalized.rule) {
      flatCandidates.push({
        rule: markIncomplete([normalized.rule])[0],
        rowOrder: index,
        warnings: normalized.warnings,
      });
    } else {
      rejected += 1;
      if (normalized.rejectedReason) {
        warnings.push(...normalized.warnings);
      }
    }
  });

  // Deduplicate policy-level snapshots per (authority, policyId) by event time.
  const batchesByPolicy = new Map<string, SnapshotBatch[]>();
  for (const batch of snapshotBatches) {
    const list = batchesByPolicy.get(batch.snapshotKey) ?? [];
    list.push(batch);
    batchesByPolicy.set(batch.snapshotKey, list);
  }

  const differingSnapshotWarnings = new Set<string>();
  const keptSnapshotCandidates: RuleCandidate[] = [];

  for (const group of batchesByPolicy.values()) {
    group.sort(snapshotSortOrder);
    const latest = group[group.length - 1];
    const latestSig = JSON.stringify(
      latest.rules.map((r) => [r.ruleId, ruleSignature(r)]),
    );
    if (group.length > 1) {
      const differs = group.some(
        (other) =>
          JSON.stringify(
            other.rules.map((r) => [r.ruleId, ruleSignature(r)]),
          ) !== latestSig,
      );
      if (differs) {
        const authLabel = latest.authority ? `${latest.authority} / ` : "";
        differingSnapshotWarnings.add(
          `Multiple differing FMC policy snapshots were present for ${authLabel}"${latest.policyName}" in the window; kept only the latest snapshot.`,
        );
      }
    }
    for (const rule of latest.rules) {
      keptSnapshotCandidates.push({
        rule,
        rowOrder: latest.rowOrder,
        warnings: latest.warnings,
      });
    }
    if (latest.warnings.length) {
      for (const w of latest.warnings) {
        if (!warnings.includes(w)) warnings.push(w);
      }
    }
  }

  // Deduplicate all rules by (authority, policyId, ruleId) keeping latest by event time.
  const dedupedByRuleKey = new Map<
    string,
    { best: RuleCandidate; differing: boolean }
  >();
  for (const cand of [...keptSnapshotCandidates, ...flatCandidates]) {
    const r = cand.rule;
    const key = `${r.authority ?? ""}\u0000${r.policyId}\u0000${r.ruleId}`;
    const existing = dedupedByRuleKey.get(key);
    if (!existing) {
      dedupedByRuleKey.set(key, { best: cand, differing: false });
      continue;
    }
    const prevSig = ruleSignature(existing.best.rule);
    const nextSig = ruleSignature(r);
    const differing = existing.differing || prevSig !== nextSig;
    const order = snapshotSortOrder(
      {
        receiptTime: existing.best.rule.receiptTime,
        indexedTime: existing.best.rule.indexedTime,
        rowOrder: existing.best.rowOrder,
      },
      {
        receiptTime: r.receiptTime,
        indexedTime: r.indexedTime,
        rowOrder: cand.rowOrder,
      },
    );
    dedupedByRuleKey.set(key, {
      best: order <= 0 ? cand : existing.best,
      differing,
    });
  }

  const rules: FmcPolicyRule[] = [];
  for (const { best, differing } of dedupedByRuleKey.values()) {
    rules.push(best.rule);
    for (const w of best.warnings) {
      if (!warnings.includes(w)) warnings.push(w);
    }
    if (differing) {
      const authLabel = best.rule.authority ? `${best.rule.authority} / ` : "";
      differingSnapshotWarnings.add(
        `Multiple differing FMC policy snapshots were present for ${authLabel}"${best.rule.policyName}" in the window; kept only the latest rules by event time.`,
      );
    }
  }

  for (const w of differingSnapshotWarnings) {
    warnings.push(w);
  }

  if (truncated) {
    warnings.push(
      `FMC policy snapshot exceeded ${maxRows} rows; results are truncated and incomplete.`,
    );
  }
  if (rejected > 0) {
    warnings.push(
      `${rejected} FMC policy row(s) lacked required policy/rule/action fields and were rejected.`,
    );
  }
  if (options.schemaQualified !== true) {
    warnings.push(
      "adm_fmc_policy_schema_qualified=0: schema is not qualified on the target deployment.",
    );
  }

  return {
    rules,
    metadata: {
      basis: FMC_POLICY_BASIS,
      isObservedEnforcement: false,
      runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
      sourcetype: FMC_POLICY_SOURCETYPE,
      snapshotLabel: FMC_POLICY_INTENT_LABEL,
      collectionCaveat: COLLECTION_CAVEAT,
      schemaQualified: options.schemaQualified === true,
      truncated,
    },
    rejected,
    warnings,
  };
}
