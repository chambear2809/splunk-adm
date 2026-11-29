/**
 * FMC Access Control Policy (`cisco:sfw:policy`) intent model.
 *
 * Every snapshot and evaluation output in this module represents **configured
 * intent**, never observed packet enforcement. Runtime enforcement belongs to
 * separate telemetry such as `cisco:sfw:estreamer` or FTD syslog.
 * Nothing here applies, modifies, or transmits firewall policy.
 */

export const FMC_POLICY_SOURCETYPE = "cisco:sfw:policy" as const;
export const FMC_ESTREAMER_SOURCETYPE = "cisco:sfw:estreamer" as const;
export const FMC_POLICY_BASIS = "configured_intent" as const;
export const FMC_POLICY_INTENT_LABEL =
  "Configured policy intent (cisco:sfw:policy) — not observed packet enforcement" as const;

export type EndpointPlacement = "inside" | "outside" | "unknown";

export type FmcAddressFamily = "ipv4" | "ipv6" | "all";

export type FmcRuleAction = "allow" | "trust" | "deny" | "monitor" | "other";

export type FmcNetworkSelector =
  | { kind: "any"; label: string; family?: FmcAddressFamily }
  | { kind: "cidr"; cidr: string; label?: string }
  | {
      kind: "named_object";
      name: string;
      /** Populated only if the snapshot explicitly expanded the object to IPv4 CIDRs. */
      resolvedCidrs?: readonly string[];
    }
  | { kind: "list"; items: readonly FmcNetworkSelector[] };

export type FmcPortSelector =
  | { kind: "any" }
  | {
      kind: "port";
      protocol: "tcp" | "udp" | "sctp" | "icmp" | "any";
      from: number;
      to: number;
      label?: string;
    }
  | { kind: "named_port"; name: string }
  | { kind: "list"; items: readonly FmcPortSelector[] };

export interface FmcPolicyRule {
  policyId: string;
  policyName: string;
  ruleId: string;
  ruleName: string;
  /** Ordinal position within the policy (smaller index evaluates first). */
  ruleIndex: number;
  /** True when `rule_index`/`ruleIndex` was missing on a flat/unordered rule row. */
  unordered?: boolean;
  /** Set when the policy snapshot this rule came from may be missing rules (e.g. spath extraction cutoff); the whole policy fails closed. */
  snapshotIncompleteReason?: string;
  section?: string;
  enabled: boolean;
  action: FmcRuleAction;
  rawAction: string;
  /** Fail-closed reason when `action` is missing or unrecognized (`other`). */
  actionReason?: string;
  sourceZones: readonly string[];
  destinationZones: readonly string[];
  source: FmcNetworkSelector;
  destination: FmcNetworkSelector;
  ports: FmcPortSelector;
  /** Match conditions present on the rule that Atlas does not evaluate (e.g. applications, urls, users_ise, sgt, vlan_tags, source_ports, time_ranges). */
  unmodelledConditions?: readonly string[];
  logBegin?: boolean;
  logEnd?: boolean;
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  runtimeEnforcementSource: typeof FMC_ESTREAMER_SOURCETYPE;
  intentLabel: string;
  authority?: string;
  receiptTime?: number;
  indexedTime?: number;
}

export interface FmcPolicySnapshotMetadata {
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  runtimeEnforcementSource: typeof FMC_ESTREAMER_SOURCETYPE;
  sourcetype: typeof FMC_POLICY_SOURCETYPE;
  snapshotLabel: string;
  collectionCaveat: string;
  schemaQualified: boolean;
  truncated: boolean;
}

export interface FmcPolicySearchOptions {
  index: string | readonly string[];
  earliest: number;
  latest: number;
  maxRows?: number;
  policyName?: string;
  authorities?: readonly string[];
  /** Explicit schema qualification gate (`adm_fmc_policy_schema_qualified`). */
  schemaQualified?: boolean;
}

export interface FmcConversationInput {
  id?: string;
  sourceAddresses?: readonly string[];
  destinationAddresses?: readonly string[];
  /** Compatibility with Move Group `PlannerConversation` / `DependencyEdge`. */
  client?: string;
  server?: string;
  sourceUnresolved?: boolean;
  destinationUnresolved?: boolean;
  sourceLabel?: string;
  destinationLabel?: string;
  protocol?: string;
  transport?: string;
  port?: number;
  server_port?: number;
  directed?: boolean;
  direction_basis?: "initiator" | "port_rule" | "unknown";
  connections?: number;
  records?: number;
  count?: number;
  sourceZone?: string;
  destinationZone?: string;
  sourceZones?: readonly string[];
  destinationZones?: readonly string[];
  clientGroup?: string;
  serverGroup?: string;
  waveBlocker?: boolean;
  kind?: "wave_blocker" | "shared_service" | "outside_plan";
}

export interface NetworkPlacementResult {
  placement: EndpointPlacement;
  reason?: string;
}

export interface ShadowedRuleFinding {
  policyId: string;
  policyName: string;
  /** FMC host that served the snapshot; HA peers sharing a policy UUID stay separate. */
  authority?: string;
  ruleId: string;
  ruleName: string;
  ruleIndex: number;
  shadowedByRuleId: string;
  shadowedByRuleName: string;
  shadowedByRuleIndex: number;
  shadowedByAction: FmcRuleAction;
  ruleAction: FmcRuleAction;
  actionConflict: boolean;
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  reason: string;
}

export interface UnhitRuleFinding {
  policyId: string;
  policyName: string;
  /** FMC host that served the snapshot; HA peers sharing a policy UUID stay separate. */
  authority?: string;
  ruleId: string;
  ruleName: string;
  ruleIndex: number;
  action: FmcRuleAction;
  enabled: boolean;
  possibleMatches: number;
  shadowedByRuleId?: string;
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  reason: string;
}

export type BroadScopeKind =
  "any_source_and_destination" | "any_source" | "any_destination";

export interface OverlyBroadRuleFinding {
  policyId: string;
  policyName: string;
  /** FMC host that served the snapshot; HA peers sharing a policy UUID stay separate. */
  authority?: string;
  ruleId: string;
  ruleName: string;
  ruleIndex: number;
  action: FmcRuleAction;
  broadKind: BroadScopeKind;
  broadSource: boolean;
  broadDestination: boolean;
  broadPorts: boolean;
  severity: "critical" | "high" | "medium";
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  reason: string;
}

export type WaveBlockerReason =
  | "intent_deny"
  | "no_permit_intent"
  | "unknown_placement"
  | "broad_permit_masking";

export interface PreMigrationWaveBlockerFinding {
  conversationId: string;
  policyId?: string;
  policyName?: string;
  authority?: string;
  clientGroup?: string;
  serverGroup?: string;
  sourceAddresses: readonly string[];
  destinationAddresses: readonly string[];
  protocol?: string;
  port?: number;
  connections: number;
  blockerReason: WaveBlockerReason;
  severity: "blocker" | "warning";
  matchingRuleId?: string;
  matchingRuleName?: string;
  matchingAction?: FmcRuleAction;
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  runtimeEnforcementSource: typeof FMC_ESTREAMER_SOURCETYPE;
  explanation: string;
}

export interface FmcRuleEvaluationSummary {
  policyId: string;
  policyName: string;
  /** FMC host that served the snapshot; HA peers sharing a policy UUID stay separate. */
  authority?: string;
  ruleId: string;
  ruleName: string;
  ruleIndex: number;
  action: FmcRuleAction;
  enabled: boolean;
  matchedConversations: number;
  matchedConnections: number;
  possibleConversations: number;
  shadowed: boolean;
  overlyBroad: boolean;
}

export interface FmcConversationMatch {
  conversationId: string;
  policyId?: string;
  policyName?: string;
  authority?: string;
  outcome:
    "allow_intent" | "deny_intent" | "no_matching_rule" | "unknown_placement";
  sourcePlacement: EndpointPlacement;
  destinationPlacement: EndpointPlacement;
  matchingRuleId?: string;
  matchingRuleName?: string;
  matchingAction?: FmcRuleAction;
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  reason: string;
}

export interface FmcPerPolicyCoverageResult {
  policyId: string;
  policyName: string;
  /** FMC host that served the snapshot; HA peers sharing a policy UUID stay separate. */
  authority?: string;
  totalRules: number;
  enabledRules: number;
  shadowedRules: ShadowedRuleFinding[];
  unhitRules: UnhitRuleFinding[];
  overlyBroadRules: OverlyBroadRuleFinding[];
  waveBlockers: PreMigrationWaveBlockerFinding[];
  ruleSummaries: FmcRuleEvaluationSummary[];
  conversationMatches: FmcConversationMatch[];
  counts: {
    coveredByAllowIntent: number;
    coveredByDenyIntent: number;
    unknownPlacement: number;
    noMatchingRule: number;
  };
}

export interface FmcRuleEvaluationOptions {
  /** Optional policyId selector; when omitted, each policyId is evaluated independently. */
  policyId?: string;
}

export interface FmcRuleCoverageResult {
  basis: typeof FMC_POLICY_BASIS;
  isObservedEnforcement: false;
  runtimeEnforcementSource: typeof FMC_ESTREAMER_SOURCETYPE;
  snapshotLabel: string;
  caveats: string[];
  totalRules: number;
  enabledRules: number;
  totalConversations: number;
  shadowedRules: ShadowedRuleFinding[];
  unhitRules: UnhitRuleFinding[];
  overlyBroadRules: OverlyBroadRuleFinding[];
  waveBlockers: PreMigrationWaveBlockerFinding[];
  ruleSummaries: FmcRuleEvaluationSummary[];
  conversationMatches: FmcConversationMatch[];
  policyResults: FmcPerPolicyCoverageResult[];
  counts: {
    coveredByAllowIntent: number;
    coveredByDenyIntent: number;
    unknownPlacement: number;
    noMatchingRule: number;
  };
}
