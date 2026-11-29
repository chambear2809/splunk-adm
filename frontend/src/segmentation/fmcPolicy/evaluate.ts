import { normalizeIp } from "../../data/evidence";
import type { Graph, GraphNode } from "../../graph";
import type { MovePlan } from "../../ops/moveGroup";
import { parseCidr, type Cidr } from "../model";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_POLICY_BASIS,
  FMC_POLICY_INTENT_LABEL,
  type BroadScopeKind,
  type EndpointPlacement,
  type FmcConversationInput,
  type FmcConversationMatch,
  type FmcNetworkSelector,
  type FmcPerPolicyCoverageResult,
  type FmcPolicyRule,
  type FmcPortSelector,
  type FmcRuleAction,
  type FmcRuleCoverageResult,
  type FmcRuleEvaluationOptions,
  type FmcRuleEvaluationSummary,
  type NetworkPlacementResult,
  type OverlyBroadRuleFinding,
  type PreMigrationWaveBlockerFinding,
  type ShadowedRuleFinding,
  type UnhitRuleFinding,
} from "./types";

function ipv4Int(value: string): number | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value);
  if (!m) return undefined;
  let n = 0;
  for (const part of m.slice(1)) {
    if (part.length > 1 && part.startsWith("0")) return undefined;
    const octet = Number(part);
    if (octet > 255) return undefined;
    n = n * 256 + octet;
  }
  return n;
}

function inCidr(address: number, cidr: Cidr): boolean {
  const size = 2 ** (32 - cidr.prefix);
  return address >= cidr.network && address < cidr.network + size;
}

function cidrContains(outer: Cidr, inner: Cidr): boolean {
  if (outer.prefix > inner.prefix) return false;
  const outerSize = 2 ** (32 - outer.prefix);
  const innerSize = 2 ** (32 - inner.prefix);
  return (
    inner.network >= outer.network &&
    inner.network + innerSize <= outer.network + outerSize
  );
}

function canonicalIpv4List(addresses: readonly string[] | undefined): {
  ips: number[];
  unparseable?: string;
  hasIpv6: boolean;
} {
  if (!addresses || !addresses.length) {
    return { ips: [], hasIpv6: false };
  }
  const ips: number[] = [];
  let hasIpv6 = false;
  for (const raw of addresses) {
    try {
      const normalized = normalizeIp(raw);
      if (normalized.includes(":")) {
        hasIpv6 = true;
        continue;
      }
      const n = ipv4Int(normalized);
      if (n === undefined) return { ips, unparseable: raw, hasIpv6 };
      ips.push(n);
    } catch {
      return { ips, unparseable: raw, hasIpv6 };
    }
  }
  return { ips, hasIpv6 };
}

function inferAnyFamily(label: string): "ipv4" | "ipv6" | "all" {
  const lower = label.trim().toLowerCase();
  if (lower === "any-ipv4" || lower === "0.0.0.0/0") return "ipv4";
  if (lower === "any-ipv6" || lower === "::/0") return "ipv6";
  return "all";
}

function anySelectorFamily(
  selector: FmcNetworkSelector,
): "ipv4" | "ipv6" | "all" | undefined {
  if (selector.kind === "any") {
    return selector.family ?? inferAnyFamily(selector.label);
  }
  if (selector.kind === "cidr") {
    const parsed = parseCidr(selector.cidr);
    if (typeof parsed !== "string" && parsed.prefix === 0) {
      return "ipv4";
    }
  }
  return undefined;
}

/**
 * Three-valued endpoint placement (`inside` / `outside` / `unknown`) against an
 * FMC network selector. An endpoint that cannot be placed from collected
 * evidence stays `"unknown"`, never silently `"inside"` or `"outside"`.
 */
export function matchNetworkSelector(
  selector: FmcNetworkSelector,
  addresses: readonly string[] | undefined,
  options: { unresolved?: boolean } = {},
): NetworkPlacementResult {
  if (options.unresolved) {
    return {
      placement: "unknown",
      reason:
        "Endpoint identity is unresolved or ambiguous; cannot place endpoint.",
    };
  }
  if (!addresses || !addresses.length) {
    return {
      placement: "unknown",
      reason:
        "No address is recorded for this endpoint; cannot place endpoint.",
    };
  }
  const parsed = canonicalIpv4List(addresses);
  if (parsed.unparseable !== undefined) {
    return {
      placement: "unknown",
      reason: `Address ${parsed.unparseable} could not be parsed.`,
    };
  }

  switch (selector.kind) {
    case "any": {
      const hasV4 = parsed.ips.length > 0;
      const hasV6 = parsed.hasIpv6;
      if (!hasV4 && !hasV6) {
        return {
          placement: "unknown",
          reason: "No valid address is recorded for this endpoint.",
        };
      }
      const family = selector.family ?? inferAnyFamily(selector.label);
      if (family === "ipv4") {
        if (hasV4 && !hasV6) return { placement: "inside" };
        if (!hasV4 && hasV6) return { placement: "outside" };
        return {
          placement: "unknown",
          reason:
            "Endpoint has both IPv4 and IPv6 addresses against an IPv4-only Any selector.",
        };
      }
      if (family === "ipv6") {
        if (hasV6 && !hasV4) return { placement: "inside" };
        if (!hasV6 && hasV4) return { placement: "outside" };
        return {
          placement: "unknown",
          reason:
            "Endpoint has both IPv4 and IPv6 addresses against an IPv6-only Any selector.",
        };
      }
      return { placement: "inside" };
    }
    case "cidr": {
      const cidr = parseCidr(selector.cidr);
      if (typeof cidr === "string") {
        return { placement: "unknown", reason: cidr };
      }
      if (parsed.hasIpv6) {
        if (cidr.prefix === 0 && parsed.ips.length === 0) {
          return { placement: "outside" };
        }
        return {
          placement: "unknown",
          reason:
            "Endpoint has IPv6 address(es) against an IPv4 CIDR selector.",
        };
      }
      let inside = 0;
      for (const ip of parsed.ips) {
        if (inCidr(ip, cidr)) inside++;
      }
      if (inside === parsed.ips.length) return { placement: "inside" };
      if (inside === 0) return { placement: "outside" };
      return {
        placement: "unknown",
        reason: "Endpoint has addresses both inside and outside the CIDR.",
      };
    }
    case "named_object": {
      if (!selector.resolvedCidrs || !selector.resolvedCidrs.length) {
        return {
          placement: "unknown",
          reason: `FMC network object "${selector.name}" is not expanded to CIDRs in the policy snapshot.`,
        };
      }
      return matchNetworkSelector(
        {
          kind: "list",
          items: selector.resolvedCidrs.map((cidr) => ({ kind: "cidr", cidr })),
        },
        addresses,
        options,
      );
    }
    case "list": {
      if (!selector.items.length) {
        return {
          placement: "unknown",
          reason: "Empty network selector list.",
        };
      }
      const results = selector.items.map((item) =>
        matchNetworkSelector(item, addresses, options),
      );
      if (results.some((r) => r.placement === "inside")) {
        return { placement: "inside" };
      }
      const unknown = results.find((r) => r.placement === "unknown");
      if (unknown) {
        return unknown;
      }
      return { placement: "outside" };
    }
  }
}

/**
 * Three-valued L4 port/protocol match against an FMC port selector.
 */
export function matchPortSelector(
  selector: FmcPortSelector,
  protocol: string | undefined,
  port: number | undefined,
): NetworkPlacementResult {
  switch (selector.kind) {
    case "any":
      return { placement: "inside" };
    case "named_port":
      return {
        placement: "unknown",
        reason: `FMC port object "${selector.name}" is not expanded to protocol/port in the policy snapshot.`,
      };
    case "port": {
      const proto = protocol?.trim().toLowerCase();
      if (!proto) {
        return {
          placement: "unknown",
          reason: "Conversation transport protocol is unknown.",
        };
      }
      if (selector.protocol !== "any" && selector.protocol !== proto) {
        return { placement: "outside" };
      }
      if (selector.from === 1 && selector.to === 65535) {
        return { placement: "inside" };
      }
      if (
        port === undefined ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
      ) {
        return {
          placement: "unknown",
          reason: "Conversation destination port is missing or invalid.",
        };
      }
      return port >= selector.from && port <= selector.to
        ? { placement: "inside" }
        : { placement: "outside" };
    }
    case "list": {
      if (!selector.items.length) {
        return { placement: "unknown", reason: "Empty port selector list." };
      }
      const results = selector.items.map((item) =>
        matchPortSelector(item, protocol, port),
      );
      if (results.some((r) => r.placement === "inside")) {
        return { placement: "inside" };
      }
      const unknown = results.find((r) => r.placement === "unknown");
      if (unknown) return unknown;
      return { placement: "outside" };
    }
  }
}

function combineTwo(
  a: NetworkPlacementResult,
  b: NetworkPlacementResult,
): NetworkPlacementResult {
  if (a.placement === "outside" || b.placement === "outside") {
    return { placement: "outside" };
  }
  if (a.placement === "unknown") return a;
  if (b.placement === "unknown") return b;
  return { placement: "inside" };
}

function combinePlacement(
  a: NetworkPlacementResult,
  b: NetworkPlacementResult,
  c: NetworkPlacementResult,
): NetworkPlacementResult {
  if (
    a.placement === "outside" ||
    b.placement === "outside" ||
    c.placement === "outside"
  ) {
    return { placement: "outside" };
  }
  if (a.placement === "unknown") return a;
  if (b.placement === "unknown") return b;
  if (c.placement === "unknown") return c;
  return { placement: "inside" };
}

function normalizeZoneList(
  zone: string | undefined,
  zones: readonly string[] | undefined,
): string[] {
  const out: string[] = [];
  if (zone?.trim()) out.push(zone.trim().toLowerCase());
  for (const z of zones ?? []) {
    const clean = z.trim().toLowerCase();
    if (clean && !out.includes(clean)) out.push(clean);
  }
  return out;
}

function matchZoneSelector(
  ruleZones: readonly string[],
  convZones: readonly string[],
  roleLabel: "source" | "destination",
): NetworkPlacementResult {
  if (!ruleZones.length) {
    return { placement: "inside" };
  }
  if (!convZones.length) {
    return {
      placement: "unknown",
      reason: `Rule requires ${roleLabel} zone (${ruleZones.join(", ")}) which is not recorded for this conversation.`,
    };
  }
  const allowed = new Set(ruleZones.map((z) => z.trim().toLowerCase()));
  const matched = convZones.filter((z) => allowed.has(z)).length;
  if (matched === convZones.length) return { placement: "inside" };
  if (matched === 0) return { placement: "outside" };
  return {
    placement: "unknown",
    reason: `Conversation has ${roleLabel} zones both inside and outside rule ${roleLabel} zones.`,
  };
}

function conversationEndpoints(c: FmcConversationInput): {
  srcAddrs: readonly string[];
  dstAddrs: readonly string[];
  srcZones: readonly string[];
  dstZones: readonly string[];
  protocol?: string;
  port?: number;
  undirected: boolean;
  connections: number;
} {
  const srcAddrs = c.sourceAddresses ?? (c.client ? [c.client] : []);
  const dstAddrs = c.destinationAddresses ?? (c.server ? [c.server] : []);
  const srcZones = normalizeZoneList(c.sourceZone, c.sourceZones);
  const dstZones = normalizeZoneList(c.destinationZone, c.destinationZones);
  const protocol = (c.protocol ?? c.transport)?.trim().toLowerCase();
  const port = c.port ?? c.server_port;
  const undirected = c.directed === false || c.direction_basis === "unknown";
  const connections = c.connections ?? c.records ?? c.count ?? 1;
  return {
    srcAddrs,
    dstAddrs,
    srcZones,
    dstZones,
    protocol,
    port,
    undirected,
    connections,
  };
}

function unmodelledConditionsReason(rule: FmcPolicyRule): string {
  const conds = rule.unmodelledConditions ?? [];
  return `Rule "${rule.ruleName}" has unmodelled match condition(s) (${conds.join(", ")}) that cannot be evaluated from 5-tuple/zone evidence.`;
}

/**
 * Three-valued match of one FMC Access Control Policy rule against one
 * observed conversation. Disabled rules never match.
 */
export function matchPolicyRuleToConversation(
  rule: FmcPolicyRule,
  conversation: FmcConversationInput,
): {
  placement: EndpointPlacement;
  sourcePlacement: EndpointPlacement;
  destinationPlacement: EndpointPlacement;
  reason?: string;
} {
  if (!rule.enabled) {
    return {
      placement: "outside",
      sourcePlacement: "outside",
      destinationPlacement: "outside",
      reason: `Rule ${rule.ruleName} is disabled.`,
    };
  }
  const { srcAddrs, dstAddrs, srcZones, dstZones, protocol, port, undirected } =
    conversationEndpoints(conversation);
  const srcMatch = combineTwo(
    matchNetworkSelector(rule.source, srcAddrs, {
      unresolved: conversation.sourceUnresolved,
    }),
    matchZoneSelector(rule.sourceZones, srcZones, "source"),
  );
  const dstMatch = combineTwo(
    matchNetworkSelector(rule.destination, dstAddrs, {
      unresolved: conversation.destinationUnresolved,
    }),
    matchZoneSelector(rule.destinationZones, dstZones, "destination"),
  );
  const portMatch = matchPortSelector(rule.ports, protocol, port);
  const forward = combinePlacement(srcMatch, dstMatch, portMatch);
  const hasUnmodelled = (rule.unmodelledConditions?.length ?? 0) > 0;

  if (!undirected) {
    if (forward.placement === "outside") {
      return {
        placement: "outside",
        sourcePlacement: srcMatch.placement,
        destinationPlacement: dstMatch.placement,
      };
    }
    if (hasUnmodelled) {
      const unmodelledMsg = unmodelledConditionsReason(rule);
      return {
        placement: "unknown",
        sourcePlacement: srcMatch.placement,
        destinationPlacement: dstMatch.placement,
        reason:
          forward.placement === "inside"
            ? unmodelledMsg
            : `${forward.reason ?? "Rule placement is unknown."} ${unmodelledMsg}`,
      };
    }
    return {
      placement: forward.placement,
      sourcePlacement: srcMatch.placement,
      destinationPlacement: dstMatch.placement,
      ...(forward.reason ? { reason: forward.reason } : {}),
    };
  }

  // When direction is unknown, test the reverse direction too so we never
  // falsely exclude or include a rule that only matches one orientation.
  const revSrcMatch = combineTwo(
    matchNetworkSelector(rule.source, dstAddrs, {
      unresolved: conversation.destinationUnresolved,
    }),
    matchZoneSelector(rule.sourceZones, dstZones, "source"),
  );
  const revDstMatch = combineTwo(
    matchNetworkSelector(rule.destination, srcAddrs, {
      unresolved: conversation.sourceUnresolved,
    }),
    matchZoneSelector(rule.destinationZones, srcZones, "destination"),
  );
  const reverse = combinePlacement(revSrcMatch, revDstMatch, portMatch);

  if (forward.placement === "outside" && reverse.placement === "outside") {
    return {
      placement: "outside",
      sourcePlacement: "outside",
      destinationPlacement: "outside",
    };
  }
  if (hasUnmodelled) {
    return {
      placement: "unknown",
      sourcePlacement:
        srcMatch.placement === "outside" && revDstMatch.placement === "outside"
          ? "outside"
          : srcMatch.placement,
      destinationPlacement:
        dstMatch.placement === "outside" && revSrcMatch.placement === "outside"
          ? "outside"
          : dstMatch.placement,
      reason: unmodelledConditionsReason(rule),
    };
  }
  if (forward.placement === "inside" && reverse.placement === "inside") {
    return {
      placement: "inside",
      sourcePlacement: srcMatch.placement,
      destinationPlacement: dstMatch.placement,
    };
  }
  return {
    placement: "unknown",
    sourcePlacement:
      srcMatch.placement === "outside" && revDstMatch.placement === "outside"
        ? "outside"
        : "unknown",
    destinationPlacement:
      dstMatch.placement === "outside" && revSrcMatch.placement === "outside"
        ? "outside"
        : "unknown",
    reason:
      "Conversation client/server direction is unknown; rule applicability cannot be resolved.",
  };
}

function isNetworkAny(selector: FmcNetworkSelector): boolean {
  if (anySelectorFamily(selector) !== undefined) return true;
  if (selector.kind === "list") {
    return selector.items.some(isNetworkAny);
  }
  return false;
}

function isPortAny(selector: FmcPortSelector): boolean {
  if (selector.kind === "any") return true;
  if (
    selector.kind === "port" &&
    selector.protocol === "any" &&
    selector.from === 1 &&
    selector.to === 65535
  ) {
    return true;
  }
  if (selector.kind === "list") {
    return selector.items.some(isPortAny);
  }
  return false;
}

function networkSelectorCovers(
  outer: FmcNetworkSelector,
  inner: FmcNetworkSelector,
): boolean {
  const outerFamily = anySelectorFamily(outer);
  if (outerFamily === "all") return true;

  if (inner.kind === "list") {
    return inner.items.every((item) => networkSelectorCovers(outer, item));
  }

  const innerFamily = anySelectorFamily(inner);
  if (innerFamily === "all") {
    if (outer.kind === "list") {
      return (
        networkSelectorCovers(outer, {
          kind: "any",
          label: "any-ipv4",
          family: "ipv4",
        }) &&
        networkSelectorCovers(outer, {
          kind: "any",
          label: "any-ipv6",
          family: "ipv6",
        })
      );
    }
    return false;
  }

  if (outer.kind === "list") {
    return outer.items.some((item) => networkSelectorCovers(item, inner));
  }

  if (outerFamily === "ipv4") {
    if (innerFamily === "ipv4") return true;
    if (inner.kind === "cidr") {
      const parsed = parseCidr(inner.cidr);
      return typeof parsed !== "string";
    }
    if (inner.kind === "named_object" && inner.resolvedCidrs?.length) {
      return inner.resolvedCidrs.every(
        (cidr) => typeof parseCidr(cidr) !== "string",
      );
    }
    return false;
  }

  if (outerFamily === "ipv6") {
    return innerFamily === "ipv6";
  }

  if (innerFamily !== undefined) {
    return false;
  }

  if (outer.kind === "cidr" && inner.kind === "cidr") {
    const o = parseCidr(outer.cidr);
    const i = parseCidr(inner.cidr);
    return typeof o !== "string" && typeof i !== "string" && cidrContains(o, i);
  }
  if (outer.kind === "named_object" && inner.kind === "named_object") {
    return outer.name === inner.name;
  }
  if (outer.kind === "named_object" && outer.resolvedCidrs?.length) {
    return networkSelectorCovers(
      {
        kind: "list",
        items: outer.resolvedCidrs.map((cidr) => ({ kind: "cidr", cidr })),
      },
      inner,
    );
  }
  return false;
}

function portSelectorCovers(
  outer: FmcPortSelector,
  inner: FmcPortSelector,
): boolean {
  if (isPortAny(outer)) return true;
  if (isPortAny(inner)) return false;

  if (inner.kind === "list") {
    return inner.items.every((item) => portSelectorCovers(outer, item));
  }
  if (outer.kind === "list") {
    return outer.items.some((item) => portSelectorCovers(item, inner));
  }
  if (outer.kind === "port" && inner.kind === "port") {
    const protoCovers =
      outer.protocol === "any" || outer.protocol === inner.protocol;
    return protoCovers && outer.from <= inner.from && outer.to >= inner.to;
  }
  if (outer.kind === "named_port" && inner.kind === "named_port") {
    return outer.name === inner.name;
  }
  return false;
}

function zonesCover(
  outerZones: readonly string[],
  innerZones: readonly string[],
): boolean {
  if (!outerZones.length) return true;
  if (!innerZones.length) return false;
  const set = new Set(outerZones.map((z) => z.toLowerCase()));
  return innerZones.every((z) => set.has(z.toLowerCase()));
}

const isTerminatingAction = (action: FmcRuleAction) =>
  action === "allow" || action === "trust" || action === "deny";

const isPermitAction = (action: FmcRuleAction) =>
  action === "allow" || action === "trust";

/**
 * Evaluate configured FMC Access Control Policy rules (`cisco:sfw:policy`)
 * against observed conversations. Flags shadowed rules, unhit rules, overly
 * broad `Any` rules, and pre-migration wave blockers.
 *
 * Output is strictly labeled as **configured intent**, never observed packet
 * enforcement (which requires runtime telemetry such as `cisco:sfw:estreamer`).
 */
export function evaluateFmcRuleCoverage(
  conversations: readonly FmcConversationInput[],
  policyRules: readonly FmcPolicyRule[],
  options: FmcRuleEvaluationOptions = {},
): FmcRuleCoverageResult {
  const scopedRules = options.policyId
    ? policyRules.filter((r) => r.policyId === options.policyId)
    : policyRules;

  // Two FMCs (or an HA pair polled separately) can serve the same policy UUID;
  // each snapshot is evaluated on its own so twins never shadow or merge.
  const policyKey = (r: Pick<FmcPolicyRule, "authority" | "policyId">) =>
    `${r.authority ?? ""}\u0000${r.policyId}`;
  const ruleKey = (r: FmcPolicyRule) => `${policyKey(r)}\u0000${r.ruleId}`;
  const authorityTag = (authority: string | undefined) =>
    authority ? { authority } : {};

  const orderedRules = [...scopedRules].sort(
    (a, b) =>
      (a.authority ?? "").localeCompare(b.authority ?? "") ||
      a.policyId.localeCompare(b.policyId) ||
      a.ruleIndex - b.ruleIndex ||
      a.ruleId.localeCompare(b.ruleId),
  );

  // Policies whose top-down order or rule set cannot be trusted: evaluation
  // fails closed to unknown_placement with this reason.
  const failClosedPolicies = new Map<string, string>();
  for (const r of orderedRules) {
    const key = policyKey(r);
    if (failClosedPolicies.has(key)) continue;
    if (r.snapshotIncompleteReason) {
      failClosedPolicies.set(
        key,
        `Policy "${r.policyName}" snapshot may be incomplete (${r.snapshotIncompleteReason}); top-down first-match intent cannot be determined.`,
      );
    } else if (r.unordered === true) {
      failClosedPolicies.set(
        key,
        `Policy "${r.policyName}" contains rule(s) missing rule_index (unordered); top-down first-match intent cannot be determined.`,
      );
    }
  }
  const unorderedPolicies = new Set<string>(
    orderedRules.filter((r) => r.unordered === true).map(policyKey),
  );
  const incompletePolicies = new Set<string>(
    orderedRules.filter((r) => r.snapshotIncompleteReason).map(policyKey),
  );
  const hasUnmodelledRules = orderedRules.some(
    (r) => (r.unmodelledConditions?.length ?? 0) > 0,
  );

  // 1. Shadowed rules (top-down within the same policyId; MONITOR/other and
  // rules with unmodelled conditions or unordered policies never shadow).
  const shadowedRules: ShadowedRuleFinding[] = [];
  const shadowedByMap = new Map<string, ShadowedRuleFinding>();

  for (let i = 0; i < orderedRules.length; i++) {
    const target = orderedRules[i];
    if (!target.enabled) continue;
    if (failClosedPolicies.has(policyKey(target))) continue;
    for (let j = 0; j < i; j++) {
      const earlier = orderedRules[j];
      if (!earlier.enabled) continue;
      if (policyKey(earlier) !== policyKey(target)) continue;
      if (!isTerminatingAction(earlier.action)) continue;
      if ((earlier.unmodelledConditions?.length ?? 0) > 0) continue;
      if (
        zonesCover(earlier.sourceZones, target.sourceZones) &&
        zonesCover(earlier.destinationZones, target.destinationZones) &&
        networkSelectorCovers(earlier.source, target.source) &&
        networkSelectorCovers(earlier.destination, target.destination) &&
        portSelectorCovers(earlier.ports, target.ports)
      ) {
        const actionConflict =
          (isPermitAction(earlier.action) && target.action === "deny") ||
          (earlier.action === "deny" && isPermitAction(target.action));
        const finding: ShadowedRuleFinding = {
          policyId: target.policyId,
          policyName: target.policyName,
          ...authorityTag(target.authority),
          ruleId: target.ruleId,
          ruleName: target.ruleName,
          ruleIndex: target.ruleIndex,
          shadowedByRuleId: earlier.ruleId,
          shadowedByRuleName: earlier.ruleName,
          shadowedByRuleIndex: earlier.ruleIndex,
          shadowedByAction: earlier.action,
          ruleAction: target.action,
          actionConflict,
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          reason: actionConflict
            ? `Rule "${target.ruleName}" (#${target.ruleIndex}, ${target.action}) is shadowed by earlier conflicting rule "${earlier.ruleName}" (#${earlier.ruleIndex}, ${earlier.action}) in configured policy intent.`
            : `Rule "${target.ruleName}" (#${target.ruleIndex}, ${target.action}) is fully covered by earlier rule "${earlier.ruleName}" (#${earlier.ruleIndex}, ${earlier.action}) and cannot be reached.`,
        };
        shadowedRules.push(finding);
        shadowedByMap.set(ruleKey(target), finding);
        break;
      }
    }
  }

  // 2. Overly broad `Any` source / destination rules.
  const overlyBroadRules: OverlyBroadRuleFinding[] = [];
  const broadRuleKeys = new Set<string>();
  for (const rule of orderedRules) {
    if (!rule.enabled) continue;
    const broadSource = isNetworkAny(rule.source);
    const broadDestination = isNetworkAny(rule.destination);
    if (!broadSource && !broadDestination) continue;
    const broadPorts = isPortAny(rule.ports);
    const broadKind: BroadScopeKind =
      broadSource && broadDestination
        ? "any_source_and_destination"
        : broadSource
          ? "any_source"
          : "any_destination";
    const severity: OverlyBroadRuleFinding["severity"] =
      isPermitAction(rule.action) &&
      broadSource &&
      broadDestination &&
      broadPorts
        ? "critical"
        : isPermitAction(rule.action)
          ? "high"
          : "medium";
    broadRuleKeys.add(ruleKey(rule));
    overlyBroadRules.push({
      policyId: rule.policyId,
      policyName: rule.policyName,
      ...authorityTag(rule.authority),
      ruleId: rule.ruleId,
      ruleName: rule.ruleName,
      ruleIndex: rule.ruleIndex,
      action: rule.action,
      broadKind,
      broadSource,
      broadDestination,
      broadPorts,
      severity,
      basis: FMC_POLICY_BASIS,
      isObservedEnforcement: false,
      reason:
        broadKind === "any_source_and_destination"
          ? `Rule "${rule.ruleName}" (#${rule.ruleIndex}, ${rule.action}) permits or inspects Any source to Any destination${broadPorts ? " on Any port" : ""}; configured intent is overly broad.`
          : broadKind === "any_source"
            ? `Rule "${rule.ruleName}" (#${rule.ruleIndex}, ${rule.action}) uses Any as source network.`
            : `Rule "${rule.ruleName}" (#${rule.ruleIndex}, ${rule.action}) uses Any as destination network.`,
    });
  }

  // 3. Evaluate conversations top-down independently per policyId (never
  // stopping across policies or comparing ruleIndex across policies).
  const matchedConvs = new Map<string, number>();
  const matchedConns = new Map<string, number>();
  const possibleConvs = new Map<string, number>();
  const rulesByPolicy = new Map<string, FmcPolicyRule[]>();
  for (const rule of orderedRules) {
    const key = ruleKey(rule);
    matchedConvs.set(key, 0);
    matchedConns.set(key, 0);
    possibleConvs.set(key, 0);
    const list = rulesByPolicy.get(policyKey(rule)) ?? [];
    list.push(rule);
    rulesByPolicy.set(policyKey(rule), list);
  }

  const conversationMatches: FmcConversationMatch[] = [];
  const waveBlockers: PreMigrationWaveBlockerFinding[] = [];
  const counts = {
    coveredByAllowIntent: 0,
    coveredByDenyIntent: 0,
    unknownPlacement: 0,
    noMatchingRule: 0,
  };

  type PolicyAccum = {
    key: string;
    policyId: string;
    policyName: string;
    authority?: string;
    rules: FmcPolicyRule[];
    conversationMatches: FmcConversationMatch[];
    waveBlockers: PreMigrationWaveBlockerFinding[];
    counts: {
      coveredByAllowIntent: number;
      coveredByDenyIntent: number;
      unknownPlacement: number;
      noMatchingRule: number;
    };
  };

  const policyAccums = new Map<string, PolicyAccum>();
  for (const [key, rules] of rulesByPolicy) {
    policyAccums.set(key, {
      key,
      policyId: rules[0].policyId,
      policyName: rules[0].policyName,
      ...authorityTag(rules[0].authority),
      rules,
      conversationMatches: [],
      waveBlockers: [],
      counts: {
        coveredByAllowIntent: 0,
        coveredByDenyIntent: 0,
        unknownPlacement: 0,
        noMatchingRule: 0,
      },
    });
  }

  const evaluateConversationAgainstPolicy = (
    conv: FmcConversationInput,
    index: number,
    policyRulesForPolicy: readonly FmcPolicyRule[],
    policyAccum?: PolicyAccum,
  ) => {
    const convId = conv.id ?? `conv-${index + 1}`;
    const endpoints = conversationEndpoints(conv);
    const isCrossGroup =
      conv.waveBlocker === true ||
      conv.kind === "wave_blocker" ||
      (Boolean(conv.clientGroup) &&
        Boolean(conv.serverGroup) &&
        conv.clientGroup !== conv.serverGroup);
    const policyTag = policyAccum
      ? {
          policyId: policyAccum.policyId,
          policyName: policyAccum.policyName,
          ...authorityTag(policyAccum.authority),
        }
      : {};
    const targetCounts = policyAccum?.counts;
    const recordMatch = (match: FmcConversationMatch) => {
      conversationMatches.push(match);
      policyAccum?.conversationMatches.push(match);
    };
    const recordBlocker = (blocker: PreMigrationWaveBlockerFinding) => {
      waveBlockers.push(blocker);
      policyAccum?.waveBlockers.push(blocker);
    };

    const failClosedReason = policyAccum
      ? failClosedPolicies.get(policyAccum.key)
      : undefined;
    if (policyAccum && failClosedReason) {
      const reason = failClosedReason;
      // Without a trusted order any non-excluded rule could be the first
      // match, so each one is a possible (never definite) hit.
      for (const rule of policyRulesForPolicy) {
        if (!rule.enabled) continue;
        if (matchPolicyRuleToConversation(rule, conv).placement !== "outside") {
          const key = ruleKey(rule);
          possibleConvs.set(key, (possibleConvs.get(key) ?? 0) + 1);
        }
      }
      counts.unknownPlacement++;
      if (targetCounts) targetCounts.unknownPlacement++;
      recordMatch({
        conversationId: convId,
        ...policyTag,
        outcome: "unknown_placement",
        sourcePlacement: "unknown",
        destinationPlacement: "unknown",
        basis: FMC_POLICY_BASIS,
        isObservedEnforcement: false,
        reason,
      });
      if (isCrossGroup) {
        recordBlocker({
          conversationId: convId,
          ...policyTag,
          ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
          ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
          sourceAddresses: endpoints.srcAddrs,
          destinationAddresses: endpoints.dstAddrs,
          ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
          ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
          connections: endpoints.connections,
          blockerReason: "unknown_placement",
          severity: "warning",
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
          explanation: `Pre-migration cross-group dependency cannot be evaluated against policy "${policyAccum.policyName}": ${reason}`,
        });
      }
      return;
    }

    let matchedRule: FmcPolicyRule | undefined;
    let firstUnknown:
      | {
          rule: FmcPolicyRule;
          sourcePlacement: EndpointPlacement;
          destinationPlacement: EndpointPlacement;
          reason: string;
        }
      | undefined;

    for (const rule of policyRulesForPolicy) {
      if (!rule.enabled) continue;
      const result = matchPolicyRuleToConversation(rule, conv);
      const key = ruleKey(rule);

      if (result.placement === "inside") {
        // An earlier rule with unknown placement may already have been the
        // first match, so a later inside match is only a possible hit.
        if (firstUnknown) {
          possibleConvs.set(key, (possibleConvs.get(key) ?? 0) + 1);
        } else {
          matchedConvs.set(key, (matchedConvs.get(key) ?? 0) + 1);
          matchedConns.set(
            key,
            (matchedConns.get(key) ?? 0) + endpoints.connections,
          );
        }
        if (isTerminatingAction(rule.action)) {
          matchedRule = rule;
          break;
        }
        if (rule.action === "other") {
          if (!firstUnknown) {
            firstUnknown = {
              rule,
              sourcePlacement: result.sourcePlacement,
              destinationPlacement: result.destinationPlacement,
              reason:
                rule.actionReason ??
                `Rule "${rule.ruleName}" has unsupported or missing action "${rule.rawAction}"; configured intent cannot be evaluated.`,
            };
          }
          break;
        }
      } else if (result.placement === "unknown") {
        possibleConvs.set(key, (possibleConvs.get(key) ?? 0) + 1);
        if (
          !firstUnknown &&
          (isTerminatingAction(rule.action) || rule.action === "other")
        ) {
          firstUnknown = {
            rule,
            sourcePlacement: result.sourcePlacement,
            destinationPlacement: result.destinationPlacement,
            reason:
              result.reason ??
              rule.actionReason ??
              `Rule "${rule.ruleName}" placement is unknown for this conversation.`,
          };
        }
      }
    }

    if (firstUnknown) {
      counts.unknownPlacement++;
      if (targetCounts) targetCounts.unknownPlacement++;
      recordMatch({
        conversationId: convId,
        ...policyTag,
        outcome: "unknown_placement",
        sourcePlacement: firstUnknown.sourcePlacement,
        destinationPlacement: firstUnknown.destinationPlacement,
        matchingRuleId: firstUnknown.rule.ruleId,
        matchingRuleName: firstUnknown.rule.ruleName,
        matchingAction: firstUnknown.rule.action,
        basis: FMC_POLICY_BASIS,
        isObservedEnforcement: false,
        reason: firstUnknown.reason,
      });
      if (isCrossGroup) {
        recordBlocker({
          conversationId: convId,
          ...policyTag,
          ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
          ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
          sourceAddresses: endpoints.srcAddrs,
          destinationAddresses: endpoints.dstAddrs,
          ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
          ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
          connections: endpoints.connections,
          blockerReason: "unknown_placement",
          severity: "warning",
          matchingRuleId: firstUnknown.rule.ruleId,
          matchingRuleName: firstUnknown.rule.ruleName,
          matchingAction: firstUnknown.rule.action,
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
          explanation: `Pre-migration cross-group dependency has unknown placement against configured intent rule "${firstUnknown.rule.ruleName}": ${firstUnknown.reason}`,
        });
      }
      return;
    }

    if (matchedRule) {
      if (matchedRule.action === "deny") {
        counts.coveredByDenyIntent++;
        if (targetCounts) targetCounts.coveredByDenyIntent++;
        recordMatch({
          conversationId: convId,
          ...policyTag,
          outcome: "deny_intent",
          sourcePlacement: "inside",
          destinationPlacement: "inside",
          matchingRuleId: matchedRule.ruleId,
          matchingRuleName: matchedRule.ruleName,
          matchingAction: matchedRule.action,
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          reason: `Configured intent rule "${matchedRule.ruleName}" (${matchedRule.rawAction}) denies this conversation.`,
        });
        if (isCrossGroup) {
          recordBlocker({
            conversationId: convId,
            ...policyTag,
            ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
            ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
            sourceAddresses: endpoints.srcAddrs,
            destinationAddresses: endpoints.dstAddrs,
            ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
            ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
            connections: endpoints.connections,
            blockerReason: "intent_deny",
            severity: "blocker",
            matchingRuleId: matchedRule.ruleId,
            matchingRuleName: matchedRule.ruleName,
            matchingAction: matchedRule.action,
            basis: FMC_POLICY_BASIS,
            isObservedEnforcement: false,
            runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
            explanation: `Pre-migration blocker: configured intent rule "${matchedRule.ruleName}" (${matchedRule.rawAction}) matches deny intent for this cross-group flow (verify runtime enforcement in cisco:sfw:estreamer).`,
          });
        }
      } else {
        counts.coveredByAllowIntent++;
        if (targetCounts) targetCounts.coveredByAllowIntent++;
        recordMatch({
          conversationId: convId,
          ...policyTag,
          outcome: "allow_intent",
          sourcePlacement: "inside",
          destinationPlacement: "inside",
          matchingRuleId: matchedRule.ruleId,
          matchingRuleName: matchedRule.ruleName,
          matchingAction: matchedRule.action,
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          reason: `Configured intent rule "${matchedRule.ruleName}" (${matchedRule.rawAction}) permits this conversation.`,
        });
        if (isCrossGroup && broadRuleKeys.has(ruleKey(matchedRule))) {
          recordBlocker({
            conversationId: convId,
            ...policyTag,
            ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
            ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
            sourceAddresses: endpoints.srcAddrs,
            destinationAddresses: endpoints.dstAddrs,
            ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
            ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
            connections: endpoints.connections,
            blockerReason: "broad_permit_masking",
            severity: "warning",
            matchingRuleId: matchedRule.ruleId,
            matchingRuleName: matchedRule.ruleName,
            matchingAction: matchedRule.action,
            basis: FMC_POLICY_BASIS,
            isObservedEnforcement: false,
            runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
            explanation: `Pre-migration caution: cross-group dependency is permitted only by overly broad rule "${matchedRule.ruleName}" (${matchedRule.rawAction}); relocating endpoints may drop out of an implicit Any/zone rule.`,
          });
        }
      }
      return;
    }

    // No matching rule (or unresolved when endpoints have no address in empty policy).
    if (!policyRulesForPolicy.some((r) => r.enabled)) {
      const noAddress =
        !endpoints.srcAddrs.length || !endpoints.dstAddrs.length;
      if (noAddress || conv.sourceUnresolved || conv.destinationUnresolved) {
        counts.unknownPlacement++;
        if (targetCounts) targetCounts.unknownPlacement++;
        recordMatch({
          conversationId: convId,
          ...policyTag,
          outcome: "unknown_placement",
          sourcePlacement:
            !endpoints.srcAddrs.length || conv.sourceUnresolved
              ? "unknown"
              : "outside",
          destinationPlacement:
            !endpoints.dstAddrs.length || conv.destinationUnresolved
              ? "unknown"
              : "outside",
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          reason:
            "No enabled FMC policy rules and endpoint identity/address is unresolved.",
        });
        return;
      }
    }

    // Check if endpoint itself was unresolved/empty even though all rules evaluated "outside"
    if (
      conv.sourceUnresolved ||
      conv.destinationUnresolved ||
      !endpoints.srcAddrs.length ||
      !endpoints.dstAddrs.length
    ) {
      counts.unknownPlacement++;
      if (targetCounts) targetCounts.unknownPlacement++;
      recordMatch({
        conversationId: convId,
        ...policyTag,
        outcome: "unknown_placement",
        sourcePlacement:
          conv.sourceUnresolved || !endpoints.srcAddrs.length
            ? "unknown"
            : "outside",
        destinationPlacement:
          conv.destinationUnresolved || !endpoints.dstAddrs.length
            ? "unknown"
            : "outside",
        basis: FMC_POLICY_BASIS,
        isObservedEnforcement: false,
        reason:
          "Endpoint address or identity is unresolved; cannot determine policy coverage.",
      });
      if (isCrossGroup) {
        recordBlocker({
          conversationId: convId,
          ...policyTag,
          ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
          ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
          sourceAddresses: endpoints.srcAddrs,
          destinationAddresses: endpoints.dstAddrs,
          ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
          ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
          connections: endpoints.connections,
          blockerReason: "unknown_placement",
          severity: "warning",
          basis: FMC_POLICY_BASIS,
          isObservedEnforcement: false,
          runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
          explanation:
            "Pre-migration cross-group dependency has unresolved endpoint identity; policy intent placement stays unknown.",
        });
      }
      return;
    }

    counts.noMatchingRule++;
    if (targetCounts) targetCounts.noMatchingRule++;
    recordMatch({
      conversationId: convId,
      ...policyTag,
      outcome: "no_matching_rule",
      sourcePlacement: "outside",
      destinationPlacement: "outside",
      basis: FMC_POLICY_BASIS,
      isObservedEnforcement: false,
      reason:
        "No evaluated FMC configured intent rule matched this conversation (subject to policy defaultAction).",
    });
    if (isCrossGroup) {
      recordBlocker({
        conversationId: convId,
        ...policyTag,
        ...(conv.clientGroup ? { clientGroup: conv.clientGroup } : {}),
        ...(conv.serverGroup ? { serverGroup: conv.serverGroup } : {}),
        sourceAddresses: endpoints.srcAddrs,
        destinationAddresses: endpoints.dstAddrs,
        ...(endpoints.protocol ? { protocol: endpoints.protocol } : {}),
        ...(endpoints.port !== undefined ? { port: endpoints.port } : {}),
        connections: endpoints.connections,
        blockerReason: "no_permit_intent",
        severity: "blocker",
        basis: FMC_POLICY_BASIS,
        isObservedEnforcement: false,
        runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
        explanation:
          "Pre-migration blocker: no configured allow/trust rule in the evaluated FMC policy snapshot matched this cross-group conversation.",
      });
    }
  };

  if (policyAccums.size === 0) {
    conversations.forEach((conv, index) => {
      evaluateConversationAgainstPolicy(conv, index, []);
    });
  } else {
    for (const accum of policyAccums.values()) {
      conversations.forEach((conv, index) => {
        evaluateConversationAgainstPolicy(conv, index, accum.rules, accum);
      });
    }
  }

  // 4. Unhit rules + rule summaries.
  const unhitRules: UnhitRuleFinding[] = [];
  const ruleSummaries: FmcRuleEvaluationSummary[] = [];

  for (const rule of orderedRules) {
    const key = ruleKey(rule);
    const hits = matchedConvs.get(key) ?? 0;
    const hitConns = matchedConns.get(key) ?? 0;
    const possible = possibleConvs.get(key) ?? 0;
    const shadow = shadowedByMap.get(key);
    const broad = broadRuleKeys.has(key);

    ruleSummaries.push({
      policyId: rule.policyId,
      policyName: rule.policyName,
      ...authorityTag(rule.authority),
      ruleId: rule.ruleId,
      ruleName: rule.ruleName,
      ruleIndex: rule.ruleIndex,
      action: rule.action,
      enabled: rule.enabled,
      matchedConversations: hits,
      matchedConnections: hitConns,
      possibleConversations: possible,
      shadowed: Boolean(shadow),
      overlyBroad: broad,
    });

    // Fail-closed policies never produce definite hits, so "0 hits" there has
    // no basis and is not reported as an unhit finding.
    if (
      rule.enabled &&
      hits === 0 &&
      !failClosedPolicies.has(policyKey(rule))
    ) {
      unhitRules.push({
        policyId: rule.policyId,
        policyName: rule.policyName,
        ...authorityTag(rule.authority),
        ruleId: rule.ruleId,
        ruleName: rule.ruleName,
        ruleIndex: rule.ruleIndex,
        action: rule.action,
        enabled: rule.enabled,
        possibleMatches: possible,
        ...(shadow ? { shadowedByRuleId: shadow.shadowedByRuleId } : {}),
        basis: FMC_POLICY_BASIS,
        isObservedEnforcement: false,
        reason: shadow
          ? `Rule "${rule.ruleName}" had 0 observed hits because it is shadowed by "${shadow.shadowedByRuleName}".`
          : possible > 0
            ? `Rule "${rule.ruleName}" had 0 definite hits (${possible} conversation(s) had unknown placement) in the observed window.`
            : `Rule "${rule.ruleName}" matched 0 observed conversations in the evaluated window (does not prove absence of traffic outside the window).`,
      });
    }
  }

  const policyResults: FmcPerPolicyCoverageResult[] = [
    ...policyAccums.values(),
  ].map((accum) => {
    const inPolicy = (f: { authority?: string; policyId: string }) =>
      policyKey(f) === accum.key;
    return {
      policyId: accum.policyId,
      policyName: accum.policyName,
      ...authorityTag(accum.authority),
      totalRules: accum.rules.length,
      enabledRules: accum.rules.filter((r) => r.enabled).length,
      shadowedRules: shadowedRules.filter(inPolicy),
      unhitRules: unhitRules.filter(inPolicy),
      overlyBroadRules: overlyBroadRules.filter(inPolicy),
      waveBlockers: accum.waveBlockers,
      ruleSummaries: ruleSummaries.filter(inPolicy),
      conversationMatches: accum.conversationMatches,
      counts: accum.counts,
    };
  });

  return {
    basis: FMC_POLICY_BASIS,
    isObservedEnforcement: false,
    runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
    snapshotLabel: FMC_POLICY_INTENT_LABEL,
    caveats: [
      "FMC policy snapshots (cisco:sfw:policy) represent configured intent, never observed packet enforcement.",
      "Runtime packet enforcement requires separate FTD connection/eStreamer telemetry (cisco:sfw:estreamer).",
      "Zero observed hits in a bounded window do not prove a rule is unused outside the captured scope or window.",
      ...(hasUnmodelledRules
        ? [
            "Rules with unmodelled match conditions (applications, URLs, users/ISE, SGT, VLAN tags, source ports, or time ranges) fail closed to unknown_placement and never shadow later rules.",
          ]
        : []),
      ...(unorderedPolicies.size > 0
        ? [
            "One or more policies contain rule(s) missing rule_index (unordered); evaluations for those policies fail closed to unknown_placement.",
          ]
        : []),
      ...(incompletePolicies.size > 0
        ? [
            "One or more policy snapshots may be incomplete (e.g. truncated by spath extraction_cutoff); evaluations for those policies fail closed to unknown_placement.",
          ]
        : []),
      ...(failClosedPolicies.size > 0
        ? [
            "Unhit-rule findings are not reported for fail-closed policies because no definite hit can be established.",
          ]
        : []),
    ],
    totalRules: orderedRules.length,
    enabledRules: orderedRules.filter((r) => r.enabled).length,
    totalConversations: conversations.length,
    shadowedRules,
    unhitRules,
    overlyBroadRules,
    waveBlockers,
    ruleSummaries,
    conversationMatches,
    policyResults,
    counts,
  };
}

/** Convert an Atlas `Graph` (`communicates_with` edges) into `FmcConversationInput[]`. */
export function conversationsFromGraph(
  graph: Pick<Graph, "nodes" | "edges">,
): FmcConversationInput[] {
  const nodes = new Map<string, GraphNode>(graph.nodes.map((n) => [n.id, n]));
  const isUnresolved = (node: GraphNode | undefined) =>
    !node ||
    node.endpoint_kind === "unresolved" ||
    node.endpoint_kind === "ambiguous";
  return graph.edges
    .filter((edge) => edge.relationship === "communicates_with")
    .map((edge) => {
      const src = nodes.get(edge.source);
      const dst = nodes.get(edge.target);
      return {
        id: edge.id,
        sourceAddresses: src?.addresses ?? [],
        destinationAddresses: dst?.addresses ?? [],
        sourceUnresolved: isUnresolved(src),
        destinationUnresolved: isUnresolved(dst),
        ...(src?.label ? { sourceLabel: src.label } : {}),
        ...(dst?.label ? { destinationLabel: dst.label } : {}),
        ...(edge.transport ? { transport: edge.transport } : {}),
        ...(edge.server_port !== undefined
          ? { server_port: edge.server_port }
          : {}),
        ...(edge.direction_basis
          ? { direction_basis: edge.direction_basis }
          : {}),
        connections: edge.count,
      };
    });
}

/** Convert Move Group `MovePlan` wave blockers into `FmcConversationInput[]`. */
export function conversationsFromMovePlan(
  plan: Pick<MovePlan, "blockers">,
): FmcConversationInput[] {
  return plan.blockers.map((edge, idx) => ({
    id: `blocker-${edge.clientGroup}-${edge.serverGroup}-${idx + 1}`,
    client: edge.client,
    server: edge.server,
    ...(edge.port !== undefined ? { port: edge.port } : {}),
    transport: edge.transport,
    directed: edge.directed,
    records: edge.records,
    clientGroup: edge.clientGroup,
    serverGroup: edge.serverGroup,
    kind: edge.kind,
    waveBlocker: true,
  }));
}
