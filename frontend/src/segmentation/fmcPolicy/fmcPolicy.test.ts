import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { testGraph } from "../testGraph";
import type { MovePlan } from "../../ops/moveGroup";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_POLICY_BASIS,
  FMC_POLICY_PROJECTED_FIELDS,
  FMC_POLICY_SOURCETYPE,
  buildFmcPolicySearch,
  conversationsFromGraph,
  conversationsFromMovePlan,
  evaluateFmcRuleCoverage,
  matchNetworkSelector,
  matchPolicyRuleToConversation,
  parseFmcPolicyRows,
  type FmcConversationInput,
  type FmcPolicyRule,
} from "./index";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const FIXTURE_PATH = path.join(
  REPO_ROOT,
  "fixtures/fmc-policy/fmc_access_policy.ndjson",
);
const MACROS_CONF_PATH = path.join(
  REPO_ROOT,
  "splunk_app/splunk_adm/default/macros.conf",
);

function readMacroDefinition(stanzaName: string): string {
  const raw = fs.readFileSync(MACROS_CONF_PATH, "utf8");
  const escaped = stanzaName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = new RegExp(
    `\\[${escaped}\\][\\s\\S]*?^definition\\s*=\\s*(.+)$`,
    "m",
  ).exec(raw);
  if (!match) {
    throw new Error(`Macro [${stanzaName}] not found in macros.conf`);
  }
  return match[1].trim();
}

function loadFixtureEvents(): Record<string, unknown>[] {
  return fs
    .readFileSync(FIXTURE_PATH, "utf8")
    .trim()
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => {
      const envelope = JSON.parse(line) as {
        time: number;
        host: string;
        source: string;
        sourcetype: string;
        event: Record<string, unknown>;
      };
      return {
        _time: envelope.time,
        _indextime: envelope.time + 2,
        host: envelope.host,
        source: envelope.source,
        sourcetype: envelope.sourcetype,
        index: "cisco_sfw_api",
        ...envelope.event,
      };
    });
}

function makeRule(
  overrides: Partial<FmcPolicyRule> &
    Pick<FmcPolicyRule, "ruleId" | "ruleName" | "ruleIndex">,
): FmcPolicyRule {
  return {
    policyId: "policy-1",
    policyName: "DC1-Perimeter-ACP",
    section: "mandatory",
    enabled: true,
    action: "allow",
    rawAction: "ALLOW",
    sourceZones: [],
    destinationZones: [],
    source: { kind: "cidr", cidr: "10.20.1.0/24" },
    destination: { kind: "cidr", cidr: "10.20.2.0/24" },
    ports: { kind: "port", protocol: "tcp", from: 8443, to: 8443 },
    basis: FMC_POLICY_BASIS,
    isObservedEnforcement: false,
    runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
    intentLabel:
      "Configured policy intent (cisco:sfw:policy) — not observed packet enforcement",
    ...overrides,
  };
}

describe("fmcPolicy", () => {
  it("1. detects shadowed rules including conflicting deny/allow and excludes MONITOR from shadowing", () => {
    const rules: FmcPolicyRule[] = [
      makeRule({
        ruleId: "r-mon",
        ruleName: "Monitor-All-Web",
        ruleIndex: 1,
        action: "monitor",
        rawAction: "MONITOR",
        source: { kind: "cidr", cidr: "10.20.0.0/16" },
        destination: { kind: "cidr", cidr: "10.20.0.0/16" },
        ports: { kind: "any" },
      }),
      makeRule({
        ruleId: "r-broad-deny",
        ruleName: "Deny-App-Subnet",
        ruleIndex: 2,
        action: "deny",
        rawAction: "BLOCK",
        source: { kind: "cidr", cidr: "10.20.1.0/24" },
        destination: { kind: "cidr", cidr: "10.20.2.0/24" },
        ports: { kind: "port", protocol: "tcp", from: 8000, to: 9000 },
      }),
      makeRule({
        ruleId: "r-shadowed-allow",
        ruleName: "Allow-Web01-App02",
        ruleIndex: 3,
        action: "allow",
        rawAction: "ALLOW",
        source: { kind: "cidr", cidr: "10.20.1.10/32" },
        destination: { kind: "cidr", cidr: "10.20.2.20/32" },
        ports: { kind: "port", protocol: "tcp", from: 8443, to: 8443 },
      }),
    ];

    const result = evaluateFmcRuleCoverage([], rules);
    expect(result.shadowedRules).toHaveLength(1);
    expect(result.shadowedRules[0]).toMatchObject({
      ruleId: "r-shadowed-allow",
      shadowedByRuleId: "r-broad-deny",
      actionConflict: true,
      basis: "configured_intent",
      isObservedEnforcement: false,
    });
    // MONITOR rule #1 does not shadow rule #2
    expect(result.shadowedRules.some((f) => f.ruleId === "r-broad-deny")).toBe(
      false,
    );
  });

  it("2. flags unhit rules against observed conversations with first-match semantics", () => {
    const { rules } = parseFmcPolicyRows(loadFixtureEvents());
    const conversations: FmcConversationInput[] = [
      {
        id: "c1",
        sourceAddresses: ["10.20.1.10"],
        destinationAddresses: ["10.20.2.20"],
        sourceZones: ["Web-Zone"],
        destinationZones: ["App-Zone"],
        protocol: "tcp",
        port: 8443,
        connections: 120,
      },
      {
        id: "c2",
        client: "10.20.2.15",
        server: "10.30.5.10",
        sourceZones: ["App-Zone"],
        destinationZones: ["DB-Zone"],
        transport: "tcp",
        port: 5432,
        directed: true,
        records: 40,
        clientGroup: "g1",
        serverGroup: "g2",
      },
    ];

    const result = evaluateFmcRuleCoverage(conversations, rules);
    const unhitIds = result.unhitRules.map((u) => u.ruleName);
    // Rule 1 matches c1; Rule 2 is shadowed by Rule 1 so it gets 0 hits;
    // Rule 3 matches c2; Rules 4, 5, 6 get 0 hits.
    expect(unhitIds).toContain("Allow-Web01-To-App02-8443-Shadowed");
    expect(unhitIds).toContain("Allow-Legacy-Oracle-Unhit");
    expect(unhitIds).toContain("Allow-Any-To-Prod-HTTPS-Broad");
    expect(unhitIds).not.toContain("Allow-Web-To-App-8443");
    expect(unhitIds).not.toContain("Block-App-To-DB-Wave2");

    const rule1Summary = result.ruleSummaries.find(
      (s) => s.ruleName === "Allow-Web-To-App-8443",
    );
    expect(rule1Summary?.matchedConversations).toBe(1);
    expect(rule1Summary?.matchedConnections).toBe(120);
  });

  it("3. flags overly broad Any source and destination rules", () => {
    const rules: FmcPolicyRule[] = [
      makeRule({
        ruleId: "r-any-any",
        ruleName: "Permit-Any-Any",
        ruleIndex: 1,
        action: "allow",
        source: { kind: "any", label: "any" },
        destination: { kind: "cidr", cidr: "0.0.0.0/0" },
        ports: { kind: "any" },
      }),
      makeRule({
        ruleId: "r-any-src",
        ruleName: "Permit-Any-Src",
        ruleIndex: 2,
        action: "trust",
        source: { kind: "any", label: "any" },
        destination: { kind: "cidr", cidr: "10.20.2.0/24" },
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
      makeRule({
        ruleId: "r-any-dst",
        ruleName: "Permit-Any-Dst",
        ruleIndex: 3,
        action: "allow",
        source: { kind: "cidr", cidr: "10.20.1.0/24" },
        destination: { kind: "any", label: "any-ipv4" },
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
    ];

    const result = evaluateFmcRuleCoverage([], rules);
    expect(result.overlyBroadRules).toHaveLength(3);
    expect(result.overlyBroadRules[0]).toMatchObject({
      ruleId: "r-any-any",
      broadKind: "any_source_and_destination",
      broadSource: true,
      broadDestination: true,
      broadPorts: true,
      severity: "critical",
    });
    expect(result.overlyBroadRules[1]).toMatchObject({
      ruleId: "r-any-src",
      broadKind: "any_source",
      severity: "high",
    });
    expect(result.overlyBroadRules[2]).toMatchObject({
      ruleId: "r-any-dst",
      broadKind: "any_destination",
      severity: "high",
    });
  });

  it("4. labels policy snapshots strictly as configured intent, never observed packet enforcement", () => {
    const { rules, metadata } = parseFmcPolicyRows(loadFixtureEvents(), {
      schemaQualified: true,
    });
    expect(metadata.basis).toBe("configured_intent");
    expect(metadata.isObservedEnforcement).toBe(false);
    expect(metadata.sourcetype).toBe(FMC_POLICY_SOURCETYPE);
    expect(metadata.runtimeEnforcementSource).toBe(FMC_ESTREAMER_SOURCETYPE);
    expect(metadata.snapshotLabel.toLowerCase()).toContain("configured");
    expect(metadata.snapshotLabel.toLowerCase()).toContain("intent");
    expect(metadata.collectionCaveat).toContain("sbg_sfw_api_input");
    expect(metadata.collectionCaveat).toContain("_time");

    for (const rule of rules) {
      expect(rule.basis).toBe("configured_intent");
      expect(rule.isObservedEnforcement).toBe(false);
      expect(rule.runtimeEnforcementSource).toBe("cisco:sfw:estreamer");
    }

    const result = evaluateFmcRuleCoverage([], rules);
    expect(result.basis).toBe("configured_intent");
    expect(result.isObservedEnforcement).toBe(false);
    expect(result.runtimeEnforcementSource).toBe("cisco:sfw:estreamer");
    expect(result.caveats.join(" ")).toContain(
      "never observed packet enforcement",
    );
    expect(result.caveats.join(" ")).toContain("cisco:sfw:estreamer");
  });

  it("5. builds bounded SPL with head before table, no _raw, quoted literal index, and rejects unconfigured_optional", () => {
    const spl = buildFmcPolicySearch({
      index: "cisco_sfw_api",
      earliest: 1764287000,
      latest: 1764289000,
      maxRows: 200,
      policyName: "DC1-Prod-Perimeter-ACP",
      schemaQualified: true,
    });

    expect(spl).not.toContain("_raw");
    expect(spl).not.toContain("cisco:sfw:estreamer");
    expect(spl).toContain('index="cisco_sfw_api"');
    expect(spl).toContain('sourcetype="cisco:sfw:policy"');
    expect(spl).toContain("| head 201 ");
    expect(spl).toContain(`| table ${FMC_POLICY_PROJECTED_FIELDS.join(" ")}`);
    expect(spl.indexOf("| head 201")).toBeLessThan(spl.indexOf("| table "));
    expect(FMC_POLICY_PROJECTED_FIELDS).not.toContain("_raw");
    expect(FMC_POLICY_PROJECTED_FIELDS).not.toContain("user");
    expect(FMC_POLICY_PROJECTED_FIELDS).not.toContain("src_user");
    expect(FMC_POLICY_PROJECTED_FIELDS).not.toContain("http_url");

    expect(() =>
      buildFmcPolicySearch({
        index: "unconfigured_optional",
        earliest: 1764287000,
        latest: 1764289000,
        schemaQualified: true,
      }),
    ).toThrow(/unconfigured|invalid/i);

    expect(() =>
      buildFmcPolicySearch({
        index: "cisco_sfw_api",
        earliest: 1764287000,
        latest: 1764289000,
        schemaQualified: false,
      }),
    ).toThrow(/qualified/i);

    expect(() =>
      buildFmcPolicySearch({
        index: "cisco_sfw_api",
        earliest: 1764287000,
        latest: 1764289000,
      }),
    ).toThrow(/qualified/i);

    expect(() =>
      buildFmcPolicySearch({
        index: "cisco_sfw_api; | delete",
        earliest: 1764287000,
        latest: 1764289000,
        schemaQualified: true,
      }),
    ).toThrow();
  });

  it("6. keeps unknown endpoint placement as unknown and never silently places endpoints", () => {
    const cidrSelector = { kind: "cidr" as const, cidr: "10.20.1.0/24" };
    const anySelector = { kind: "any" as const, label: "any" };
    const namedSelector = {
      kind: "named_object" as const,
      name: "Corp-Partner-Net",
    };

    expect(matchNetworkSelector(cidrSelector, ["10.20.1.5"])).toEqual({
      placement: "inside",
    });
    expect(matchNetworkSelector(cidrSelector, ["10.20.99.5"])).toEqual({
      placement: "outside",
    });
    // Empty, unresolved, mixed, IPv6-against-IPv4, or unexpanded named objects MUST stay unknown
    expect(matchNetworkSelector(cidrSelector, [])).toMatchObject({
      placement: "unknown",
    });
    expect(
      matchNetworkSelector(anySelector, ["10.20.1.5"], { unresolved: true }),
    ).toMatchObject({ placement: "unknown" });
    expect(
      matchNetworkSelector(cidrSelector, ["10.20.1.5", "192.0.2.10"]),
    ).toMatchObject({ placement: "unknown" });
    expect(matchNetworkSelector(namedSelector, ["10.20.1.5"])).toMatchObject({
      placement: "unknown",
    });
    expect(matchNetworkSelector(cidrSelector, ["2001:db8::1"])).toMatchObject({
      placement: "unknown",
    });

    // Undirected conversation against asymmetric rule stays unknown
    const asymmetricRule = makeRule({
      ruleId: "r-asym",
      ruleName: "Asym",
      ruleIndex: 1,
    });
    const undirectedMatch = matchPolicyRuleToConversation(asymmetricRule, {
      sourceAddresses: ["10.20.1.5"],
      destinationAddresses: ["10.20.2.10"],
      protocol: "tcp",
      port: 8443,
      directed: false,
    });
    expect(undirectedMatch.placement).toBe("unknown");

    // Unknown placement inside evaluateFmcRuleCoverage
    const { rules } = parseFmcPolicyRows(loadFixtureEvents());
    const res = evaluateFmcRuleCoverage(
      [
        {
          id: "c-unresolved",
          sourceAddresses: [],
          destinationAddresses: ["10.20.4.10"],
          sourceUnresolved: true,
          protocol: "tcp",
          port: 443,
          clientGroup: "g1",
          serverGroup: "g2",
          waveBlocker: true,
        },
      ],
      rules,
    );
    expect(res.counts.unknownPlacement).toBe(1);
    expect(res.conversationMatches[0].outcome).toBe("unknown_placement");
    expect(res.waveBlockers[0]).toMatchObject({
      blockerReason: "unknown_placement",
      basis: "configured_intent",
      isObservedEnforcement: false,
    });
  });

  it("flags pre-migration wave blockers from MovePlan and Graph inputs", () => {
    const { rules: zonedRules } = parseFmcPolicyRows(loadFixtureEvents());
    const rules = zonedRules.map((r) => ({
      ...r,
      sourceZones: [],
      destinationZones: [],
    }));
    const movePlan: Pick<MovePlan, "blockers"> = {
      blockers: [
        {
          kind: "wave_blocker",
          clientGroup: "g1",
          serverGroup: "g2",
          client: "10.20.2.15",
          server: "10.30.5.10",
          port: 5432,
          transport: "tcp",
          directed: true,
          records: 50,
          first: 1764288000,
          last: 1764288300,
          observers: ["netflow-01"],
          observersCapped: false,
          sources: ["netflow"],
          sampled: false,
        },
        {
          kind: "wave_blocker",
          clientGroup: "g1",
          serverGroup: "g3",
          client: "198.51.100.55",
          server: "10.20.9.10",
          port: 443,
          transport: "tcp",
          directed: true,
          records: 12,
          first: 1764288000,
          last: 1764288300,
          observers: ["netflow-01"],
          observersCapped: false,
          sources: ["netflow"],
          sampled: false,
        },
        {
          kind: "wave_blocker",
          clientGroup: "g2",
          serverGroup: "g3",
          client: "10.20.2.99",
          server: "10.40.1.10",
          port: 9000,
          transport: "tcp",
          directed: true,
          records: 8,
          first: 1764288000,
          last: 1764288300,
          observers: ["netflow-01"],
          observersCapped: false,
          sources: ["netflow"],
          sampled: false,
        },
      ],
    };

    const planInputs = conversationsFromMovePlan(movePlan);
    const result = evaluateFmcRuleCoverage(planInputs, rules);
    expect(result.waveBlockers.map((b) => b.blockerReason)).toEqual([
      "intent_deny",
      "broad_permit_masking",
      "no_permit_intent",
    ]);

    const graphInputs = conversationsFromGraph(testGraph());
    expect(graphInputs.length).toBeGreaterThan(0);
    const graphResult = evaluateFmcRuleCoverage(graphInputs, rules);
    expect(graphResult.basis).toBe("configured_intent");
    expect(graphResult.isObservedEnforcement).toBe(false);
  });

  it("parses nested FMC AccessPolicy rules[] JSON payloads", () => {
    const nestedRow = {
      _time: 1764288000,
      _indextime: 1764288001,
      host: "fmc-dc1.example.invalid",
      id: "policy-nested-1",
      name: "Nested-ACP",
      type: "AccessPolicy",
      rules: [
        {
          id: "rule-n1",
          name: "Allow-Nested-Web",
          ruleIndex: 1,
          action: "ALLOW",
          enabled: true,
          sourceNetworks: { literals: [{ value: "10.20.1.0/24" }] },
          destinationNetworks: { objects: [{ name: "Unexpanded-Group" }] },
          destinationPorts: {
            literals: [{ protocol: "tcp", port: "443" }],
          },
        },
      ],
    };

    const parsed = parseFmcPolicyRows([nestedRow]);
    expect(parsed.rejected).toBe(0);
    expect(parsed.rules).toHaveLength(1);
    expect(parsed.rules[0]).toMatchObject({
      policyId: "policy-nested-1",
      policyName: "Nested-ACP",
      ruleId: "rule-n1",
      ruleName: "Allow-Nested-Web",
      action: "allow",
      destination: { kind: "named_object", name: "Unexpanded-Group" },
    });
  });

  it("collapses identical Splunk multivalue policy fields and rejects conflicting names", () => {
    const parsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_id: ["acp-1", "acp-1"],
        policy_name: ["ACP-Prod", "ACP-Prod"],
        rule_id: ["rule-1", "rule-1"],
        rule_name: ["Allow-Web", "Allow-Web"],
        action: "ALLOW",
        enabled: true,
        rule_index: 1,
      },
    ]);
    expect(parsed.rejected).toBe(0);
    expect(parsed.rules).toHaveLength(1);
    expect(parsed.rules[0]).toMatchObject({
      policyId: "acp-1",
      policyName: "ACP-Prod",
      ruleId: "rule-1",
      ruleName: "Allow-Web",
    });

    const conflicted = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_name: ["ACP-Prod", "ACP-Other"],
        rule_name: ["Allow-Web", "Allow-Web"],
        action: "ALLOW",
        enabled: true,
      },
    ]);
    expect(conflicted.rules[0]?.policyName).toBe("unnamed-policy");
    expect(conflicted.rules[0]?.ruleName).toBe("Allow-Web");
  });

  it("does not treat empty FMC network selectors as any", () => {
    const parsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        id: "policy-empty",
        name: "Empty-Selectors",
        type: "AccessPolicy",
        rules: [
          {
            id: "rule-empty",
            name: "Empty-Nets",
            ruleIndex: 1,
            action: "ALLOW",
            enabled: true,
          },
        ],
      },
    ]);

    expect(parsed.rejected).toBe(0);
    expect(parsed.rules).toHaveLength(1);
    expect(parsed.rules[0].source).toEqual({
      kind: "named_object",
      name: "unparsed",
    });
    expect(parsed.rules[0].destination).toEqual({
      kind: "named_object",
      name: "unparsed",
    });
    expect(
      matchNetworkSelector(parsed.rules[0].source, ["10.20.1.5"]),
    ).toMatchObject({ placement: "unknown" });
  });

  it("M1: enforces sourceZones/destinationZones in matchPolicyRuleToConversation", () => {
    const zoneRule = makeRule({
      ruleId: "r-zoned",
      ruleName: "Allow-Web-Zone-To-App-Zone",
      ruleIndex: 1,
      sourceZones: ["Web-Zone"],
      destinationZones: ["App-Zone"],
      source: { kind: "any", label: "any" },
      destination: { kind: "any", label: "any" },
      ports: { kind: "any" },
    });

    // Missing conversation zones against a zone-scoped rule MUST return unknown
    expect(
      matchPolicyRuleToConversation(zoneRule, {
        sourceAddresses: ["10.20.1.5"],
        destinationAddresses: ["10.20.2.10"],
        protocol: "tcp",
        port: 8443,
        directed: true,
      }).placement,
    ).toBe("unknown");

    // Non-matching zone returns outside
    expect(
      matchPolicyRuleToConversation(zoneRule, {
        sourceAddresses: ["10.20.1.5"],
        destinationAddresses: ["10.20.2.10"],
        sourceZones: ["DMZ-Zone"],
        destinationZones: ["App-Zone"],
        protocol: "tcp",
        port: 8443,
        directed: true,
      }).placement,
    ).toBe("outside");

    // Matching zones return inside
    expect(
      matchPolicyRuleToConversation(zoneRule, {
        sourceAddresses: ["10.20.1.5"],
        destinationAddresses: ["10.20.2.10"],
        sourceZones: ["Web-Zone"],
        destinationZones: ["App-Zone"],
        protocol: "tcp",
        port: 8443,
        directed: true,
      }).placement,
    ).toBe("inside");
  });

  it("M1: evaluates each policy independently without breaking across policies or comparing ruleIndex across policies", () => {
    const policyARules: FmcPolicyRule[] = [
      makeRule({
        policyId: "acp-a",
        policyName: "Policy-A",
        ruleId: "a-1",
        ruleName: "A-Allow-Web",
        ruleIndex: 10,
        action: "allow",
        rawAction: "ALLOW",
      }),
      makeRule({
        policyId: "acp-a",
        policyName: "Policy-A",
        ruleId: "a-2",
        ruleName: "A-Unknown-Partner",
        ruleIndex: 10,
        source: { kind: "named_object", name: "Partner-Net" },
        destination: { kind: "cidr", cidr: "10.20.3.0/24" },
      }),
    ];
    const policyBRules: FmcPolicyRule[] = [
      makeRule({
        policyId: "acp-b",
        policyName: "Policy-B",
        ruleId: "b-1",
        ruleName: "B-Deny-Web",
        ruleIndex: 1,
        action: "deny",
        rawAction: "BLOCK",
      }),
    ];

    const conversations: FmcConversationInput[] = [
      {
        id: "c-both",
        sourceAddresses: ["10.20.1.10"],
        destinationAddresses: ["10.20.2.20"],
        protocol: "tcp",
        port: 8443,
        directed: true,
      },
      {
        id: "c-unk",
        sourceAddresses: ["198.51.100.10"],
        destinationAddresses: ["10.20.3.10"],
        protocol: "tcp",
        port: 8443,
        directed: true,
      },
    ];

    const multi = evaluateFmcRuleCoverage(conversations, [
      ...policyARules,
      ...policyBRules,
    ]);

    expect(multi.policyResults).toHaveLength(2);
    const resA = multi.policyResults.find((p) => p.policyId === "acp-a")!;
    const resB = multi.policyResults.find((p) => p.policyId === "acp-b")!;
    expect(resA.conversationMatches.map((m) => m.outcome)).toEqual([
      "allow_intent",
      "unknown_placement",
    ]);
    // Policy B MUST still evaluate c-both even though Policy A matched first
    expect(resB.conversationMatches.map((m) => m.outcome)).toEqual([
      "deny_intent",
      "no_matching_rule",
    ]);
    expect(resB.ruleSummaries[0].matchedConversations).toBe(1);

    // Optional policyId filter evaluates only the selected policy
    const onlyB = evaluateFmcRuleCoverage(
      conversations,
      [...policyARules, ...policyBRules],
      { policyId: "acp-b" },
    );
    expect(onlyB.policyResults).toHaveLength(1);
    expect(onlyB.counts.coveredByDenyIntent).toBe(1);
    expect(onlyB.counts.noMatchingRule).toBe(1);
  });

  it("M5: fails closed against shipped macros.conf defaults for adm_fmc_policy_schema_qualified and adm_index_fmc_policy", () => {
    const shippedQualified = readMacroDefinition(
      "adm_fmc_policy_schema_qualified",
    );
    const shippedIndexDef = readMacroDefinition("adm_index_fmc_policy");
    expect(shippedQualified).toBe("0");
    expect(shippedIndexDef).toBe("index=unconfigured_optional");

    const shippedIndex = shippedIndexDef.replace(/^index=/, "");
    expect(() =>
      buildFmcPolicySearch({
        index: "cisco_sfw_api",
        earliest: 1764287000,
        latest: 1764289000,
        schemaQualified: shippedQualified === "1",
      }),
    ).toThrow(/qualified/i);

    expect(() =>
      buildFmcPolicySearch({
        index: shippedIndex,
        earliest: 1764287000,
        latest: 1764289000,
        schemaQualified: true,
      }),
    ).toThrow(/unconfigured|invalid/i);
  });
});
