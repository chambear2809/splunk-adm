import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { testGraph } from "../testGraph";
import type { MovePlan } from "../../ops/moveGroup";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_EVENT_BYTES_EVAL,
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

    // _raw is only measured (spath UTF-8 byte cutoff detection), never projected.
    expect(spl.replace(FMC_EVENT_BYTES_EVAL, "")).not.toMatch(/\b_raw\b/);
    expect(spl.slice(spl.indexOf("| table "))).not.toMatch(/\b_raw\b/);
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

  it("F1: treats rules with unmodelled conditions as unknown (never allow_intent or shadowing) while ignoring intrusion/file policies", () => {
    const spl = buildFmcPolicySearch({
      index: "cisco_sfw_api",
      earliest: 1764287000,
      latest: 1764289000,
      schemaQualified: true,
    });
    expect(spl).toContain("adm_has_url_condition");
    expect(spl).toContain("adm_has_user_condition");
    expect(spl).not.toMatch(/\|\s*table\b[^|]*\bhttp_url\b/);
    expect(spl).not.toMatch(/\|\s*table\b[^|]*\busers\b/);

    const parsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_id: "acp-cond",
        policy_name: "Cond-ACP",
        rule_id: "r-app",
        rule_name: "Allow-App-Facebook",
        rule_index: 1,
        action: "ALLOW",
        enabled: true,
        source_networks: ["Any"],
        destination_networks: ["Any"],
        destination_ports: ["Any"],
        applications: { applications: [{ name: "Facebook" }] },
        adm_has_url_condition: "1",
        adm_has_user_condition: "1",
        vlanTags: { literals: [{ startTag: 100, endTag: 100 }] },
        sourceSecurityGroupTags: { objects: [{ name: "Corp-User-SGT" }] },
        source_ports: ["tcp/1024-65535"],
        timeRangeObjects: [{ name: "Business-Hours" }],
        ipsPolicy: { name: "Balanced Security" },
        filePolicy: { name: "Malware" },
      },
      {
        _time: 1764288001,
        policy_id: "acp-cond",
        policy_name: "Cond-ACP",
        rule_id: "r-block",
        rule_name: "Block-App-Net",
        rule_index: 2,
        action: "BLOCK",
        enabled: true,
        source_networks: ["10.20.1.0/24"],
        destination_networks: ["10.20.2.0/24"],
        destination_ports: ["tcp/443"],
      },
      {
        _time: 1764288002,
        policy_id: "acp-ips",
        policy_name: "IPS-Only-ACP",
        rule_id: "r-ips-only",
        rule_name: "Allow-With-IPS-FilePolicy",
        rule_index: 1,
        action: "ALLOW",
        enabled: true,
        source_networks: ["10.20.9.0/24"],
        destination_networks: ["10.20.10.0/24"],
        destination_ports: ["tcp/443"],
        source_ports: ["Any"],
        ipsPolicy: { name: "Balanced Security" },
        filePolicy: { name: "Malware" },
      },
    ]);

    expect(parsed.rules[0].unmodelledConditions).toEqual(
      expect.arrayContaining([
        "applications",
        "urls",
        "users_ise",
        "sgt",
        "vlan_tags",
        "source_ports",
        "time_ranges",
      ]),
    );
    expect(parsed.rules[2].unmodelledConditions).toBeUndefined();

    const convInsideCond: FmcConversationInput = {
      id: "c-app",
      sourceAddresses: ["10.20.1.10"],
      destinationAddresses: ["10.20.2.20"],
      protocol: "tcp",
      port: 443,
      directed: true,
    };
    const matchRes = matchPolicyRuleToConversation(
      parsed.rules[0],
      convInsideCond,
    );
    expect(matchRes.placement).toBe("unknown");
    expect(matchRes.reason).toContain("applications");

    // When 5-tuple is outside, unmodelled conditions do not turn outside into unknown
    const outsideRule = makeRule({
      ruleId: "r-narrow-app",
      ruleName: "Allow-Narrow-App",
      ruleIndex: 1,
      source: { kind: "cidr", cidr: "192.0.2.0/24" },
      destination: { kind: "cidr", cidr: "192.0.2.0/24" },
      unmodelledConditions: ["applications"],
    });
    expect(
      matchPolicyRuleToConversation(outsideRule, convInsideCond).placement,
    ).toBe("outside");

    const coverage = evaluateFmcRuleCoverage(
      [
        convInsideCond,
        {
          id: "c-ips",
          sourceAddresses: ["10.20.9.5"],
          destinationAddresses: ["10.20.10.5"],
          protocol: "tcp",
          port: 443,
          directed: true,
        },
      ],
      parsed.rules,
    );

    // r-app must NEVER shadow r-block
    expect(coverage.shadowedRules).toHaveLength(0);
    const condMatch = coverage.conversationMatches.find(
      (m) => m.policyId === "acp-cond" && m.conversationId === "c-app",
    );
    expect(condMatch?.outcome).toBe("unknown_placement");
    expect(condMatch?.reason).toContain("applications");
    // Intrusion/file policy on ALLOW still evaluates normally
    const ipsMatch = coverage.conversationMatches.find(
      (m) => m.policyId === "acp-ips" && m.conversationId === "c-ips",
    );
    expect(ipsMatch?.outcome).toBe("allow_intent");
  });

  it("F2: fails closed on missing or other actions while keeping MONITOR non-terminating", () => {
    const parsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_id: "acp-act",
        policy_name: "Action-ACP",
        rule_id: "r-missing",
        rule_name: "Missing-Action-Rule",
        rule_index: 1,
        enabled: true,
        source_networks: ["10.20.1.0/24"],
        destination_networks: ["10.20.2.0/24"],
        destination_ports: ["tcp/443"],
        defaultAction: { action: "BLOCK" },
      },
      {
        _time: 1764288001,
        policy_id: "acp-act",
        policy_name: "Action-ACP",
        rule_id: "r-allow",
        rule_name: "Allow-Fallback",
        rule_index: 2,
        action: "ALLOW",
        enabled: true,
        source_networks: ["10.20.1.0/24"],
        destination_networks: ["10.20.2.0/24"],
        destination_ports: ["tcp/443"],
      },
    ]);

    expect(parsed.rules[0]).toMatchObject({
      action: "other",
      rawAction: "MISSING",
    });
    expect(parsed.rules[0].actionReason).toContain("missing");
    expect(parsed.warnings.some((w) => w.includes("Missing-Action-Rule"))).toBe(
      true,
    );

    const conv: FmcConversationInput = {
      id: "c-act",
      sourceAddresses: ["10.20.1.10"],
      destinationAddresses: ["10.20.2.20"],
      protocol: "tcp",
      port: 443,
      directed: true,
    };

    // Inside match on `other` rule must NOT fall through to later ALLOW
    const resOther = evaluateFmcRuleCoverage([conv], parsed.rules);
    expect(resOther.conversationMatches[0].outcome).toBe("unknown_placement");
    expect(resOther.counts.coveredByAllowIntent).toBe(0);

    // Unknown match on `other` rule must also yield unknown_placement over later ALLOW
    const unknownOtherRules: FmcPolicyRule[] = [
      makeRule({
        ruleId: "r-other-unk",
        ruleName: "Custom-Interactive",
        ruleIndex: 1,
        action: "other",
        rawAction: "CUSTOM",
        source: { kind: "named_object", name: "Partner-Net" },
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
      makeRule({
        ruleId: "r-later-allow",
        ruleName: "Later-Allow",
        ruleIndex: 2,
        action: "allow",
        rawAction: "ALLOW",
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
    ];
    const resUnknownOther = evaluateFmcRuleCoverage([conv], unknownOtherRules);
    expect(resUnknownOther.conversationMatches[0].outcome).toBe(
      "unknown_placement",
    );

    // MONITOR stays non-terminating and lets later ALLOW win
    const monitorThenAllow: FmcPolicyRule[] = [
      makeRule({
        ruleId: "r-mon",
        ruleName: "Monitor-Web",
        ruleIndex: 1,
        action: "monitor",
        rawAction: "MONITOR",
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
      makeRule({
        ruleId: "r-allow",
        ruleName: "Allow-Web",
        ruleIndex: 2,
        action: "allow",
        rawAction: "ALLOW",
        ports: { kind: "port", protocol: "tcp", from: 443, to: 443 },
      }),
    ];
    const resMonitor = evaluateFmcRuleCoverage([conv], monitorThenAllow);
    expect(resMonitor.conversationMatches[0].outcome).toBe("allow_intent");
  });

  it("F3: scopes any-ipv4/0.0.0.0/0 vs any-ipv6/::/0 vs universal any in matching and shadow coverage", () => {
    const parsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_id: "acp-fam",
        policy_name: "Family-ACP",
        rule_id: "r-v4",
        rule_name: "Allow-Any-IPv4",
        rule_index: 1,
        action: "ALLOW",
        enabled: true,
        source_networks: ["any-ipv4"],
        destination_networks: ["0.0.0.0/0"],
        destination_ports: ["Any"],
      },
      {
        _time: 1764288001,
        policy_id: "acp-fam",
        policy_name: "Family-ACP",
        rule_id: "r-v6",
        rule_name: "Allow-Any-IPv6",
        rule_index: 2,
        action: "ALLOW",
        enabled: true,
        source_networks: ["any-ipv6"],
        destination_networks: ["::/0"],
        destination_ports: ["Any"],
      },
      {
        _time: 1764288002,
        policy_id: "acp-fam",
        policy_name: "Family-ACP",
        rule_id: "r-v4-sub",
        rule_name: "Allow-Subnet-Shadowed-By-V4",
        rule_index: 3,
        action: "ALLOW",
        enabled: true,
        source_networks: ["10.20.1.0/24"],
        destination_networks: ["10.20.2.0/24"],
        destination_ports: ["tcp/443"],
      },
    ]);

    expect(
      matchNetworkSelector(parsed.rules[0].source, ["2001:db8::1"]),
    ).toEqual({ placement: "outside" });
    expect(matchNetworkSelector(parsed.rules[0].source, ["10.20.1.5"])).toEqual(
      { placement: "inside" },
    );
    expect(matchNetworkSelector(parsed.rules[1].source, ["10.20.1.5"])).toEqual(
      { placement: "outside" },
    );
    expect(
      matchNetworkSelector(parsed.rules[1].source, ["2001:db8::1"]),
    ).toEqual({ placement: "inside" });

    const coverage = evaluateFmcRuleCoverage(
      [
        {
          id: "c-v6",
          sourceAddresses: ["2001:db8::1"],
          destinationAddresses: ["2001:db8::2"],
          protocol: "tcp",
          port: 443,
          directed: true,
        },
      ],
      parsed.rules,
    );

    // r-v4 must NOT shadow r-v6, but DOES shadow r-v4-sub
    expect(coverage.shadowedRules.map((s) => s.ruleId)).toEqual(["r-v4-sub"]);
    expect(coverage.conversationMatches[0]).toMatchObject({
      outcome: "allow_intent",
      matchingRuleId: "r-v6",
    });
  });

  it("F4: fails closed on unordered rules (missing rule_index) and deduplicates snapshots per (authority, policyId)", () => {
    const unorderedParsed = parseFmcPolicyRows([
      {
        _time: 1764288000,
        policy_id: "acp-unord",
        policy_name: "Unordered-ACP",
        rule_id: "r-1",
        rule_name: "Allow-No-Index",
        action: "ALLOW",
        enabled: true,
        source_networks: ["10.20.1.0/24"],
        destination_networks: ["10.20.2.0/24"],
        destination_ports: ["tcp/443"],
      },
    ]);
    expect(unorderedParsed.rules[0].unordered).toBe(true);
    expect(unorderedParsed.warnings.some((w) => w.includes("unordered"))).toBe(
      true,
    );

    const unordEval = evaluateFmcRuleCoverage(
      [
        {
          id: "c-1",
          sourceAddresses: ["10.20.1.5"],
          destinationAddresses: ["10.20.2.5"],
          protocol: "tcp",
          port: 443,
          directed: true,
        },
      ],
      unorderedParsed.rules,
    );
    expect(unordEval.conversationMatches[0].outcome).toBe("unknown_placement");
    expect(unordEval.shadowedRules).toHaveLength(0);
    // No definite hits are possible in an unordered policy, so "0 hits" has no basis.
    expect(unordEval.unhitRules).toEqual([]);
    expect(unordEval.ruleSummaries[0]).toMatchObject({
      matchedConversations: 0,
      possibleConversations: 1,
    });

    // Duplicate differing nested snapshots (newest first, as returned by Splunk)
    const dupNested = parseFmcPolicyRows([
      {
        _time: 1764288300,
        host: "fmc-dc1.example.invalid",
        id: "acp-dup",
        name: "Dup-ACP",
        rules: [
          {
            id: "r-1",
            name: "Rule-1",
            ruleIndex: 1,
            action: "BLOCK",
            enabled: true,
          },
        ],
      },
      {
        _time: 1764288000,
        host: "fmc-dc1.example.invalid",
        id: "acp-dup",
        name: "Dup-ACP",
        rules: [
          {
            id: "r-1",
            name: "Rule-1",
            ruleIndex: 1,
            action: "ALLOW",
            enabled: true,
          },
          {
            id: "r-stale",
            name: "Removed-Rule",
            ruleIndex: 2,
            action: "ALLOW",
            enabled: true,
          },
        ],
      },
    ]);

    expect(dupNested.rules).toHaveLength(1);
    expect(dupNested.rules[0]).toMatchObject({
      ruleId: "r-1",
      action: "deny",
      receiptTime: 1764288300,
    });
    expect(dupNested.warnings.some((w) => w.includes("differing"))).toBe(true);
  });

  it("F6: parses per-rule scalar rules{}.* columns, treats nested condition columns as unknown, and rejects misaligned events fail-closed", () => {
    const aligned = parseFmcPolicyRows([
      {
        _time: 1764288000,
        host: "fmc-dc1.example.invalid",
        id: "acp-mv",
        name: "Flattened-MV-ACP",
        "defaultAction.action": "BLOCK",
        "rules{}.id": ["mv-1", "mv-2"],
        "rules{}.name": ["Allow-Web", "Deny-DB"],
        "rules{}.ruleIndex": ["1", "2"],
        "rules{}.action": ["ALLOW", "BLOCK"],
        "rules{}.enabled": ["true", "true"],
        "rules{}.sourceNetworks.literals{}.value": [
          "10.20.1.0/24",
          "10.20.2.0/24",
        ],
        "rules{}.destinationNetworks.literals{}.value": [
          "10.20.2.0/24",
          "10.30.5.0/24",
        ],
        "rules{}.destinationPorts.literals{}.port": ["443", "5432"],
        "rules{}.destinationPorts.literals{}.protocol": ["tcp", "tcp"],
      },
    ]);

    expect(aligned.rejected).toBe(0);
    expect(aligned.rules).toHaveLength(2);
    expect(aligned.rules[0]).toMatchObject({
      policyId: "acp-mv",
      policyName: "Flattened-MV-ACP",
      ruleId: "mv-1",
      ruleName: "Allow-Web",
      ruleIndex: 1,
      action: "allow",
      source: { kind: "named_object", name: "unparsed" },
      destination: { kind: "named_object", name: "unparsed" },
    });
    expect(aligned.rules[1]).toMatchObject({
      ruleId: "mv-2",
      ruleName: "Deny-DB",
      ruleIndex: 2,
      action: "deny",
    });
    for (const rule of aligned.rules) {
      expect(rule.unmodelledConditions).toContain("flattened_rule_conditions");
    }
    expect(aligned.warnings.some((w) => w.includes("flattened"))).toBe(true);

    // Nested columns hold one value per nested object, not per rule: here
    // rule 1 has two source literals and rule 2 has none, yet the lengths
    // equal the rule count. Index alignment would give rule 2 a source.
    const shifted = parseFmcPolicyRows([
      {
        _time: 1764288000,
        id: "acp-shift",
        name: "Shifted-ACP",
        "rules{}.id": ["s-1", "s-2"],
        "rules{}.name": ["Allow-Two-Nets", "Allow-Any-To-DB"],
        "rules{}.ruleIndex": ["1", "2"],
        "rules{}.action": ["ALLOW", "ALLOW"],
        "rules{}.enabled": ["true", "true"],
        "rules{}.sourceNetworks.literals{}.value": [
          "10.20.1.0/24",
          "10.20.9.0/24",
        ],
      },
    ]);
    expect(shifted.rules).toHaveLength(2);
    expect(shifted.rules[1].source).toEqual({
      kind: "named_object",
      name: "unparsed",
    });
    const shiftedEval = evaluateFmcRuleCoverage(
      [
        {
          id: "c-db",
          sourceAddresses: ["10.20.9.5"],
          destinationAddresses: ["10.30.5.10"],
          protocol: "tcp",
          port: 5432,
          directed: true,
        },
      ],
      shifted.rules,
    );
    expect(shiftedEval.conversationMatches[0].outcome).toBe(
      "unknown_placement",
    );

    // Misaligned multivalue arrays must be rejected fail-closed with a reason
    const misaligned = parseFmcPolicyRows([
      {
        _time: 1764288000,
        id: "acp-mv-bad",
        name: "Misaligned-MV-ACP",
        "defaultAction.action": "BLOCK",
        "rules{}.id": ["mv-1", "mv-2"],
        "rules{}.name": ["Allow-Web", "Deny-DB"],
        "rules{}.ruleIndex": ["1", "2"],
        "rules{}.action": ["ALLOW"],
      },
    ]);

    expect(misaligned.rules).toHaveLength(0);
    expect(misaligned.rejected).toBe(1);
    expect(misaligned.warnings.some((w) => w.includes("misaligned"))).toBe(
      true,
    );

    // Policy header with only defaultAction and no rules must not become a bogus rule
    const headerOnly = parseFmcPolicyRows([
      {
        _time: 1764288000,
        id: "acp-header",
        name: "Header-Only-ACP",
        "defaultAction.action": "BLOCK",
      },
    ]);
    expect(headerOnly.rules).toHaveLength(0);
    expect(headerOnly.rejected).toBe(1);
  });

  const conv8443: FmcConversationInput = {
    id: "c-8443",
    sourceAddresses: ["10.20.1.10"],
    destinationAddresses: ["10.20.2.20"],
    protocol: "tcp",
    port: 8443,
    directed: true,
  };

  it("F7: counts matches after an earlier unknown-placement rule as possible, never definite hits", () => {
    const rules: FmcPolicyRule[] = [
      makeRule({
        ruleId: "r-unknown-deny",
        ruleName: "Deny-Partner",
        ruleIndex: 1,
        action: "deny",
        rawAction: "BLOCK",
        source: { kind: "named_object", name: "Partner-Net" },
      }),
      makeRule({ ruleId: "r-allow", ruleName: "Allow-Web", ruleIndex: 2 }),
    ];
    const result = evaluateFmcRuleCoverage([conv8443], rules);
    expect(result.conversationMatches[0].outcome).toBe("unknown_placement");
    const allow = result.ruleSummaries.find((s) => s.ruleId === "r-allow");
    expect(allow).toMatchObject({
      matchedConversations: 0,
      matchedConnections: 0,
      possibleConversations: 1,
    });
    const unhitAllow = result.unhitRules.find((u) => u.ruleId === "r-allow");
    expect(unhitAllow?.possibleMatches).toBe(1);
    expect(unhitAllow?.reason).toContain("0 definite hits");
  });

  it("F8: evaluates HA-pair / multi-FMC snapshots sharing a policy UUID separately per authority", () => {
    const twin = (authority: string) =>
      makeRule({
        policyId: "acp-shared-uuid",
        ruleId: "r-1",
        ruleName: "Allow-Web",
        ruleIndex: 1,
        authority,
      });
    const result = evaluateFmcRuleCoverage(
      [conv8443],
      [twin("fmc-a.example.invalid"), twin("fmc-b.example.invalid")],
    );
    expect(result.shadowedRules).toEqual([]);
    expect(result.policyResults).toHaveLength(2);
    expect(result.policyResults.map((p) => p.authority)).toEqual([
      "fmc-a.example.invalid",
      "fmc-b.example.invalid",
    ]);
    for (const policy of result.policyResults) {
      expect(policy.ruleSummaries).toHaveLength(1);
      expect(policy.ruleSummaries[0].matchedConversations).toBe(1);
      expect(policy.conversationMatches[0]).toMatchObject({
        outcome: "allow_intent",
        authority: policy.authority,
      });
    }
  });

  it("F9: breaks equal-timestamp snapshot ties toward the first (newest) Splunk row", () => {
    const row = (action: string, extraRule?: Record<string, unknown>) => ({
      _time: 1764288000,
      _indextime: 1764288001,
      host: "fmc-dc1.example.invalid",
      id: "acp-tie",
      name: "Tie-ACP",
      rules: [
        { id: "r-1", name: "Rule-1", ruleIndex: 1, action, enabled: true },
        ...(extraRule ? [extraRule] : []),
      ],
    });
    const nested = parseFmcPolicyRows([
      row("BLOCK"),
      row("ALLOW", { id: "r-old", name: "Old", ruleIndex: 2, action: "ALLOW" }),
    ]);
    expect(nested.rules.map((r) => [r.ruleId, r.action])).toEqual([
      ["r-1", "deny"],
    ]);

    const flat = (action: string) => ({
      _time: 1764288000,
      _indextime: 1764288001,
      policy_id: "acp-flat-tie",
      policy_name: "Flat-Tie-ACP",
      rule_id: "r-1",
      rule_name: "Rule-1",
      rule_index: 1,
      action,
    });
    const flatParsed = parseFmcPolicyRows([flat("BLOCK"), flat("ALLOW")]);
    expect(flatParsed.rules).toHaveLength(1);
    expect(flatParsed.rules[0].action).toBe("deny");
  });

  it("F10: fails closed when a policy event exceeds the spath extraction cutoff", () => {
    const spl = buildFmcPolicySearch({
      index: "cisco_sfw_api",
      earliest: 1764287000,
      latest: 1764289000,
      schemaQualified: true,
    });
    expect(spl).toContain(`adm_event_bytes=${FMC_EVENT_BYTES_EVAL}`);
    expect(FMC_POLICY_PROJECTED_FIELDS).toContain("adm_event_bytes");

    const event = (bytes: string) => ({
      _time: 1764288000,
      host: "fmc-dc1.example.invalid",
      policy_id: "acp-big",
      policy_name: "Big-ACP",
      rule_id: "r-1",
      rule_name: "Allow-Web",
      rule_index: 1,
      action: "ALLOW",
      enabled: true,
      source_networks: ["10.20.1.0/24"],
      destination_networks: ["10.20.2.0/24"],
      destination_ports: ["tcp/8443"],
      adm_event_bytes: bytes,
    });

    const small = parseFmcPolicyRows([event("4800")]);
    expect(small.rules[0].snapshotIncompleteReason).toBeUndefined();
    expect(
      evaluateFmcRuleCoverage([conv8443], small.rules).conversationMatches[0]
        .outcome,
    ).toBe("allow_intent");

    const big = parseFmcPolicyRows([event("6000")]);
    expect(big.rules[0].snapshotIncompleteReason).toContain(
      "extraction_cutoff",
    );
    expect(big.warnings.some((w) => w.includes("extraction_cutoff"))).toBe(
      true,
    );
    const bigEval = evaluateFmcRuleCoverage([conv8443], big.rules);
    expect(bigEval.conversationMatches[0].outcome).toBe("unknown_placement");
    expect(bigEval.conversationMatches[0].reason).toContain("incomplete");
    expect(bigEval.unhitRules).toEqual([]);
    expect(bigEval.caveats.join(" ")).toContain("extraction_cutoff");
  });
});
