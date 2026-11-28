import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  FMC_ESTREAMER_SOURCETYPE,
  FMC_POLICY_BASIS,
  FMC_POLICY_INTENT_LABEL,
  type FmcPolicyRule,
} from "./fmcPolicy";
import { PolicyWorkbench } from "./PolicyWorkbench";
import { testGraph } from "./testGraph";

function fmcRule(overrides: Partial<FmcPolicyRule>): FmcPolicyRule {
  return {
    policyId: "p-1",
    policyName: "Policy-1",
    ruleId: "r-1",
    ruleName: "Rule-1",
    ruleIndex: 1,
    enabled: true,
    action: "allow",
    rawAction: "ALLOW",
    sourceZones: [],
    destinationZones: [],
    source: { kind: "any", label: "any", family: "all" },
    destination: { kind: "any", label: "any", family: "all" },
    ports: { kind: "any" },
    basis: FMC_POLICY_BASIS,
    isObservedEnforcement: false,
    runtimeEnforcementSource: FMC_ESTREAMER_SOURCETYPE,
    intentLabel: FMC_POLICY_INTENT_LABEL,
    ...overrides,
  };
}

const render = (live: boolean, fmcPolicyRules?: readonly FmcPolicyRule[]) =>
  renderToStaticMarkup(
    <PolicyWorkbench
      graph={testGraph()}
      onClose={() => undefined}
      onShowEdge={() => undefined}
      {...(fmcPolicyRules ? { fmcPolicyRules } : {})}
      {...(live
        ? { loadWindow: async () => Promise.reject(new Error("unused")) }
        : {})}
    />,
  );

describe("PolicyWorkbench", () => {
  it("labels itself draft-only and never claims to apply policy", () => {
    const html = render(true);
    expect(html).toContain("Draft only");
    expect(html).toContain("never");
    expect(html).toContain("pushes policy");
    expect(html).not.toMatch(/\b(apply policy|enforce now|push to)\b/i);
  });

  it("reports covered, not covered and unknown separately", () => {
    const html = render(true);
    expect(html).toContain("Covered");
    expect(html).toContain("Not covered");
    expect(html).toContain("Unknown");
    expect(html).toContain(
      "does not collect Cilium or Kubernetes policy rules",
    );
    expect(html).toContain("logged ACL drops");
  });

  it("seeds rules, replays them and lists the draft exports", () => {
    const html = render(true);
    expect(html).toContain("observed-001");
    expect(html).toContain("Not seeded");
    expect(html).toContain("Would be blocked");
    expect(html).toContain("Kubernetes NetworkPolicy (YAML)");
    expect(html).toContain("CiliumNetworkPolicy (YAML)");
    expect(html).toContain("ACI contract/subject/filter (APIC JSON)");
    expect(html).toContain("Firewall rules (CSV)");
  });

  it("offers historical windows only when a live loader exists", () => {
    expect(render(true)).toContain("Read window");
    const demo = render(false);
    expect(demo).not.toContain("Read window");
    expect(demo).toContain("demo data has one");
  });

  it("shows Unknown placement and labels multi-policy FMC evaluations per policy", () => {
    const html = render(true, [
      fmcRule({ policyId: "p-a", policyName: "Policy-A", ruleId: "a-1" }),
      fmcRule({
        policyId: "p-b",
        policyName: "Policy-B",
        ruleId: "b-1",
        action: "deny",
        rawAction: "BLOCK",
      }),
    ]);

    expect(html).toContain("Unknown placement");
    expect(html).toContain("FMC policy scope");
    expect(html).toContain("Per-policy evaluation sums across 2 policies");
  });
});
