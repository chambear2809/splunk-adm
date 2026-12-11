import { describe, expect, it } from "vitest";
import {
  quickScopeOptions,
  quickScopeValue,
  resolveQuickScope,
} from "./ScopeBar";

describe("Quick scope helpers", () => {
  const rows = [
    {
      service: "frontend",
      environment: "prod",
      cluster: "eks-1",
      namespace: "shop",
    },
    {
      service: "checkout",
      environment: "prod",
      cluster: "eks-1",
      namespace: "shop",
    },
  ];

  it("formats searchable quick-scope options with service and scope tuple", () => {
    const opts = quickScopeOptions(rows);
    expect(opts).toHaveLength(2);
    expect(opts[0].value).toContain("frontend");
    expect(opts[0].label).toContain("prod · eks-1 · shop");
  });

  it("resolves a selected option back to its full GraphArgs tuple", () => {
    const opts = quickScopeOptions(rows);
    expect(resolveQuickScope(rows, opts[1].value)).toEqual(rows[1]);
    expect(resolveQuickScope(rows, "missing")).toBeUndefined();
  });

  it("drops inventory fields that are not map args", () => {
    const withInventory = [
      {
        service: "frontend",
        environment: "prod",
        cluster: "eks-1",
        namespace: "shop",
        last_seen: 1_700_000_000,
        pods: 4,
      },
    ];
    expect(
      resolveQuickScope(withInventory, quickScopeValue(withInventory[0])),
    ).toEqual({
      service: "frontend",
      environment: "prod",
      cluster: "eks-1",
      namespace: "shop",
    });
  });

  it("rejects quick-scope rows whose fields fail argError", () => {
    const invalid = [
      {
        service: 'bad"|delete',
        environment: "prod",
        cluster: "eks-1",
        namespace: "shop",
      },
    ];
    expect(
      resolveQuickScope(invalid, quickScopeValue(invalid[0])),
    ).toBeUndefined();
  });
});
