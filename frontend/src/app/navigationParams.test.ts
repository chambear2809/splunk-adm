import { describe, expect, it } from "vitest";
import { navigationParams } from "./navigationParams";

describe("navigationParams", () => {
  it("preserves shared time, scope, and entity when pivoting Map to Protocols", () => {
    const next = navigationParams(
      "mode=live&earliest=-15m&latest=now&scope=fabric-a&ip=10.0.0.8&service=frontend",
      "map",
      "protocols",
    );
    expect(next.get("mode")).toBe("live");
    expect(next.get("earliest")).toBe("-15m");
    expect(next.get("latest")).toBe("now");
    expect(next.get("scope")).toBe("fabric-a");
    expect(next.get("ip")).toBe("10.0.0.8");
    expect(next.get("service")).toBe("frontend");
    expect(next.get("p_earliest")).toBe("-15m");
    expect(next.get("p_latest")).toBe("now");
    expect(next.get("p_scope")).toBe("fabric-a");
    expect(next.get("p_src")).toBe("10.0.0.8");
  });

  it("lifts protocol workspace keys back onto Map", () => {
    const next = navigationParams(
      "mode=live&p_earliest=1700000000&p_latest=1700003600&p_scope=fabric-a&p_src=10.1.2.3",
      "protocols",
      "map",
    );
    expect(next.get("earliest")).toBe("1700000000");
    expect(next.get("latest")).toBe("1700003600");
    expect(next.get("scope")).toBe("fabric-a");
    expect(next.get("ip")).toBe("10.1.2.3");
    expect(next.get("p_scope")).toBeNull();
  });

  it("keeps multicast keys only while staying on multicast", () => {
    const stay = navigationParams(
      "mode=live&mc_scope=fabric-a&mc_view=matrix&earliest=-1h",
      "multicast",
      "multicast",
    );
    expect(stay.get("mc_view")).toBe("matrix");
    expect(stay.get("mc_scope")).toBe("fabric-a");
    const leave = navigationParams(
      "mode=live&mc_scope=fabric-a&mc_view=matrix&earliest=-1h",
      "multicast",
      "impact",
    );
    expect(leave.get("mc_view")).toBeNull();
    expect(leave.get("scope")).toBe("fabric-a");
    expect(leave.get("earliest")).toBe("-1h");
  });

  it("drops unsafe identifiers", () => {
    const next = navigationParams(
      'mode=live&scope=fabric-a&ip=10.0.0.1"|stats&service=ok',
      "map",
      "agents",
    );
    expect(next.get("scope")).toBe("fabric-a");
    expect(next.get("service")).toBe("ok");
    expect(next.get("ip")).toBeNull();
  });
});
