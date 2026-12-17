import { describe, expect, it } from "vitest";
import { matchesDiscoverySource } from "./discoveryCatalog";

describe("protocol source discovery", () => {
  it("recognizes exact sources and the registry wildcards", () => {
    expect(matchesDiscoverySource("agent_protocols", "otel:traces")).toBe(true);
    expect(matchesDiscoverySource("agent_protocols", "stream:http")).toBe(true);
    expect(
      matchesDiscoverySource("agent_protocols", "cilium:hubble:flow"),
    ).toBe(false);
    expect(
      matchesDiscoverySource("interface_health", "cisco:dc:nd:interfaces"),
    ).toBe(true);
    expect(matchesDiscoverySource("drops", "cisco:dc:aci:class")).toBe(true);
  });

  it("does not turn related or empty values into coverage", () => {
    expect(matchesDiscoverySource("agent_protocols", "otel:trace")).toBe(false);
    expect(matchesDiscoverySource("agent_protocols", "stream:tcp")).toBe(false);
    expect(matchesDiscoverySource("agent_protocols", "")).toBe(false);
    expect(
      matchesDiscoverySource("routing", "cisco:dc:nexus9k:dme:extra"),
    ).toBe(false);
  });

  it("matches case-insensitively while preserving metric namespaces", () => {
    expect(matchesDiscoverySource("agent_protocols", "OTEL:TRACES")).toBe(true);
    expect(matchesDiscoverySource("optics_hardware", "sc4snmp:metric")).toBe(
      true,
    );
    expect(
      matchesDiscoverySource("optics_hardware", "metric:sc4snmp:metric"),
    ).toBe(false);
  });
});
