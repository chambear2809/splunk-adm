import { describe, expect, it } from "vitest";
import { classifyBlastRadius, DEMO_GRAPH, DEMO_SPANS } from "./demoData";

describe("enterprise demo topology", () => {
  it("includes the incident-triage graph with a ServiceNow loop", () => {
    expect(
      DEMO_GRAPH.nodes.some((node) => node.id === "incident-triage-agent"),
    ).toBe(true);
    expect(
      DEMO_GRAPH.edges.some(
        (edge) => edge.to === "mcp-servicenow" && edge.loop,
      ),
    ).toBe(true);
    expect(
      DEMO_SPANS.some((span) => span.finishReason === "content_filter"),
    ).toBe(true);
    expect(
      DEMO_SPANS.every(
        (span) =>
          !span.nodeId ||
          DEMO_GRAPH.nodes.some((node) => node.id === span.nodeId),
      ),
    ).toBe(true);
  });

  it("classifies single-homed MCP as outage", () => {
    expect(
      classifyBlastRadius("mcp-servicenow").some(
        (row) => row.classification === "outage",
      ),
    ).toBe(true);
  });
});
