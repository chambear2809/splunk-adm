import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { flowRecordsUrl } from "./waterfall/SessionWaterfall";
import {
  AgentsPage,
  isRelativeAgentPreset,
  networkMapParamsForAgents,
} from "./AgentsPage";
import { InspectorDrawer } from "./InspectorDrawer";

describe("Agents workspace scaffold", () => {
  it("limits the exporter drilldown to the two socket directions and the span window", () => {
    const span = {
      id: "span",
      name: "tool",
      operation: "execute_tool",
      startMs: 0,
      durationMs: 67,
      status: "ok" as const,
      clientAddress: "192.0.2.1",
      clientPort: "40000",
      serverAddress: "192.0.2.2",
      serverPort: "443",
      timestampMs: 1700000000000,
    };
    const url = new URL(flowRecordsUrl(span)!, "https://example.org");
    expect(url.searchParams.get("q")).toContain(
      '(src_ip="192.0.2.2" dest_ip="192.0.2.1" src_port=443 dest_port=40000)',
    );
    expect(url.searchParams.get("earliest")).toBe("1699999940");
    expect(url.searchParams.get("latest")).toBe("1700000061");
    expect(
      flowRecordsUrl({ ...span, clientAddress: 'x" OR *' }),
    ).toBeUndefined();
    expect(flowRecordsUrl({ ...span, clientPort: "65536" })).toBeUndefined();
  });
  it("keeps the verdict above the fold and fail-closed when unconfigured", () => {
    const html = renderToStaticMarkup(<AgentsPage live />);
    expect(html).toContain("Not covered");
    expect(html).toContain('data-testid="agents-verdict"');
    expect(html).toContain('data-testid="agents-kpi-agents"');
    expect(html).toContain('data-testid="agents-kpi-attention"');
    expect(html).toContain('data-testid="agents-kpi-tokens"');
    expect(html).toContain('data-testid="agents-kpi-latency"');
    expect(html).toContain("Investigate");
  });

  it("renders demo fleet table, sparklines, exports, and time-bounded Map network trace links", () => {
    const html = renderToStaticMarkup(<AgentsPage live={false} />);
    expect(html).toContain("Agent fleet");
    expect(html).toContain("Show all (3)");
    expect(html).toContain("Export CSV");
    expect(html).toContain("Trace hop on Map");
    expect(html).toContain("trace_src=");
    expect(html).toContain("trace_dst=");
  });

  it("treats relative windows as presets and epoch windows as custom", () => {
    expect(isRelativeAgentPreset("-15m", "now")).toBe(true);
    expect(isRelativeAgentPreset("-1h", "now")).toBe(true);
    expect(isRelativeAgentPreset("1700000000", "1700000060")).toBe(false);
    expect(isRelativeAgentPreset("-15m", "1700000060")).toBe(false);
  });

  it("carries the agent window into the Network map link", () => {
    const params = networkMapParamsForAgents(
      "?ag_trace=trace-1&ag_earliest=1700000000&ag_latest=1700000060&agent_mode=1",
    );
    expect(params.get("earliest")).toBe("1700000000");
    expect(params.get("latest")).toBe("1700000060");
    expect(params.get("ag_trace")).toBe("trace-1");
    expect(params.has("agent_mode")).toBe(false);
  });

  it("replaces stale map bounds when an agent preset ends at now", () => {
    const params = networkMapParamsForAgents(
      "?earliest=1700000000&latest=1700000060&ag_earliest=-1h",
    );
    expect(params.get("earliest")).toBe("-1h");
    expect(params.get("latest")).toBe("now");
  });

  it("hides earliest/latest inputs on the default live preset", () => {
    const html = renderToStaticMarkup(<AgentsPage live />);
    expect(html).not.toContain(">Earliest");
    expect(html).not.toContain('aria-label="Earliest"');
    expect(html).not.toContain(">Latest");
    expect(html).not.toContain('aria-label="Latest"');
    expect(html).toContain("Last 15m");
  });

  it("reveals earliest and latest for an epoch window in the query string", () => {
    vi.stubGlobal("window", {
      location: {
        search: "?ag_earliest=1700000000&ag_latest=1700000060",
        href: "http://localhost/agents?ag_earliest=1700000000&ag_latest=1700000060",
      },
    });
    try {
      const html = renderToStaticMarkup(<AgentsPage live />);
      expect(html).toContain(">Earliest");
      expect(html).toContain(">Latest");
      expect(html).toContain('value="1700000000"');
      expect(html).toContain('value="1700000060"');
      expect(html).toMatch(/<option value="custom"[^>]*>Custom<\/option>/);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("discloses OTel and AO indexes behind a live Indexes summary", () => {
    const html = renderToStaticMarkup(<AgentsPage live />);
    expect(html).toContain("<summary>Indexes</summary>");
    const detailsStart = html.indexOf('<details class="agents-advanced">');
    const detailsEnd = html.indexOf("</details>");
    expect(detailsStart).toBeGreaterThan(-1);
    expect(detailsEnd).toBeGreaterThan(detailsStart);
    const details = html.slice(detailsStart, detailsEnd);
    expect(details).toContain("OTel index");
    expect(details).toContain("AO index");
    expect(details).not.toContain("Investigate");
    expect(html).toContain('<button type="submit">Investigate</button>');
  });

  it("keeps the demo Agent fleet and Show all (3) control", () => {
    const html = renderToStaticMarkup(<AgentsPage live={false} />);
    expect(html).toContain("Agent fleet");
    expect(html).toContain("Show all (3)");
  });

  it("omits unsafe p_src and formats status in InspectorDrawer", () => {
    const html = renderToStaticMarkup(
      <InspectorDrawer
        node={{
          id: "guardrail",
          label: "Cisco AI Defense",
          kind: "guardrail",
          status: "not_covered",
          calls: 1,
          errors: 0,
        }}
        onClose={() => undefined}
      />,
    );
    expect(html).toContain("p_lens=agent_protocols");
    expect(html).not.toContain("p_src=");
    expect(html).toContain("Not covered");
    expect(html).not.toContain(">not_covered<");
  });
});
