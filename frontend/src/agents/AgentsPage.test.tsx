import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { flowRecordsUrl } from "./waterfall/SessionWaterfall";
import { AgentsPage } from "./AgentsPage";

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
});
