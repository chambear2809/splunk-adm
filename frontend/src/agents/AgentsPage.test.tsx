import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AgentsPage } from "./AgentsPage";

describe("Agents workspace scaffold", () => {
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
