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
  });
});
