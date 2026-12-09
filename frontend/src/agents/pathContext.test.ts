import { describe, expect, it, vi } from "vitest";
import { loadAgentPathContext } from "./pathContext";
import type { AgentSessionSpan } from "./contract";
import type { SearchRequest } from "../data/searchClient";
const span: AgentSessionSpan = {
  id: "span",
  traceId: "trace",
  name: "lookup",
  operation: "execute_tool",
  status: "ok",
  startMs: 0,
  durationMs: 8,
  clientAddress: "192.0.2.1",
  serverAddress: "192.0.2.2",
  startNs: "1700000000999999999",
  endNs: "1700000001000000001",
};
const match = { trace_id: "trace", span_id: "span", routing_scope: "prod" };
const signal = new AbortController().signal;
describe("agent network path correlation", () => {
  it("automatically dispatches a bounded pair search and shows only scoped network observations", async () => {
    const search = vi.fn(async (req: SearchRequest) => ({
      rows: req.search.includes("adm_path_trace(")
        ? ["prod", "elsewhere"].map((scope) => ({
            row_type: "observation",
            scope,
            flow_source: "hubble",
            observer: "node",
            direction: "forward",
          }))
        : [],
      warnings: [],
      errors: [],
    }));
    const result = await loadAgentPathContext(
      { search },
      [span],
      [match, match],
      signal,
    );
    expect(search.mock.calls[0][0]).toMatchObject({
      search: expect.stringContaining(
        "adm_path_trace(192.0.2.1,192.0.2.2,prod)",
      ),
      earliest: "1700000000",
      latest: "1700000002",
    });
    expect(result).toMatchObject({
      status: "complete",
      observations: ["hubble · node · forward"],
    });
  });
  it("skips path searches for mixed scopes or spans", async () => {
    const search = vi.fn();
    for (const other of [
      { ...match, routing_scope: "other" },
      { ...match, span_id: "other" },
      { ...match, routing_scope: undefined },
    ]) {
      expect(
        await loadAgentPathContext({ search }, [span], [match, other], signal),
      ).toEqual({ status: "ambiguous" });
    }
    expect(search).not.toHaveBeenCalled();
  });
  it("treats an incomplete optional search as unavailable", async () => {
    const search = async () => ({
      rows: [],
      warnings: ["Partial results"],
      errors: [],
    });
    expect(
      await loadAgentPathContext({ search }, [span], [match], signal),
    ).toEqual({ status: "unavailable" });
  });
});
