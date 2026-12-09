import { describe, expect, it } from "vitest";
import { buildSpanMapUrl, flowRecordsUrl } from "./SessionWaterfall";

const base = {
  id: "span",
  name: "ACI lookup",
  operation: "execute_tool",
  startMs: 0,
  durationMs: 20,
  timestampMs: 1_700_000_000_000,
  status: "ok" as const,
  clientAddress: "10.245.2.172",
  clientPort: "34632",
  serverAddress: "10.110.7.110",
  serverPort: "443",
};

describe("SessionWaterfall flow drilldown", () => {
  it("preserves protoid-only records and labels them as candidate evidence", () => {
    const url = new URL(flowRecordsUrl(base)!, "https://example.org");
    const query = url.searchParams.get("q")!;
    expect(query).toContain('case(protoid=6,"tcp"');
    expect(query).toContain("values(protoid) AS protoid");
    expect(query).toContain('evidence_status="candidate"');
    expect(query).toContain("hop order");
  });

  it("does not turn an environment label into a routing scope", () => {
    const url = new URL(
      buildSpanMapUrl({ ...base, environment: "CV" })!,
      "https://example.org",
    );
    expect(url.searchParams.get("environment")).toBe("CV");
    expect(url.searchParams.has("trace_scope")).toBe(false);
  });
});
