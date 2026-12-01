import { describe, expect, it } from "vitest";
import {
  buildAgentFleetSearch,
  buildAgentObsSearch,
  buildAgentTraceSearch,
} from "./queries";

describe("agent allowlisted searches", () => {
  it("never projects prompt or tool payloads", () => {
    const searches = [
      buildAgentTraceSearch({ index: "otel" }),
      buildAgentFleetSearch({ index: "otel" }),
      buildAgentObsSearch({ index: "atlas_agent_obs" }),
    ];
    for (const spl of searches) {
      expect(spl).not.toMatch(/gen_ai\.input\.messages/);
      expect(spl).not.toMatch(/tool\.call\.arguments/);
      expect(spl).not.toMatch(/\b_raw\b/);
    }
    expect(searches[0]).toContain("index=otel");
    expect(searches[2]).toContain("index=atlas_agent_obs");
    expect(searches[0]).toContain("head 2048");
    expect(searches[0]).toContain("dedup keepempty=true tool_key span_kind");
    expect(searches[2]).toContain(
      "eval qualified=`adm_agent_obs_schema_qualified`",
    );
    expect(searches[2]).toContain("where qualified=1");
  });
});
