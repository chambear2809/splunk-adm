import { describe, expect, it } from "vitest";
import {
  buildAgentFleetSearch,
  buildAgentObsSearch,
  buildAgentTraceSearch,
} from "./queries";

describe("agent allowlisted searches", () => {
  it("finds and normalizes the nested span fields indexed by Splunk HEC", () => {
    const trace = buildAgentTraceSearch({
      index: "otel",
      agentName: "netclaw",
      conversationId: "run-1",
    });
    expect(trace).toContain('"attributes.gen_ai.agent.name"="netclaw"');
    expect(trace).toContain('"attributes.gen_ai.conversation.id"="run-1"');
    expect(trace).toContain(
      `"server.address"=mvindex(coalesce('server.address', 'attributes.server.address'), 0)`,
    );
    expect(trace).toContain(
      "status_code=mvindex(coalesce(status_code, 'status.code'), 0)",
    );
    expect(trace).toContain(
      "tonumber(mvindex(end_time, 0)) - tonumber(mvindex(start_time, 0))",
    );
    expect(trace.indexOf("| spath")).toBeLessThan(trace.indexOf("| dedup"));
    expect(buildAgentFleetSearch({ index: "otel" })).toContain(
      '"attributes.gen_ai.agent.name"=*',
    );
  });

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
    expect(searches[0]).toContain(
      "head 2049 | eventstats count AS adm_input_rows",
    );
    expect(searches[0]).toContain(
      "dedup keepempty=true trace_id tool_key span_kind",
    );
    expect(searches[0]).toContain("| head 257 ");
    expect(searches[2]).toContain(
      "eval qualified=`adm_agent_obs_schema_qualified`",
    );
    expect(searches[2]).toContain("where qualified=1");
  });
});
