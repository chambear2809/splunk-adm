import { describe, expect, it } from "vitest";
import {
  buildAgentFleetSearch,
  buildAgentHubbleEvidenceSearch,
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

describe("Hubble tool-call attribution", () => {
  const span = {
    id: "a".repeat(16),
    traceId: "b".repeat(32),
    spanKind: "SPAN_KIND_CLIENT",
    name: "lookup",
    operation: "execute_tool",
    startMs: 0,
    durationMs: 100,
    status: "ok" as const,
    clientAddress: "10.0.0.1",
    clientPort: "34567",
    serverAddress: "10.0.0.2",
    serverPort: "443",
    cluster: "cluster-a",
    namespace: "agents",
    podName: "agent-1",
    transport: "tcp",
    startNs: "1796792343023000000",
    endNs: "1796792343130000000",
  };
  it("requires both endpoint ports, direction-specific pod identity and source time coverage", () => {
    const spl = buildAgentHubbleEvidenceSearch([span]);
    for (const part of [
      "adm_hp_sport=34567 AND adm_hp_dport=443",
      "adm_hp_sport=443 AND adm_hp_dport=34567",
      'adm_src_pod="agents/agent-1"',
      'adm_dst_pod="agents/agent-1"',
      'cluster="cluster-a"',
      "adm_iso_time(adm_hp_time)",
      "observed>=1796792343.023",
      "observed<=1796792343.13",
      "valid_start<=",
      "valid_stop>=",
      "mvcount(proof)=1",
      "mappings=1",
      "mvcount(routing_scope)=1",
      "routing_scope",
    ])
      expect(spl).toContain(part);
  });
  it("declines incomplete or unsafe sockets and scopes", () => {
    for (const change of [
      { transport: "udp" },
      { transport: undefined, httpStatusCode: "200" },
      { spanKind: "SERVER" },
      { podName: "" },
      { cluster: "" },
      { traceId: "x" },
      { clientPort: "65536" },
      { serverAddress: "example.com" },
      { namespace: "unsafe|search" },
      { endNs: span.startNs },
    ]) {
      expect(
        buildAgentHubbleEvidenceSearch([{ ...span, ...change }]),
      ).toBeUndefined();
    }
    expect(
      buildAgentHubbleEvidenceSearch(Array(33).fill(span)),
    ).toBeUndefined();
    expect(
      buildAgentHubbleEvidenceSearch([span, { ...span, id: "c".repeat(16) }]),
    ).toContain("mvcount(proof)=1");
  });
});
