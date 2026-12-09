import { describe, expect, it } from "vitest";
import { buildLiveAgentAnalysis, classifyLiveBlastRadius } from "./transform";

describe("live Agent Dependency Mapping analysis", () => {
  it("returns none_observed when no OTel spans match the window", () => {
    const res = buildLiveAgentAnalysis({ traceRows: [] });
    expect(res.status).toBe("none_observed");
    expect(res.graph.nodes).toHaveLength(0);
    expect(res.spans).toHaveLength(0);
  });

  it("discovers 3-layer topology, loops, model swaps, guardrails, drift, and blast radius", () => {
    const resource = {
      "service.name": "incident-triage-agent",
      "deployment.environment.name": "production",
      "k8s.cluster.name": "eks-prod-east",
      "k8s.namespace.name": "agents",
      "k8s.pod.name": "incident-triage-7f8d",
    };
    const traceRows = [
      {
        ...resource,
        _time: "2026-12-01T14:12:00.000Z",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id: "s1",
        "gen_ai.agent.name": "incident-triage-agent",
        "gen_ai.conversation.id": "conv-42",
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": "openai",
        "gen_ai.request.model": "gpt-5.2",
        "gen_ai.response.model": "gpt-4o-mini",
        "gen_ai.usage.input_tokens": "1000",
        "gen_ai.usage.output_tokens": "200",
        "server.address": "api.openai.com",
        duration_ms: "520",
        status_code: "200",
      },
      {
        ...resource,
        _time: "2026-12-01T14:12:00.600Z",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id: "s2",
        parent_span_id: "s1",
        "gen_ai.agent.name": "incident-triage-agent",
        "gen_ai.conversation.id": "conv-42",
        "gen_ai.provider.name": "anthropic",
        "gen_ai.response.model": "claude-sonnet-4.5",
        "server.address": "api.anthropic.com",
        duration_ms: "340",
        status_code: "200",
      },
      ...[0, 1, 2].map((i) => ({
        ...resource,
        _time: `2026-12-01T14:12:0${i + 1}.000Z`,
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id: `snow-${i}`,
        parent_span_id: "s1",
        "gen_ai.agent.name": "incident-triage-agent",
        "gen_ai.conversation.id": "conv-42",
        "gen_ai.operation.name": "execute_tool",
        "gen_ai.tool.name": "create_incident",
        "mcp.method.name": "tools/call",
        "server.address": "mcp-servicenow.internal",
        duration_ms: "2100",
        status_code: "500",
      })),
      {
        ...resource,
        _time: "2026-12-01T14:12:04.000Z",
        trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
        span_id: "guard-1",
        parent_span_id: "s1",
        "gen_ai.agent.name": "incident-triage-agent",
        "gen_ai.conversation.id": "conv-42",
        "gen_ai.security.event_id": "aidefense-9",
        "gen_ai.response.finish_reasons": "content_filter",
        "server.address": "gateway.aidefense.cisco.com",
        duration_ms: "85",
        status_code: "200",
      },
    ];
    const baselineRows = [
      {
        "gen_ai.agent.name": "incident-triage-agent",
        "gen_ai.provider.name": "openai",
        "gen_ai.response.model": "gpt-4o-mini",
      },
    ];

    const res = buildLiveAgentAnalysis({ traceRows, baselineRows });
    expect(res.status).toBe("attention");
    expect(res.fleet).toHaveLength(1);
    expect(res.spans).toHaveLength(6);
    expect(res.spans[0]?.traceId).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(res.spans[0]?.timestampMs).toBeGreaterThan(0);

    // Loop, model swap, guardrail, and drift findings
    expect(res.findings.some((f) => f.kind === "loop")).toBe(true);
    expect(res.findings.some((f) => f.kind === "model_swap")).toBe(true);
    expect(res.findings.some((f) => f.kind === "guardrail")).toBe(true);
    expect(res.findings.some((f) => f.kind === "drift")).toBe(true);

    // Redundancy-aware blast radius:
    // openai has healthy anthropic fallback -> degraded
    const openaiImpact = classifyLiveBlastRadius(
      res.graph,
      "llm:incident-triage-agent/production/eks-prod-east/agents:openai gpt-4o-mini",
    );
    expect(openaiImpact[0]?.classification).toBe("degraded");
    // mcp-servicenow is single-homed -> outage
    const snowImpact = classifyLiveBlastRadius(
      res.graph,
      "mcp:incident-triage-agent/production/eks-prod-east/agents:create_incident:mcp-servicenow.internal",
    );
    expect(snowImpact[0]?.classification).toBe("outage");
  });

  it("keeps two listeners for the same tool on a host separate", () => {
    const traceRows = ["443", "8443"].map((port) => ({
      trace_id: "one",
      span_id: port,
      "gen_ai.agent.name": "agent",
      "gen_ai.tool.name": "lookup",
      "server.address": "controller",
      "server.port": port,
    }));
    const { graph } = buildLiveAgentAnalysis({ traceRows });
    expect(graph.nodes.filter((node) => node.kind === "tool")).toHaveLength(2);
    expect(
      graph.nodes
        .filter((node) => node.kind === "network")
        .map((node) => node.label),
    ).toEqual(["controller:443", "controller:8443"]);
  });
  it("keeps graph identities scoped across same names and trace span reuse", () => {
    const base = {
      "gen_ai.agent.name": "netclaw",
      "gen_ai.tool.name": "aci_fabric_node",
      "mcp.method.name": "tools/call",
      "server.address": "apic.internal",
      span_id: "same-span",
      duration_ms: "2",
    };
    const res = buildLiveAgentAnalysis({
      traceRows: [
        {
          ...base,
          trace_id: "trace-a",
          "k8s.cluster.name": "a",
          "k8s.namespace.name": "n",
          "k8s.pod.name": "netclaw",
          status_code: 2,
        },
        {
          ...base,
          trace_id: "trace-b",
          "k8s.cluster.name": "b",
          "k8s.namespace.name": "n",
          "k8s.pod.name": "netclaw",
          "gen_ai.tool.name": "aci_health",
          status_code: 200,
        },
      ],
    });
    const agents = res.graph.nodes.filter((node) => node.kind === "agent");
    const tools = res.graph.nodes.filter((node) => node.kind === "mcp");
    const runtimes = res.graph.nodes.filter((node) => node.kind === "runtime");
    const peers = res.graph.nodes.filter((node) => node.kind === "network");
    expect(agents).toHaveLength(2);
    expect(tools).toHaveLength(2);
    expect(runtimes).toHaveLength(2);
    expect(peers).toHaveLength(2);
    expect(res.status).toBe("attention");
    expect(res.spans).toHaveLength(2);
  });
});
