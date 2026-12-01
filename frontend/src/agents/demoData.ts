import type {
  AgentCoverageStatus,
  AgentEdge,
  AgentFleetKpi,
  AgentGraph,
  AgentImpactClass,
  AgentNode,
  AgentSessionSpan,
} from "./contract";

export const DEMO_CONVERSATION_ID = "conv-inc-42";

const nodes: AgentNode[] = [
  {
    id: "trigger-pager",
    kind: "trigger",
    label: "PagerDuty",
    status: "ok",
    calls: 12,
  },
  {
    id: "incident-triage-agent",
    kind: "agent",
    label: "incident-triage-agent",
    status: "attention",
    serviceName: "incident-triage-agent",
    environment: "production",
    cluster: "eks-prod-east",
    namespace: "agents",
    podName: "incident-triage-agent-7f8d",
    calls: 48,
    tokens: 19032,
    p95Ms: 2400,
  },
  {
    id: "network-diag-agent",
    kind: "sub_agent",
    label: "network-diag-agent",
    status: "ok",
    serviceName: "network-diag-agent",
    environment: "production",
    cluster: "eks-prod-east",
    namespace: "agents",
    calls: 11,
    p95Ms: 640,
  },
  {
    id: "k8s-ops-agent",
    kind: "sub_agent",
    label: "k8s-ops-agent",
    status: "ok",
    serviceName: "k8s-ops-agent",
    environment: "production",
    cluster: "eks-prod-east",
    namespace: "agents",
    calls: 9,
    p95Ms: 410,
  },
  {
    id: "openai",
    kind: "llm",
    label: "OpenAI gpt-5.2",
    status: "attention",
    provider: "openai",
    model: "gpt-5.2",
    calls: 31,
    tokens: 16800,
    p95Ms: 812,
  },
  {
    id: "anthropic",
    kind: "llm",
    label: "Anthropic claude",
    status: "ok",
    provider: "anthropic",
    model: "claude-sonnet-4.5",
    calls: 6,
    tokens: 2200,
    p95Ms: 540,
  },
  {
    id: "mcp-splunk",
    kind: "mcp",
    label: "mcp-splunk",
    status: "ok",
    calls: 14,
    p95Ms: 220,
  },
  {
    id: "mcp-servicenow",
    kind: "mcp",
    label: "mcp-servicenow",
    status: "attention",
    calls: 22,
    p95Ms: 2400,
  },
  {
    id: "qdrant-runbooks",
    kind: "retriever",
    label: "qdrant-runbooks",
    status: "ok",
    calls: 8,
    p95Ms: 90,
  },
  {
    id: "ai-defense",
    kind: "guardrail",
    label: "Cisco AI Defense",
    status: "attention",
    calls: 3,
    p95Ms: 96,
  },
  {
    id: "pod-triage",
    kind: "runtime",
    label: "incident-triage-agent-7f8d",
    status: "ok",
    cluster: "eks-prod-east",
    namespace: "agents",
    podName: "incident-triage-agent-7f8d",
  },
  {
    id: "leaf-dc1",
    kind: "network",
    label: "dc1-leaf-03",
    status: "ok",
  },
];

const edges: AgentEdge[] = [
  {
    id: "e1",
    from: "trigger-pager",
    to: "incident-triage-agent",
    kind: "invokes",
    provenance: "observed",
    status: "ok",
    calls: 12,
  },
  {
    id: "e2",
    from: "incident-triage-agent",
    to: "network-diag-agent",
    kind: "handoff",
    provenance: "observed",
    status: "ok",
    calls: 11,
  },
  {
    id: "e3",
    from: "incident-triage-agent",
    to: "k8s-ops-agent",
    kind: "handoff",
    provenance: "observed",
    status: "ok",
    calls: 9,
  },
  {
    id: "e4",
    from: "incident-triage-agent",
    to: "openai",
    kind: "calls",
    provenance: "observed",
    status: "attention",
    calls: 31,
    tokens: 16800,
    p95Ms: 812,
  },
  {
    id: "e5",
    from: "network-diag-agent",
    to: "anthropic",
    kind: "calls",
    provenance: "inferred",
    status: "ok",
    calls: 6,
  },
  {
    id: "e6",
    from: "incident-triage-agent",
    to: "mcp-splunk",
    kind: "calls",
    provenance: "observed",
    status: "ok",
    calls: 14,
  },
  {
    id: "e7",
    from: "incident-triage-agent",
    to: "mcp-servicenow",
    kind: "calls",
    provenance: "observed",
    status: "attention",
    calls: 22,
    p95Ms: 2400,
    loop: true,
  },
  {
    id: "e8",
    from: "k8s-ops-agent",
    to: "qdrant-runbooks",
    kind: "calls",
    provenance: "observed",
    status: "ok",
    calls: 8,
  },
  {
    id: "e9",
    from: "incident-triage-agent",
    to: "ai-defense",
    kind: "calls",
    provenance: "observed",
    status: "attention",
    calls: 3,
  },
  {
    id: "e10",
    from: "incident-triage-agent",
    to: "pod-triage",
    kind: "runs_on",
    provenance: "observed",
    status: "ok",
  },
  {
    id: "e11",
    from: "pod-triage",
    to: "leaf-dc1",
    kind: "egresses",
    provenance: "observed",
    status: "ok",
  },
];

export const DEMO_GRAPH: AgentGraph = { nodes, edges, capped: false };

export const DEMO_KPIS: readonly AgentFleetKpi[] = [
  {
    id: "agents",
    label: "Active agents",
    value: "3",
    unit: "agents",
    status: "ok",
    sparkline: [2, 2, 3, 3, 3],
  },
  {
    id: "attention",
    label: "Attention rate",
    value: "18",
    unit: "%",
    status: "attention",
    sparkline: [4, 6, 9, 14, 18],
    hint: "Loop on mcp-servicenow plus one AI Defense block",
  },
  {
    id: "tokens",
    label: "Token burn",
    value: "19.0k",
    unit: "tok",
    status: "ok",
    sparkline: [8, 11, 14, 16, 19],
  },
  {
    id: "latency",
    label: "Tool/LLM p95",
    value: "2400",
    unit: "ms",
    status: "attention",
    sparkline: [410, 640, 812, 1800, 2400],
  },
];

export const DEMO_SPANS: readonly AgentSessionSpan[] = [
  {
    id: "1111111111111111",
    name: "incident-triage-agent",
    operation: "invoke_agent",
    startMs: 0,
    durationMs: 812,
    tokens: 4380,
    status: "ok",
    finishReason: "stop",
    nodeId: "incident-triage-agent",
  },
  {
    id: "2222222222222222",
    parentId: "1111111111111111",
    name: "mcp-servicenow create_incident",
    operation: "execute_tool",
    startMs: 120,
    durationMs: 2400,
    status: "attention",
    nodeId: "mcp-servicenow",
  },
  {
    id: "3333333333333333",
    parentId: "1111111111111111",
    name: "Cisco AI Defense",
    operation: "chat",
    startMs: 620,
    durationMs: 96,
    status: "attention",
    finishReason: "content_filter",
    securityEventId: "aidefense-block-9",
    nodeId: "ai-defense",
  },
];

export interface AgentDriftFinding {
  id: string;
  title: string;
  detail: string;
  status: AgentCoverageStatus;
}

export const DEMO_DRIFT: readonly AgentDriftFinding[] = [
  {
    id: "loop-snow",
    title: "Runaway tool loop",
    detail: "mcp-servicenow create_incident repeated 8 times in one session.",
    status: "attention",
  },
  {
    id: "guardrail",
    title: "Guardrail block",
    detail: "Cisco AI Defense content_filter on conversation conv-inc-42.",
    status: "attention",
  },
  {
    id: "shadow",
    title: "Shadow AI egress",
    detail: "jupyter-untracked-3 called api.anthropic.com with no gen_ai span.",
    status: "attention",
  },
];

export interface AgentImpactRow {
  id: string;
  label: string;
  classification: AgentImpactClass;
  reason: string;
}

export function classifyBlastRadius(targetId: string): AgentImpactRow[] {
  if (targetId === "openai") {
    return [
      {
        id: "incident-triage-agent",
        label: "incident-triage-agent",
        classification: "degraded",
        reason: "Fallback Anthropic model is present on a sub-agent.",
      },
      {
        id: "network-diag-agent",
        label: "network-diag-agent",
        classification: "unverified",
        reason: "Uses Anthropic only.",
      },
    ];
  }
  if (targetId === "mcp-servicenow") {
    return [
      {
        id: "incident-triage-agent",
        label: "incident-triage-agent",
        classification: "outage",
        reason: "Single-homed on mcp-servicenow for ticket writeback.",
      },
    ];
  }
  if (targetId === "leaf-dc1") {
    return [
      {
        id: "incident-triage-agent",
        label: "incident-triage-agent",
        classification: "degraded",
        reason: "Pod has a second fabric uplink; not verified in this window.",
      },
    ];
  }
  return [
    {
      id: "incident-triage-agent",
      label: "incident-triage-agent",
      classification: "unverified",
      reason: "Redundancy was not collected for this target.",
    },
  ];
}

export const DEMO_VERDICT =
  "ServiceNow tool loop, one AI Defense block, and Shadow AI egress on jupyter-untracked-3.";
