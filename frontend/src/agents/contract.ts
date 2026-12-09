export const AGENTS_SCHEMA = "application_atlas.agent_obs.v1";
export const AGENTS_SOURCETYPE = "atlas:agent_obs";
export const MAX_AGENT_TRACE_SPANS = 256;
export const MAX_AGENT_GRAPH_NODES = 100;

export type AgentNodeKind =
  | "trigger"
  | "agent"
  | "sub_agent"
  | "llm"
  | "mcp"
  | "tool"
  | "retriever"
  | "guardrail"
  | "runtime"
  | "network";

export type AgentEdgeKind =
  "invokes" | "handoff" | "calls" | "runs_on" | "egresses";

export type AgentCoverageStatus =
  "ok" | "attention" | "not_covered" | "none_observed" | "unknown";

export type AgentImpactClass = "outage" | "degraded" | "unverified";

export type AgentProvenance = "observed" | "inferred";

export interface AgentTimeWindow {
  earliest: string;
  latest: string;
}

export interface AgentNode {
  id: string;
  kind: AgentNodeKind;
  label: string;
  status: AgentCoverageStatus;
  serviceName?: string;
  environment?: string;
  cluster?: string;
  namespace?: string;
  podName?: string;
  serverAddress?: string;
  provider?: string;
  model?: string;
  traceId?: string;
  conversationId?: string;
  calls?: number;
  errors?: number;
  tokens?: number;
  p95Ms?: number;
}

export interface AgentEdge {
  id: string;
  from: string;
  to: string;
  kind: AgentEdgeKind;
  provenance: AgentProvenance;
  status: AgentCoverageStatus;
  calls?: number;
  tokens?: number;
  p95Ms?: number;
  loop?: boolean;
}

export interface AgentFleetKpi {
  id: string;
  label: string;
  value: string;
  unit?: string;
  status: AgentCoverageStatus;
  sparkline?: number[];
  hint?: string;
}

export interface AgentFleetRow {
  id: string;
  agentName: string;
  serviceName: string;
  environment?: string;
  cluster?: string;
  namespace?: string;
  status: AgentCoverageStatus;
  attention: boolean;
  calls: number;
  errors: number;
  tokens: number;
  p95Ms: number;
  conversations: number;
  lastTraceId?: string;
}

export interface AgentGraph {
  nodes: AgentNode[];
  edges: AgentEdge[];
  capped: boolean;
}

export interface AgentSessionSpan {
  spanKind?: string;
  startNs?: string;
  endNs?: string;
  transport?: string;
  clientAddress?: string;
  clientPort?: string;
  serverPort?: string;
  httpStatusCode?: string;
  id: string;
  parentId?: string;
  traceId?: string;
  conversationId?: string;
  name: string;
  operation: string;
  startMs: number;
  timestampMs?: number;
  durationMs: number;
  tokens?: number;
  status: AgentCoverageStatus;
  finishReason?: string;
  securityEventId?: string;
  serviceName?: string;
  environment?: string;
  cluster?: string;
  namespace?: string;
  podName?: string;
  serverAddress?: string;
  requestModel?: string;
  responseModel?: string;
  nodeId?: string;
}

export interface AgentDriftFinding {
  id: string;
  title: string;
  detail: string;
  status: AgentCoverageStatus;
  kind?: "loop" | "semantic" | "model_swap" | "guardrail" | "drift";
}

export interface AgentImpactRow {
  id: string;
  label: string;
  classification: AgentImpactClass;
  reason: string;
}
