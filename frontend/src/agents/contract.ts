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
  provider?: string;
  model?: string;
  calls?: number;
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

export interface AgentGraph {
  nodes: AgentNode[];
  edges: AgentEdge[];
  capped: boolean;
}

export interface AgentSessionSpan {
  id: string;
  parentId?: string;
  name: string;
  operation: string;
  startMs: number;
  durationMs: number;
  tokens?: number;
  status: AgentCoverageStatus;
  finishReason?: string;
  securityEventId?: string;
  nodeId?: string;
}
