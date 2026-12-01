import { validateIndexName } from "../data/deploymentHealth";
import { literal } from "../data/evidence";

const FORBIDDEN_SENSITIVE_FIELDS = new Set([
  "gen_ai.input.messages",
  "gen_ai.output.messages",
  "gen_ai.system_instructions",
  "gen_ai.tool.definitions",
  "gen_ai.tool.call.arguments",
  "gen_ai.tool.call.result",
  "gen_ai.retrieval.query.text",
  "gen_ai.retrieval.documents",
  "cookie",
  "authorization",
  "src_user",
  "_raw",
]);

function assertAgentSplSafe(spl: string): void {
  if (/\|\s*(?:fields|table)\s+\*/i.test(spl)) {
    throw new Error("Agent search must not use wildcard field projections.");
  }
  const withoutRhs = spl.replace(/=\s*"(?:\\.|[^"\\])*"/g, "=").toLowerCase();
  const tokens = withoutRhs.match(/[a-z_][a-z0-9_.]*/g) ?? [];
  for (const token of tokens) {
    const segments = token.split(".");
    if (
      FORBIDDEN_SENSITIVE_FIELDS.has(token) ||
      segments.some((segment) => FORBIDDEN_SENSITIVE_FIELDS.has(segment))
    ) {
      throw new Error(`Agent search projects a forbidden field: ${token}`);
    }
  }
}

export const AGENT_OTEL_FIELDS = [
  "trace_id",
  "span_id",
  "parent_span_id",
  "span_kind",
  "service.name",
  "deployment.environment.name",
  "k8s.cluster.name",
  "k8s.namespace.name",
  "k8s.pod.name",
  "duration_ms",
  "status_code",
  "error.type",
  "gen_ai.operation.name",
  "gen_ai.agent.name",
  "gen_ai.conversation.id",
  "gen_ai.provider.name",
  "gen_ai.system",
  "gen_ai.request.model",
  "gen_ai.response.model",
  "gen_ai.response.finish_reasons",
  "gen_ai.tool.name",
  "gen_ai.tool.type",
  "gen_ai.tool.call.id",
  "mcp.method.name",
  "server.address",
  "graph.node.id",
  "graph.node.parent_id",
  "gen_ai.security.event_id",
] as const;

function requireIndex(name: string): string {
  const error = validateIndexName(name);
  if (error) throw new Error(error);
  return literal(name);
}

export function buildAgentTraceSearch(options: {
  index: string;
  conversationId?: string;
  maxRows?: number;
}): string {
  const index = requireIndex(options.index);
  const head = Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256)));
  const conversation = options.conversationId
    ? ` "gen_ai.conversation.id"=${literal(options.conversationId)}`
    : ' "gen_ai.agent.name"=*';
  const spl =
    `search index=${index} sourcetype="otel:traces"${conversation} ` +
    `| eval tool_key=coalesce('gen_ai.tool.call.id', span_id) ` +
    `| dedup tool_key ` +
    `| head ${head} ` +
    `| table ${AGENT_OTEL_FIELDS.join(" ")}`;
  assertAgentSplSafe(spl);
  return spl;
}

export function buildAgentFleetSearch(options: { index: string }): string {
  const index = requireIndex(options.index);
  const spl =
    `search index=${index} sourcetype="otel:traces" "gen_ai.agent.name"=* ` +
    `| eval tool_key=coalesce('gen_ai.tool.call.id', span_id) ` +
    `| stats dc(tool_key) AS calls, ` +
    `p95(duration_ms) AS p95, ` +
    `dc("gen_ai.agent.name") AS agents ` +
    `by "gen_ai.agent.name" "service.name" "k8s.cluster.name" "k8s.namespace.name" ` +
    `| head 100 ` +
    `| table "gen_ai.agent.name" "service.name" "k8s.cluster.name" "k8s.namespace.name" calls p95 agents`;
  assertAgentSplSafe(spl);
  return spl;
}

export function buildAgentObsSearch(options: { index: string }): string {
  const index = requireIndex(options.index);
  const spl =
    `search index=${index} sourcetype="atlas:agent_obs" event_type=agent_metric ` +
    `| eval qualified=\`adm_agent_obs_schema_qualified\` ` +
    `| where qualified=1 ` +
    `| head 64 ` +
    `| table agent_name evaluator score guardrail verdict input_tokens output_tokens estimated_cost_usd`;
  assertAgentSplSafe(spl);
  return spl;
}
