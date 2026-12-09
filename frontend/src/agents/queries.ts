import type { AgentSessionSpan } from "./contract";
import { isIpLiteral } from "../trace/standaloneTrace";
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
  "_time",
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
  "start_time",
  "end_time",
  "network.transport",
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
  "gen_ai.usage.input_tokens",
  "gen_ai.usage.output_tokens",
  "mcp.method.name",
  "client.address",
  "client.port",
  "server.address",
  "server.port",
  "http.response.status_code",
  "graph.node.id",
  "graph.node.parent_id",
  "gen_ai.security.event_id",
] as const;

// Splunk HEC's OTel exporter retains semantic span fields under attributes.
// Keep accepting feeds that already extract the same fields at the top level.
export const AGENT_SPAN_PREDICATE =
  '("gen_ai.agent.name"=* OR "attributes.gen_ai.agent.name"=* OR "mcp.method.name"=* OR "attributes.mcp.method.name"=*)';

export function agentSpanNormalization(): string {
  const assignments = AGENT_OTEL_FIELDS.filter((field) => field !== "_time")
    .map((field) => {
      if (field === "duration_ms") {
        return "duration_ms=coalesce(tonumber(mvindex(duration_ms, 0)), (tonumber(mvindex(end_time, 0)) - tonumber(mvindex(start_time, 0))) / 1000000)";
      }
      if (field === "span_kind") {
        return "span_kind=mvindex(coalesce(span_kind, kind), 0)";
      }
      if (field === "status_code") {
        return "status_code=mvindex(coalesce(status_code, 'status.code'), 0)";
      }
      const nested =
        field.startsWith("gen_ai.") ||
        field.startsWith("mcp.") ||
        field.startsWith("client.") ||
        field.startsWith("server.") ||
        field === "network.transport" ||
        field === "http.response.status_code" ||
        field === "error.type";
      const source = nested
        ? `coalesce('${field}', 'attributes.${field}')`
        : `'${field}'`;
      return `"${field}"=mvindex(${source}, 0)`;
    })
    .join(", ");
  return `| spath | eval ${assignments}`;
}

function requireIndex(name: string): string {
  const error = validateIndexName(name);
  if (error) throw new Error(error);
  return literal(name);
}

export function buildAgentIndexProbe(index: string): string {
  return `| eventcount summarize=false index=${requireIndex(index)} | head 1 | table index`;
}

export function buildAgentTraceSearch(options: {
  index: string;
  agentName?: string;
  conversationId?: string;
  traceId?: string;
  maxRows?: number;
}): string {
  const index = requireIndex(options.index);
  const head = Math.min(256, Math.max(1, Math.trunc(options.maxRows ?? 256)));
  const predicates: string[] = [];
  if (options.traceId?.trim()) {
    predicates.push(`trace_id="${literal(options.traceId.trim(), 128)}"`);
  }
  if (options.conversationId?.trim()) {
    const val = literal(options.conversationId.trim(), 128);
    predicates.push(
      `("gen_ai.conversation.id"="${val}" OR "attributes.gen_ai.conversation.id"="${val}")`,
    );
  }
  if (options.agentName?.trim()) {
    const val = literal(options.agentName.trim(), 128);
    predicates.push(
      `("gen_ai.agent.name"="${val}" OR "attributes.gen_ai.agent.name"="${val}" OR "service.name"="${val}")`,
    );
  }
  if (!predicates.length) {
    predicates.push(AGENT_SPAN_PREDICATE);
  }
  const spl =
    `search index=${index} sourcetype="otel:traces" ${predicates.join(" ")} ` +
    `| head 2049 | eventstats count AS adm_input_rows ` +
    `${agentSpanNormalization()} ` +
    `| eval tool_key=coalesce('gen_ai.tool.call.id', span_id) ` +
    `| dedup keepempty=true trace_id tool_key span_kind ` +
    `| head ${head + 1} ` +
    `| table adm_input_rows ${AGENT_OTEL_FIELDS.join(" ")}`;
  assertAgentSplSafe(spl);
  return spl;
}

export function buildAgentFleetSearch(options: {
  index: string;
  agentName?: string;
}): string {
  const index = requireIndex(options.index);
  const agent = options.agentName?.trim();
  const value = agent ? `"${literal(agent, 128)}"` : "*";
  const filter = ` ("gen_ai.agent.name"=${value} OR "attributes.gen_ai.agent.name"=${value})`;
  const spl =
    `search index=${index} sourcetype="otel:traces"${filter} ` +
    `${agentSpanNormalization()} ` +
    `| eval tool_key=coalesce('gen_ai.tool.call.id', span_id) ` +
    `| stats dc(tool_key) AS calls, ` +
    `p95(duration_ms) AS p95, ` +
    `dc("gen_ai.conversation.id") AS conversations, ` +
    `latest(trace_id) AS last_trace_id ` +
    `by "gen_ai.agent.name" "service.name" "deployment.environment.name" "k8s.cluster.name" "k8s.namespace.name" ` +
    `| head 100 ` +
    `| table "gen_ai.agent.name" "service.name" "deployment.environment.name" "k8s.cluster.name" "k8s.namespace.name" calls p95 conversations last_trace_id`;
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

/** Attribute a Hubble event only when exactly one eligible tool span matches it. */
export function buildAgentHubbleEvidenceSearch(
  spans: readonly AgentSessionSpan[],
): string | undefined {
  const pairs = new Set<string>();
  const matches: string[] = [];
  for (const span of spans) {
    const {
      clientAddress: src,
      serverAddress: dst,
      cluster,
      namespace,
      podName,
      traceId,
    } = span;
    if (
      span.operation !== "execute_tool" ||
      !/^(?:SPAN_KIND_)?CLIENT$/i.test(span.spanKind ?? "") ||
      !src ||
      !dst ||
      src === dst ||
      !isIpLiteral(src) ||
      !isIpLiteral(dst) ||
      !cluster ||
      !namespace ||
      !podName ||
      !traceId ||
      !/^[0-9a-f]{32}$/.test(traceId) ||
      !/^[0-9a-f]{16}$/.test(span.id) ||
      ![cluster, namespace, podName].every((s) =>
        /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$/.test(s),
      ) ||
      span.transport?.toLowerCase() !== "tcp"
    )
      continue;
    const ports = [span.clientPort, span.serverPort];
    if (
      !ports.every((p) => p && /^[1-9]\d{0,4}$/.test(p) && Number(p) <= 65535)
    )
      continue;
    if (
      !span.startNs ||
      !span.endNs ||
      !/^\d{16,20}$/.test(span.startNs) ||
      !/^\d{16,20}$/.test(span.endNs)
    )
      continue;
    if (BigInt(span.startNs) >= BigInt(span.endNs)) continue;
    const start = span.startNs.slice(0, -9) + "." + span.startNs.slice(-9);
    const end = span.endNs.slice(0, -9) + "." + span.endNs.slice(-9);
    pairs.add(`(TERM(${src}) AND TERM(${dst}))`);
    const scope = `cluster="${cluster}" AND observed>=${start} AND observed<=${end} AND valid_start<=${start} AND valid_stop>=${end}`;
    for (const reply of [false, true]) {
      const tuple = `adm_hp_src="${reply ? dst : src}" AND adm_hp_dst="${reply ? src : dst}" AND adm_hp_sport=${ports[reply ? 1 : 0]} AND adm_hp_dport=${ports[reply ? 0 : 1]}`;
      const caller = `adm_${reply ? "dst" : "src"}_pod="${namespace}/${podName}"`;
      matches.push(
        `if(${scope} AND ${tuple} AND ${caller}, "${traceId}/${span.id}/${reply ? "reverse" : "forward"}", null())`,
      );
    }
  }
  // An oversized selection cannot rule out overlapping spans by truncating.
  if (!matches.length || matches.length > 64) return undefined;
  const spl =
    `search \`adm_index_hubble\` \`adm_hubble_sourcetypes\` (${[...pairs].join(" OR ")}) ` +
    '| eval adm_kind="hubble" | `adm_path_hubble_fields` | where adm_hp_proto="tcp" ' +
    "| eval observed=`adm_iso_time(adm_hp_time)`, cluster='k8s.cluster.name', observer=lower(cluster), mapping=0 " +
    '| inputlookup append=true adm_observer_scope WHERE observer_kind="cluster" ' +
    '| eval mapping=coalesce(mapping,1), scope_ok=if(mapping=1 AND mapping_status="mapped" AND isnotnull(scope),1,0) ' +
    "| eventstats sum(mapping) AS mappings sum(scope_ok) AS verified values(eval(if(scope_ok=1,scope,null()))) AS routing_scope max(valid_from) AS valid_start min(valid_end) AS valid_stop by observer " +
    "| where mapping=0 AND mappings=1 AND verified=1 AND mvcount(routing_scope)=1 " +
    `| eval proof=mvappend(${matches.join(",")}) | where mvcount(proof)=1 ` +
    '| eval parts=split(proof,"/"), trace_id=mvindex(parts,0), span_id=mvindex(parts,1), direction=mvindex(parts,2), node=adm_hp_node, verdict=adm_hp_verdict ' +
    "| stats count AS records by trace_id span_id direction verdict node routing_scope";
  assertAgentSplSafe(spl);
  return spl;
}
