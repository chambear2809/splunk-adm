import type { Row } from "../rows";
import {
  MAX_AGENT_GRAPH_NODES,
  MAX_AGENT_TRACE_SPANS,
  type AgentCoverageStatus,
  type AgentDriftFinding,
  type AgentEdge,
  type AgentEdgeKind,
  type AgentFleetKpi,
  type AgentFleetRow,
  type AgentGraph,
  type AgentImpactRow,
  type AgentNode,
  type AgentSessionSpan,
} from "./contract";

function str(row: Row, key: string): string {
  const value = row[key];
  return typeof value === "string" && value.trim() ? value.trim() : "";
}

function num(row: Row, key: string): number {
  const value = Number(row[key]);
  return Number.isFinite(value) ? value : 0;
}

function parseTimestampMs(raw: unknown): number | undefined {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return raw > 1e12 ? raw : raw * 1000;
  }
  if (typeof raw === "string" && raw.trim()) {
    const asNum = Number(raw);
    if (Number.isFinite(asNum)) return asNum > 1e12 ? asNum : asNum * 1000;
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function percentile95(values: readonly number[]): number {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil(sorted.length * 0.95) - 1),
  );
  return sorted[idx];
}

function isSpanError(row: Row): boolean {
  const rawStatus = row.status_code;
  const status =
    str(row, "status_code") ||
    (typeof rawStatus === "number" && Number.isFinite(rawStatus)
      ? String(rawStatus)
      : "");
  const finish = str(row, "gen_ai.response.finish_reasons");
  return (
    /^(2|5\d\d|429|STATUS_CODE_ERROR|ERROR)$/i.test(status) ||
    Boolean(str(row, "error.type")) ||
    /(content_filter|length)/i.test(finish)
  );
}

export interface LiveAgentAnalysis {
  verdict: string;
  status: AgentCoverageStatus;
  kpis: AgentFleetKpi[];
  graph: AgentGraph;
  spans: AgentSessionSpan[];
  fleet: AgentFleetRow[];
  findings: AgentDriftFinding[];
}

export function classifyLiveBlastRadius(
  graph: AgentGraph,
  targetId: string,
): AgentImpactRow[] {
  const target = graph.nodes.find((node) => node.id === targetId);
  if (!target) {
    return [
      {
        id: "unverified-target",
        label: targetId || "Unknown target",
        classification: "unverified",
        reason: "Target node is not present in the discovered topology.",
      },
    ];
  }
  const reverse = new Map<string, AgentEdge[]>();
  const outgoingByNode = new Map<string, AgentEdge[]>();
  for (const edge of graph.edges) {
    const rev = reverse.get(edge.to) ?? [];
    rev.push(edge);
    reverse.set(edge.to, rev);
    const out = outgoingByNode.get(edge.from) ?? [];
    out.push(edge);
    outgoingByNode.set(edge.from, out);
  }
  const visited = new Set<string>([targetId]);
  const queue = [targetId];
  while (queue.length) {
    const current = queue.shift()!;
    for (const edge of reverse.get(current) ?? []) {
      if (!visited.has(edge.from)) {
        visited.add(edge.from);
        queue.push(edge.from);
      }
    }
  }
  const nodeById = new Map(graph.nodes.map((node) => [node.id, node]));
  const impacted: AgentImpactRow[] = [];
  for (const id of visited) {
    if (id === targetId) continue;
    const node = nodeById.get(id);
    if (!node || (node.kind !== "agent" && node.kind !== "sub_agent")) continue;
    const directOut = outgoingByNode.get(id) ?? [];
    const peerOfSameKind = directOut
      .map((edge) => nodeById.get(edge.to))
      .filter(
        (peer): peer is AgentNode =>
          Boolean(peer) && peer!.id !== targetId && peer!.kind === target.kind,
      );
    const hasHealthyFallback = peerOfSameKind.some(
      (peer) => peer.status === "ok",
    );
    impacted.push({
      id: node.id,
      label: node.label,
      classification: hasHealthyFallback ? "degraded" : "outage",
      reason: hasHealthyFallback
        ? `Fallback ${target.kind} (${peerOfSameKind[0].label}) observed in topology.`
        : `Single-homed dependency on ${target.label} with no observed fallback.`,
    });
  }
  if (!impacted.length) {
    return [
      {
        id: target.id,
        label: target.label,
        classification: "unverified",
        reason: "No upstream agent dependency edges observed for this target.",
      },
    ];
  }
  return impacted.sort((a, b) =>
    a.classification === b.classification
      ? a.label.localeCompare(b.label)
      : a.classification === "outage"
        ? -1
        : 1,
  );
}

export function buildLiveAgentAnalysis(options: {
  traceRows: readonly Row[];
  baselineRows?: readonly Row[];
  aoRows?: readonly Row[];
}): LiveAgentAnalysis {
  const { traceRows, baselineRows = [], aoRows = [] } = options;
  if (!traceRows.length) {
    return {
      verdict:
        "None observed — no OTel gen_ai or MCP spans matched this window.",
      status: "none_observed",
      kpis: [
        {
          id: "agents",
          label: "Active agents",
          value: "0",
          unit: "agents",
          status: "none_observed",
        },
        {
          id: "attention",
          label: "Attention rate",
          value: "0.0",
          unit: "%",
          status: "none_observed",
        },
        {
          id: "tokens",
          label: "Token burn",
          value: "0",
          unit: "tok",
          status: "none_observed",
        },
        {
          id: "latency",
          label: "Tool/LLM p95",
          value: "0",
          unit: "ms",
          status: "none_observed",
        },
      ],
      graph: { nodes: [], edges: [], capped: false },
      spans: [],
      fleet: [],
      findings: [],
    };
  }

  const nodeMap = new Map<string, AgentNode>();
  const edgeMap = new Map<string, AgentEdge>();
  const fleetMap = new Map<
    string,
    {
      agentName: string;
      serviceName: string;
      environment?: string;
      cluster?: string;
      namespace?: string;
      calls: number;
      errors: number;
      tokens: number;
      durations: number[];
      conversations: Set<string>;
      lastTraceId?: string;
    }
  >();

  const ensureNode = (candidate: AgentNode): AgentNode => {
    const existing = nodeMap.get(candidate.id);
    if (!existing) {
      nodeMap.set(candidate.id, { ...candidate });
      return nodeMap.get(candidate.id)!;
    }
    existing.calls = (existing.calls ?? 0) + (candidate.calls ?? 0);
    existing.errors = (existing.errors ?? 0) + (candidate.errors ?? 0);
    existing.tokens = (existing.tokens ?? 0) + (candidate.tokens ?? 0);
    if (candidate.status === "attention") existing.status = "attention";
    if (!existing.serviceName && candidate.serviceName)
      existing.serviceName = candidate.serviceName;
    if (!existing.environment && candidate.environment)
      existing.environment = candidate.environment;
    if (!existing.cluster && candidate.cluster)
      existing.cluster = candidate.cluster;
    if (!existing.namespace && candidate.namespace)
      existing.namespace = candidate.namespace;
    if (!existing.podName && candidate.podName)
      existing.podName = candidate.podName;
    if (!existing.serverAddress && candidate.serverAddress)
      existing.serverAddress = candidate.serverAddress;
    if (!existing.traceId && candidate.traceId)
      existing.traceId = candidate.traceId;
    if (!existing.conversationId && candidate.conversationId)
      existing.conversationId = candidate.conversationId;
    return existing;
  };

  const addEdge = (
    from: string,
    to: string,
    kind: AgentEdgeKind,
    provenance: "observed" | "inferred",
    status: AgentCoverageStatus,
    tokens: number,
  ) => {
    if (from === to) return;
    const id = `${from}->${to}:${kind}`;
    const existing = edgeMap.get(id);
    if (!existing) {
      edgeMap.set(id, {
        id,
        from,
        to,
        kind,
        provenance,
        status,
        calls: 1,
        tokens,
      });
    } else {
      existing.calls = (existing.calls ?? 0) + 1;
      existing.tokens = (existing.tokens ?? 0) + tokens;
      if (status === "attention") existing.status = "attention";
      if (provenance === "observed") existing.provenance = "observed";
    }
  };

  const spanById = new Map<string, { agentId: string; row: Row }>();
  const normalizedTimestamps = traceRows
    .map((row) => parseTimestampMs(row._time))
    .filter((ts): ts is number => ts !== undefined);
  const minTs = normalizedTimestamps.length
    ? Math.min(...normalizedTimestamps)
    : 0;

  const allDurations: number[] = [];
  let totalTokens = 0;
  let totalErrors = 0;
  const spans: AgentSessionSpan[] = [];
  const findings: AgentDriftFinding[] = [];
  const findingIds = new Set<string>();
  const pushFinding = (finding: AgentDriftFinding) => {
    if (findingIds.has(finding.id)) return;
    findingIds.add(finding.id);
    findings.push(finding);
  };

  // Track consecutive identical tool/MCP calls per conversation/trace for loop detection
  const callsBySession = new Map<string, string[]>();
  const currentPairs = new Set<string>();

  for (let i = 0; i < traceRows.length; i++) {
    const row = traceRows[i];
    const spanId = str(row, "span_id") || `span-${i}`;
    const parentSpanId = str(row, "parent_span_id") || undefined;
    const traceId = str(row, "trace_id") || undefined;
    const conversationId = str(row, "gen_ai.conversation.id") || undefined;
    const serviceName = str(row, "service.name") || undefined;
    const environment = str(row, "deployment.environment.name") || undefined;
    const cluster = str(row, "k8s.cluster.name") || undefined;
    const namespace = str(row, "k8s.namespace.name") || undefined;
    const podName = str(row, "k8s.pod.name") || undefined;
    const clientAddress = str(row, "client.address") || undefined;
    const clientPort = str(row, "client.port") || undefined;
    const serverPort = str(row, "server.port") || undefined;
    const httpStatusCode = str(row, "http.response.status_code") || undefined;
    const serverAddress = str(row, "server.address") || undefined;
    const peerLabel =
      serverAddress && serverPort
        ? `${serverAddress.includes(":") ? "[" + serverAddress + "]" : serverAddress}:${serverPort}`
        : serverAddress;
    const agentName =
      str(row, "gen_ai.agent.name") ||
      str(row, "graph.node.id") ||
      serviceName ||
      "unknown-agent";
    const parentGraphNode = str(row, "graph.node.parent_id");
    const operation =
      str(row, "gen_ai.operation.name") ||
      str(row, "mcp.method.name") ||
      "span";
    const provider =
      str(row, "gen_ai.provider.name") || str(row, "gen_ai.system");
    const requestModel = str(row, "gen_ai.request.model") || undefined;
    const responseModel = str(row, "gen_ai.response.model") || undefined;
    const model = responseModel || requestModel;
    const toolName = str(row, "gen_ai.tool.name") || undefined;
    const mcpMethod = str(row, "mcp.method.name") || undefined;
    const finishReason =
      str(row, "gen_ai.response.finish_reasons") || undefined;
    const securityEventId = str(row, "gen_ai.security.event_id") || undefined;
    const durationMs = Math.max(0, num(row, "duration_ms"));
    const tokens =
      num(row, "gen_ai.usage.input_tokens") +
      num(row, "gen_ai.usage.output_tokens");
    const error = isSpanError(row);
    const status: AgentCoverageStatus = error ? "attention" : "ok";

    totalTokens += tokens;
    if (error) totalErrors += 1;
    if (durationMs > 0) allDurations.push(durationMs);

    const scopeKey = [serviceName, environment, cluster, namespace]
      .map((value) => value || "?")
      .join("/");
    const agentId = `agent:${scopeKey}:${agentName}`;
    ensureNode({
      id: agentId,
      kind: parentGraphNode ? "sub_agent" : "agent",
      label: agentName,
      status,
      serviceName,
      environment,
      cluster,
      namespace,
      podName,
      serverAddress,
      traceId,
      conversationId,
      calls: 1,
      errors: error ? 1 : 0,
      tokens,
    });
    if (traceId) spanById.set(`${traceId}:${spanId}`, { agentId, row });

    if (parentGraphNode) {
      const parentId = `agent:${scopeKey}:${parentGraphNode}`;
      ensureNode({
        id: parentId,
        kind: "agent",
        label: parentGraphNode,
        status: "ok",
        serviceName,
        environment,
        cluster,
        namespace,
      });
      addEdge(parentId, agentId, "handoff", "observed", status, tokens);
    }

    let primaryTargetId = agentId;
    if (securityEventId || provider.toLowerCase() === "aidefense") {
      const guardId = `guardrail:${scopeKey}:cisco-ai-defense`;
      ensureNode({
        id: guardId,
        kind: "guardrail",
        label: "Cisco AI Defense",
        status,
        serverAddress,
        calls: 1,
      });
      addEdge(agentId, guardId, "calls", "observed", status, tokens);
      primaryTargetId = guardId;
      if (error || /content_filter/i.test(finishReason ?? "")) {
        pushFinding({
          id: `guardrail-${securityEventId ?? spanId}`,
          kind: "guardrail",
          title: "Cisco AI Defense guardrail block",
          detail: `Event ${securityEventId ?? spanId} flagged on ${agentName} (${conversationId ?? traceId ?? "window"}).`,
          status: "attention",
        });
      }
    } else if (mcpMethod || toolName) {
      const targetName = serverAddress || toolName || mcpMethod!;
      const toolLabel = toolName || mcpMethod || targetName;
      const toolId = mcpMethod
        ? `mcp:${scopeKey}:${toolLabel}:${peerLabel ?? targetName}`
        : `tool:${scopeKey}:${toolLabel}:${peerLabel ?? targetName}`;
      ensureNode({
        id: toolId,
        kind: mcpMethod ? "mcp" : "tool",
        label: toolLabel,
        status,
        serverAddress,
        calls: 1,
      });
      addEdge(agentId, toolId, "calls", "observed", status, tokens);
      primaryTargetId = toolId;
      currentPairs.add(`${agentName} -> ${targetName}`);
      if (serverAddress) {
        const peerId = `network:${scopeKey}:${peerLabel}`;
        ensureNode({
          id: peerId,
          kind: "network",
          label: peerLabel ?? serverAddress,
          status,
          serverAddress,
        });
        addEdge(toolId, peerId, "egresses", "observed", status, 0);
      }
    } else if (provider || model) {
      const llmLabel = [provider, model].filter(Boolean).join(" ") || "LLM";
      const llmId = `llm:${scopeKey}:${llmLabel}`;
      ensureNode({
        id: llmId,
        kind: "llm",
        label: llmLabel,
        status,
        provider: provider || undefined,
        model,
        serverAddress,
        calls: 1,
        tokens,
      });
      addEdge(agentId, llmId, "calls", "observed", status, tokens);
      primaryTargetId = llmId;
      currentPairs.add(`${agentName} -> ${llmLabel}`);
    }

    if (podName) {
      const podId = `runtime:${scopeKey}:${podName}`;
      ensureNode({
        id: podId,
        kind: "runtime",
        label: podName,
        status: "ok",
        serviceName,
        environment,
        cluster,
        namespace,
        podName,
      });
      addEdge(agentId, podId, "runs_on", "observed", "ok", 0);
    }

    if (serverAddress && primaryTargetId === agentId) {
      const netId = `network:${scopeKey}:${peerLabel}`;
      ensureNode({
        id: netId,
        kind: "network",
        label: peerLabel ?? serverAddress,
        status,
        serverAddress,
      });
      addEdge(agentId, netId, "egresses", "observed", status, 0);
      primaryTargetId = netId;
    }

    // Semantic failure: silent model swap
    if (requestModel && responseModel && requestModel !== responseModel) {
      pushFinding({
        id: `swap-${agentName}-${requestModel}-${responseModel}`,
        kind: "model_swap",
        title: `Silent model swap on ${agentName}`,
        detail: `Requested ${requestModel}, received ${responseModel}.`,
        status: "attention",
      });
    }

    // Semantic failure: truncated / filtered finish reason
    if (finishReason && /(length|content_filter)/i.test(finishReason)) {
      pushFinding({
        id: `finish-${agentName}-${finishReason}-${traceId ?? spanId}`,
        kind: "semantic",
        title: `Non-terminal finish reason (${finishReason})`,
        detail: `${agentName} terminated with ${finishReason} on ${conversationId ?? traceId ?? spanId}.`,
        status: "attention",
      });
    }

    // Loop detection per session
    const sessionKey = JSON.stringify([
      agentId,
      conversationId || traceId || spanId,
    ]);
    const toolSig = toolName || mcpMethod;
    if (toolSig) {
      const seq = callsBySession.get(sessionKey) ?? [];
      seq.push(toolSig);
      callsBySession.set(sessionKey, seq);
      if (
        seq.length >= 3 &&
        seq[seq.length - 1] === seq[seq.length - 2] &&
        seq[seq.length - 2] === seq[seq.length - 3]
      ) {
        const edgeKey = `${agentId}->${primaryTargetId}:calls`;
        const edge = edgeMap.get(edgeKey);
        if (edge) {
          edge.loop = true;
          edge.status = "attention";
        }
        pushFinding({
          id: `loop-${sessionKey}-${toolSig}`,
          kind: "loop",
          title: `Runaway tool loop on ${toolSig}`,
          detail: `${agentName} invoked ${toolSig} 3+ consecutive times in ${sessionKey}.`,
          status: "attention",
        });
      }
    }

    // Fleet aggregation
    const fleetKey = agentId;
    const bucket = fleetMap.get(fleetKey) ?? {
      agentName,
      serviceName: serviceName ?? agentName,
      environment,
      cluster,
      namespace,
      calls: 0,
      errors: 0,
      tokens: 0,
      durations: [],
      conversations: new Set<string>(),
      lastTraceId: traceId,
    };
    bucket.calls += 1;
    if (error) bucket.errors += 1;
    bucket.tokens += tokens;
    if (durationMs > 0) bucket.durations.push(durationMs);
    if (conversationId) bucket.conversations.add(conversationId);
    if (traceId) bucket.lastTraceId = traceId;
    fleetMap.set(fleetKey, bucket);

    if (spans.length < MAX_AGENT_TRACE_SPANS) {
      const ts = parseTimestampMs(row._time);
      spans.push({
        id: spanId,
        spanKind: str(row, "span_kind"),
        startNs: str(row, "start_time"),
        endNs: str(row, "end_time"),
        transport: str(row, "network.transport"),
        parentId: parentSpanId,
        traceId,
        conversationId,
        name:
          [agentName, toolName || mcpMethod || model]
            .filter(Boolean)
            .join(" · ") || operation,
        operation,
        startMs: ts !== undefined && minTs ? Math.max(0, ts - minTs) : i * 40,
        timestampMs: ts,
        durationMs: Math.max(1, Math.round(durationMs)),
        tokens: tokens || undefined,
        status,
        finishReason,
        securityEventId,
        serviceName,
        environment,
        cluster,
        namespace,
        podName,
        serverAddress,
        clientAddress,
        clientPort,
        serverPort,
        httpStatusCode,
        requestModel,
        responseModel,
        nodeId: primaryTargetId,
      });
    }
  }

  // Link parent_span_id handoffs between distinct agents
  for (const [, info] of spanById) {
    const parentSpan = str(info.row, "parent_span_id");
    if (!parentSpan) continue;
    const trace = str(info.row, "trace_id") || "?";
    const parent = spanById.get(`${trace}:${parentSpan}`);
    if (parent && parent.agentId !== info.agentId) {
      addEdge(parent.agentId, info.agentId, "handoff", "observed", "ok", 0);
    }
  }

  // Window-over-window baseline drift
  if (baselineRows.length) {
    const baselinePairs = new Set<string>();
    for (const row of baselineRows) {
      const a = str(row, "gen_ai.agent.name") || str(row, "service.name");
      const t =
        str(row, "server.address") ||
        str(row, "gen_ai.tool.name") ||
        str(row, "mcp.method.name") ||
        [str(row, "gen_ai.provider.name"), str(row, "gen_ai.response.model")]
          .filter(Boolean)
          .join(" ");
      if (a && t) baselinePairs.add(`${a} -> ${t}`);
    }
    for (const pair of currentPairs) {
      if (!baselinePairs.has(pair)) {
        pushFinding({
          id: `drift-${pair}`,
          kind: "drift",
          title: `New dependency drift: ${pair}`,
          detail: "Not observed in the preceding baseline window.",
          status: "attention",
        });
      }
    }
  }

  // Surface Splunk AO evaluator / guardrail findings when present
  for (const ao of aoRows) {
    const verdict = str(ao, "verdict");
    const evaluator = str(ao, "evaluator") || "evaluator";
    const agent = str(ao, "agent_name") || "agent";
    const score = num(ao, "score");
    if (/fail|block|alert/i.test(verdict) || (score > 0 && score < 0.7)) {
      pushFinding({
        id: `ao-${agent}-${evaluator}`,
        kind: "guardrail",
        title: `AO ${evaluator} regression on ${agent}`,
        detail: `Verdict ${verdict || "low score"} (score ${score.toFixed(2)}).`,
        status: "attention",
      });
    }
  }

  const allNodes = [...nodeMap.values()];
  const capped = allNodes.length > MAX_AGENT_GRAPH_NODES;
  const nodes = capped ? allNodes.slice(0, MAX_AGENT_GRAPH_NODES) : allNodes;
  const keptIds = new Set(nodes.map((node) => node.id));
  const edges = [...edgeMap.values()].filter(
    (edge) => keptIds.has(edge.from) && keptIds.has(edge.to),
  );

  const fleet: AgentFleetRow[] = [...fleetMap.entries()]
    .map(([id, bucket]) => {
      const p95Ms = Math.round(percentile95(bucket.durations));
      const attention = bucket.errors > 0 || p95Ms >= 2000;
      const rowStatus: AgentCoverageStatus = attention ? "attention" : "ok";
      return {
        id,
        agentName: bucket.agentName,
        serviceName: bucket.serviceName,
        environment: bucket.environment,
        cluster: bucket.cluster,
        namespace: bucket.namespace,
        status: rowStatus,
        attention,
        calls: bucket.calls,
        errors: bucket.errors,
        tokens: bucket.tokens,
        p95Ms,
        conversations: bucket.conversations.size,
        lastTraceId: bucket.lastTraceId,
      };
    })
    .sort(
      (a, b) => Number(b.attention) - Number(a.attention) || b.calls - a.calls,
    );

  const activeAgents = fleet.length;
  const attentionRate = traceRows.length
    ? (totalErrors / traceRows.length) * 100
    : 0;
  const p95 = Math.round(percentile95(allDurations));
  const overallStatus: AgentCoverageStatus = capped
    ? "unknown"
    : findings.length > 0 || totalErrors > 0
      ? "attention"
      : "ok";
  const verdict = capped
    ? "Partial coverage. This graph reached its node limit. Narrow the investigation to inspect all dependencies."
    : overallStatus === "attention"
      ? `${findings.length} loop/semantic/drift finding(s) and ${totalErrors} error span(s) across ${activeAgents} agent(s).`
      : `${activeAgents} agent(s) observed across ${traceRows.length} OTel span(s).`;

  spans.sort((a, b) => a.startMs - b.startMs);

  return {
    verdict,
    status: overallStatus,
    kpis: [
      {
        id: "agents",
        label: "Active agents",
        value: String(activeAgents),
        unit: "agents",
        status: "ok",
      },
      {
        id: "attention",
        label: "Attention rate",
        value: attentionRate.toFixed(1),
        unit: "%",
        status: attentionRate > 0 ? "attention" : "ok",
      },
      {
        id: "tokens",
        label: "Token burn",
        value: totalTokens.toLocaleString("en-US"),
        unit: "tok",
        status: "ok",
      },
      {
        id: "latency",
        label: "Tool/LLM p95",
        value: String(p95),
        unit: "ms",
        status: p95 >= 2000 ? "attention" : "ok",
      },
    ],
    graph: { nodes, edges, capped },
    spans,
    fleet,
    findings,
  };
}
