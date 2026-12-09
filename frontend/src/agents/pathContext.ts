import type { SearchClient } from "../data/searchClient";
import type { Row } from "../rows";
import { loadStandaloneTrace } from "../trace/standaloneTrace";
import type { AgentSessionSpan } from "./contract";

export type AgentPathContext =
  | { status: "ambiguous" | "unavailable" | "loading" }
  | {
      status: "complete";
      pair: string;
      scope: string;
      observations: string[];
      captures: number;
    };

// A socket match attributes Hubble to the tool. The wider path search stays
// scoped to the endpoint pair and can include other sockets within the second.
export async function loadAgentPathContext(
  client: SearchClient,
  spans: readonly AgentSessionSpan[],
  matches: readonly Row[],
  signal: AbortSignal,
  timezone?: string,
): Promise<AgentPathContext> {
  const first = matches[0];
  if (
    !first ||
    typeof first.routing_scope !== "string" ||
    !matches.every(
      (row) =>
        row.trace_id === first.trace_id &&
        row.span_id === first.span_id &&
        row.routing_scope === first.routing_scope,
    )
  )
    return { status: "ambiguous" };
  const candidates = spans.filter(
    (s) => s.traceId === first.trace_id && s.id === first.span_id,
  );
  const span = candidates[0];
  if (
    candidates.length !== 1 ||
    !span.clientAddress ||
    !span.serverAddress ||
    !span.startNs ||
    !span.endNs
  )
    return { status: "ambiguous" };
  const scope = first.routing_scope;
  const pair = { src: span.clientAddress, dst: span.serverAddress };
  const billion = 1_000_000_000n;
  try {
    const path = await loadStandaloneTrace(client, pair, {
      earliest: String(BigInt(span.startNs) / billion),
      latest: String((BigInt(span.endNs) + billion - 1n) / billion),
      timezone,
      scope,
      signal,
    });
    if (path.warnings.length) return { status: "unavailable" };
    const observations = new Set<string>();
    for (const item of path.rows) {
      const row = item as Row;
      if (row?.row_type !== "observation" || row.scope !== scope) continue;
      const label = [
        row.flow_source,
        row.observer_device ?? row.observer,
        row.direction,
      ]
        .filter((v): v is string => typeof v === "string" && !!v)
        .join(" · ");
      if (label) observations.add(label);
    }
    return {
      status: "complete",
      pair: pair.src + " → " + pair.dst,
      scope,
      observations: [...observations].sort(),
      captures: path.evidence.length,
    };
  } catch {
    signal.throwIfAborted();
    return { status: "unavailable" };
  }
}
