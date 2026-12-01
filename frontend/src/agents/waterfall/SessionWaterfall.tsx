import type { AgentSessionSpan } from "../contract";

export function SessionWaterfall({
  spans,
  selectedId,
  onSelect,
}: {
  spans: readonly AgentSessionSpan[];
  selectedId?: string;
  onSelect: (id: string) => void;
}) {
  const total = Math.max(
    1,
    ...spans.map((span) => span.startMs + span.durationMs),
  );
  return (
    <section className="agents-waterfall" aria-label="Session waterfall">
      <h2>Session waterfall</h2>
      <ol>
        {spans.map((span) => {
          const left = (span.startMs / total) * 100;
          const width = Math.max(4, (span.durationMs / total) * 100);
          const selected = span.id === selectedId || span.nodeId === selectedId;
          return (
            <li key={span.id}>
              <button
                type="button"
                className={
                  selected ? "agents-span agents-span-selected" : "agents-span"
                }
                onClick={() => onSelect(span.id)}
              >
                <span>{span.name}</span>
                <span>
                  {span.durationMs} ms
                  {span.finishReason ? ` · ${span.finishReason}` : ""}
                  {span.securityEventId ? " · AI Defense" : ""}
                </span>
                <span
                  className={
                    span.status === "attention"
                      ? "agents-span-bar agents-span-bar-attention"
                      : "agents-span-bar"
                  }
                  style={{ marginLeft: `${left}%`, width: `${width}%` }}
                />
              </button>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
