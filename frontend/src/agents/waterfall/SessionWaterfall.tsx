import { pageURL } from "../../app/urlState";
import type { AgentSessionSpan, AgentTimeWindow } from "../contract";

function formatUtcTime(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(11, 23)}Z`;
}

function buildSpanMapUrl(
  span: AgentSessionSpan,
  fallbackWindow?: AgentTimeWindow,
): string | undefined {
  const src = span.podName || span.serviceName;
  const dst = span.serverAddress;
  if (!src && !dst) return undefined;
  const params = new URLSearchParams();
  if (span.serviceName) params.set("service", span.serviceName);
  if (span.environment) params.set("environment", span.environment);
  if (span.cluster) params.set("cluster", span.cluster);
  if (span.namespace) params.set("namespace", span.namespace);
  if (src && dst) {
    params.set("trace_src", src);
    params.set("trace_dst", dst);
  }
  if (span.timestampMs) {
    const startSec = Math.max(0, Math.floor(span.timestampMs / 1000) - 60);
    const endSec = Math.ceil((span.timestampMs + span.durationMs) / 1000) + 60;
    params.set("earliest", String(startSec));
    params.set("latest", String(endSec));
  } else if (fallbackWindow) {
    params.set("earliest", fallbackWindow.earliest);
    params.set("latest", fallbackWindow.latest);
  }
  return pageURL("map", params);
}

export function SessionWaterfall({
  spans,
  selectedId,
  window: timeWindow,
  onSelect,
}: {
  spans: readonly AgentSessionSpan[];
  selectedId?: string;
  window?: AgentTimeWindow;
  onSelect: (id: string) => void;
}) {
  const total = Math.max(
    1,
    ...spans.map((span) => span.startMs + span.durationMs),
  );
  return (
    <section className="agents-waterfall" aria-label="Session waterfall">
      <h2>Session &amp; trace waterfall</h2>
      <ol>
        {spans.map((span) => {
          const left = (span.startMs / total) * 100;
          const width = Math.max(4, (span.durationMs / total) * 100);
          const selected = span.id === selectedId || span.nodeId === selectedId;
          const mapUrl = buildSpanMapUrl(span, timeWindow);
          return (
            <li key={span.id} className="agents-span-row">
              <button
                type="button"
                className={
                  selected ? "agents-span agents-span-selected" : "agents-span"
                }
                onClick={() => onSelect(span.id)}
              >
                <span>
                  {span.timestampMs
                    ? `${formatUtcTime(span.timestampMs)} · `
                    : ""}
                  <strong>{span.name}</strong>
                  {span.traceId ? ` · trace ${span.traceId.slice(0, 8)}` : ""}
                </span>
                <span>
                  {span.durationMs} ms
                  {span.tokens ? ` · ${span.tokens} tok` : ""}
                  {span.serverAddress ? ` · ${span.serverAddress}` : ""}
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
              {mapUrl ? (
                <a className="agents-hop-link" href={mapUrl}>
                  Trace hop on Map
                </a>
              ) : null}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
