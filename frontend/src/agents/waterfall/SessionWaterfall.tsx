import { strictIp } from "../../ip";
import { buildProtocolSearchUrl } from "../../protocols/shared/filterSpl";
import { pageURL } from "../../app/urlState";
import type { AgentSessionSpan, AgentTimeWindow } from "../contract";

function formatUtcTime(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(11, 23)}Z`;
}

export function buildSpanMapUrl(
  span: AgentSessionSpan,
  fallbackWindow?: AgentTimeWindow,
): string | undefined {
  const src = span.clientAddress || span.podName || span.serviceName;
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

/** Inspect independent exporter records in a two-minute window around the span. */
export function flowRecordsUrl(span: AgentSessionSpan): string | undefined {
  const { clientAddress, serverAddress, clientPort, serverPort, timestampMs } =
    span;
  const validPort = (value?: string) =>
    !!value && /^[1-9][0-9]{0,4}$/.test(value) && Number(value) <= 65535;
  if (
    !clientAddress ||
    !strictIp(clientAddress) ||
    !serverAddress ||
    !strictIp(serverAddress) ||
    !validPort(clientPort) ||
    !validPort(serverPort) ||
    !timestampMs ||
    !Number.isFinite(timestampMs)
  )
    return;
  const time = Math.floor(timestampMs / 1000);
  const forward = `(src_ip="${clientAddress}" dest_ip="${serverAddress}" src_port=${clientPort} dest_port=${serverPort})`;
  const reverse = `(src_ip="${serverAddress}" dest_ip="${clientAddress}" src_port=${serverPort} dest_port=${clientPort})`;
  const search =
    "search `adm_index_netflow` sourcetype=stream:netflow " +
    `(${forward} OR ${reverse})` +
    ' | eval transport=coalesce(transport, case(protoid=6,"tcp", protoid=17,"udp", protoid=132,"sctp", true(),"unknown")), observation_domain_id=coalesce(observation_domain_id,"unknown"), evidence_status="candidate", limitation="Exporter records corroborate a socket tuple; they do not establish per-request identity, routing scope, NAT ownership or hop order."' +
    " | stats count AS records min(_time) AS first_seen max(_time) AS last_seen values(protoid) AS protoid values(evidence_status) AS evidence_status values(limitation) AS limitation by exporter_ip observation_domain_id transport src_ip src_port dest_ip dest_port | convert ctime(first_seen) ctime(last_seen)";
  return buildProtocolSearchUrl(
    new URLSearchParams({
      q: search,
      earliest: String(time - 60),
      latest: String(time + 61),
    }),
  );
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
          const flowUrl = flowRecordsUrl(span);
          return (
            <li
              key={JSON.stringify([span.traceId, span.id])}
              className="agents-span-row"
            >
              <button
                type="button"
                className={
                  selected ? "agents-span agents-span-selected" : "agents-span"
                }
                onClick={() => onSelect(span.nodeId ?? span.id)}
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
                  {span.clientAddress &&
                    ` · ${span.clientAddress}${span.clientPort ? ":" + span.clientPort : ""} → `}
                  {span.serverAddress &&
                    `${span.clientAddress ? "" : " · "}${span.serverAddress}${span.serverPort ? ":" + span.serverPort : ""}`}
                  {span.httpStatusCode && ` · HTTP ${span.httpStatusCode}`}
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
              <div>
                {flowUrl && (
                  <a className="agents-hop-link" href={flowUrl}>
                    Inspect candidate flow records
                  </a>
                )}
                {mapUrl ? (
                  <a className="agents-hop-link" href={mapUrl}>
                    Trace hop on Map
                  </a>
                ) : null}
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
