import { useEffect } from "react";
import { isSafeIdentifier, pageURL } from "../app/urlState";
import type {
  AgentCoverageStatus,
  AgentEdge,
  AgentNode,
  AgentTimeWindow,
} from "./contract";

const STATUS_LABEL: Record<AgentCoverageStatus, string> = {
  ok: "OK",
  attention: "Attention",
  not_covered: "Not covered",
  none_observed: "None observed",
  unknown: "Unknown",
};

export function InspectorDrawer({
  node,
  window: timeWindow,
  edges = [],
  nodes = [],
  originUrl,
  onClose,
}: {
  node: AgentNode;
  window?: AgentTimeWindow;
  edges?: readonly AgentEdge[];
  nodes?: readonly AgentNode[];
  originUrl?: string;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const hasMapIdentity = Boolean(
    node.serviceName || node.cluster || node.namespace,
  );
  const mapParams = new URLSearchParams();
  if (node.serviceName) mapParams.set("service", node.serviceName);
  if (node.environment) mapParams.set("environment", node.environment);
  if (node.cluster) mapParams.set("cluster", node.cluster);
  if (node.namespace) mapParams.set("namespace", node.namespace);
  if (timeWindow?.earliest) mapParams.set("earliest", timeWindow.earliest);
  if (timeWindow?.latest) mapParams.set("latest", timeWindow.latest);

  // Derive a source -> destination pair for network path tracing on Map
  const outgoingTarget = edges
    .filter((edge) => edge.from === node.id)
    .map((edge) => nodes.find((candidate) => candidate.id === edge.to))
    .find((target) => target?.serverAddress || target?.provider);
  const traceSrc = node.podName || node.serviceName;
  const traceDst =
    node.serverAddress ||
    outgoingTarget?.serverAddress ||
    outgoingTarget?.label;
  const networkTraceParams =
    traceSrc &&
    traceDst &&
    isSafeIdentifier(traceSrc) &&
    isSafeIdentifier(traceDst)
      ? (() => {
          const params = new URLSearchParams(mapParams);
          params.set("trace_src", traceSrc);
          params.set("trace_dst", traceDst);
          return params;
        })()
      : undefined;

  const protocolSource = node.serviceName ?? node.label;
  const protocolParams = new URLSearchParams({
    p_lens: "agent_protocols",
    ...(isSafeIdentifier(protocolSource) ? { p_src: protocolSource } : {}),
  });
  let safeOriginUrl: string | undefined;
  if (originUrl) {
    try {
      const parsed = new URL(originUrl);
      if (
        parsed.protocol === "https:" &&
        parsed.hostname &&
        !parsed.username &&
        !parsed.password
      ) {
        safeOriginUrl = parsed.origin;
      }
    } catch {
      safeOriginUrl = undefined;
    }
  }
  const showDevice = node.kind === "network" || node.kind === "runtime";
  const deviceParams =
    showDevice && node.label && isSafeIdentifier(node.label)
      ? new URLSearchParams({ id: node.label })
      : undefined;
  return (
    <aside className="agents-drawer" aria-label="Agent inspector">
      <header>
        <h2>{node.label}</h2>
        <button type="button" className="atlas-btn-secondary" onClick={onClose}>
          Close
        </button>
      </header>
      <dl>
        <dt>Kind</dt>
        <dd>{node.kind}</dd>
        <dt>Status</dt>
        <dd>{STATUS_LABEL[node.status]}</dd>
        {node.serviceName ? (
          <>
            <dt>Service</dt>
            <dd>{node.serviceName}</dd>
          </>
        ) : null}
        {node.cluster || node.namespace ? (
          <>
            <dt>Kubernetes</dt>
            <dd>
              {[node.cluster, node.namespace, node.podName]
                .filter(Boolean)
                .join(" / ")}
            </dd>
          </>
        ) : null}
        {node.serverAddress ? (
          <>
            <dt>Endpoint</dt>
            <dd>{node.serverAddress}</dd>
          </>
        ) : null}
        {node.provider ? (
          <>
            <dt>Provider</dt>
            <dd>{node.provider}</dd>
          </>
        ) : null}
        {node.model ? (
          <>
            <dt>Model</dt>
            <dd>{node.model}</dd>
          </>
        ) : null}
        {node.traceId ? (
          <>
            <dt>Trace ID</dt>
            <dd>
              <code>{node.traceId}</code>
            </dd>
          </>
        ) : null}
        {node.calls !== undefined ? (
          <>
            <dt>Calls</dt>
            <dd>{node.calls}</dd>
          </>
        ) : null}
        {node.tokens !== undefined ? (
          <>
            <dt>Tokens</dt>
            <dd>{node.tokens.toLocaleString()}</dd>
          </>
        ) : null}
        {node.p95Ms !== undefined ? (
          <>
            <dt>p95</dt>
            <dd>{node.p95Ms} ms</dd>
          </>
        ) : null}
      </dl>
      <p className="agents-drawer-links">
        {hasMapIdentity ? (
          <>
            <a href={pageURL("map", mapParams)}>Open Map</a>
            {" · "}
          </>
        ) : null}
        {networkTraceParams ? (
          <>
            <a href={pageURL("map", networkTraceParams)}>
              Trace across network
            </a>
            {" · "}
          </>
        ) : null}
        <a href={pageURL("protocols", protocolParams)}>
          AI Agent & MCP Protocols
        </a>
        {deviceParams ? (
          <>
            {" · "}
            <a href={pageURL("device", deviceParams)}>Device</a>
          </>
        ) : null}
        {safeOriginUrl ? (
          <>
            {" · "}
            <a href={safeOriginUrl} rel="noopener noreferrer">
              Splunk Agent Observability
            </a>
          </>
        ) : null}
      </p>
    </aside>
  );
}
