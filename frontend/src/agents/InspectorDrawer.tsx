import { useEffect } from "react";
import { pageURL } from "../app/urlState";
import type { AgentNode } from "./contract";

export function InspectorDrawer({
  node,
  originUrl,
  onClose,
}: {
  node: AgentNode;
  originUrl?: string;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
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
  const protocolParams = new URLSearchParams({
    p_lens: "agent_protocols",
    p_item: node.id,
  });
  const showDevice = node.kind === "network" || node.kind === "runtime";
  const deviceParams =
    showDevice && node.label
      ? new URLSearchParams({ id: node.label })
      : undefined;
  return (
    <aside className="agents-drawer" aria-label="Agent inspector">
      <header>
        <h2>{node.label}</h2>
        <button type="button" onClick={onClose}>
          Close
        </button>
      </header>
      <dl>
        <dt>Kind</dt>
        <dd>{node.kind}</dd>
        <dt>Status</dt>
        <dd>{node.status}</dd>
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
        {node.calls !== undefined ? (
          <>
            <dt>Calls</dt>
            <dd>{node.calls}</dd>
          </>
        ) : null}
        {node.tokens !== undefined ? (
          <>
            <dt>Tokens</dt>
            <dd>{node.tokens}</dd>
          </>
        ) : null}
        {node.p95Ms !== undefined ? (
          <>
            <dt>p95</dt>
            <dd>{node.p95Ms} ms</dd>
          </>
        ) : null}
      </dl>
      <p>
        {hasMapIdentity ? (
          <>
            <a href={pageURL("map", mapParams)}>Open Map</a>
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
        {originUrl ? (
          <>
            {" · "}
            <a href={originUrl} rel="noopener noreferrer">
              Splunk Agent Observability
            </a>
          </>
        ) : null}
      </p>
    </aside>
  );
}
