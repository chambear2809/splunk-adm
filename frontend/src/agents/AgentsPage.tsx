import { useMemo, useState } from "react";
import { pageURL } from "../app/urlState";
import type { SearchClient } from "../data/searchClient";
import type { Theme } from "../theme";
import type { AgentCoverageStatus, AgentFleetKpi } from "./contract";
import {
  DEMO_DRIFT,
  DEMO_GRAPH,
  DEMO_KPIS,
  DEMO_SPANS,
  DEMO_VERDICT,
} from "./demoData";
import { DriftPanel } from "./drift/DriftPanel";
import { BlastRadiusPanel } from "./impact/BlastRadiusPanel";
import { InspectorDrawer } from "./InspectorDrawer";
import { AgentTopologyGraph } from "./topology/AgentTopologyGraph";
import { SessionWaterfall } from "./waterfall/SessionWaterfall";
import "./agents.css";

export interface AgentsPageProps {
  client?: SearchClient;
  live: boolean;
  timezone?: string;
  theme?: Theme;
}

const EMPTY_KPIS: readonly AgentFleetKpi[] = [
  {
    id: "agents",
    label: "Active agents",
    value: "—",
    unit: "agents",
    status: "not_covered",
  },
  {
    id: "attention",
    label: "Attention rate",
    value: "—",
    unit: "%",
    status: "not_covered",
  },
  {
    id: "tokens",
    label: "Token burn",
    value: "—",
    unit: "tok",
    status: "not_covered",
  },
  {
    id: "latency",
    label: "Tool/LLM p95",
    value: "—",
    unit: "ms",
    status: "not_covered",
  },
];

function exportSummary(payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "atlas-agents-summary.json";
  link.click();
  URL.revokeObjectURL(url);
}

export function AgentsPage({ live }: AgentsPageProps) {
  const [selectedId, setSelectedId] = useState<string | undefined>(
    live ? undefined : "incident-triage-agent",
  );
  const [hiddenLayers, setHiddenLayers] = useState<Set<string>>(new Set());
  const covered = !live;
  const kpis = covered ? DEMO_KPIS : EMPTY_KPIS;
  const verdict = covered
    ? DEMO_VERDICT
    : "Not covered: Agent Observability is not configured for this scope.";
  const status: AgentCoverageStatus = covered ? "attention" : "not_covered";
  const selectedNode = useMemo(
    () => DEMO_GRAPH.nodes.find((node) => node.id === selectedId),
    [selectedId],
  );
  return (
    <main
      className="atlas-page atlas-page-wide agents-page"
      data-testid="agents-page"
    >
      <header className="atlas-page-head">
        <h1>Agents</h1>
        <span className="agents-status" data-status={status}>
          {status === "not_covered" ? "Not covered" : "Attention"}
        </span>
      </header>
      <p data-testid="agents-verdict">{verdict}</p>
      <section aria-label="Fleet KPIs" className="agents-kpi-row">
        {kpis.map((kpi) => (
          <article key={kpi.id} data-testid={`agents-kpi-${kpi.id}`}>
            <h2>{kpi.label}</h2>
            <p>
              {kpi.value} {kpi.unit}
            </p>
          </article>
        ))}
      </section>
      {covered ? (
        <>
          <div className="agents-workspace">
            <AgentTopologyGraph
              graph={DEMO_GRAPH}
              selectedId={selectedId}
              hiddenLayers={hiddenLayers}
              onSelect={setSelectedId}
              onToggleLayer={(id) => {
                setHiddenLayers((current) => {
                  const next = new Set(current);
                  if (next.has(id)) next.delete(id);
                  else next.add(id);
                  return next;
                });
              }}
            />
            {selectedNode ? (
              <InspectorDrawer
                node={selectedNode}
                onClose={() => setSelectedId(undefined)}
              />
            ) : null}
          </div>
          <SessionWaterfall
            spans={DEMO_SPANS}
            selectedId={selectedId}
            onSelect={(id) => {
              const span = DEMO_SPANS.find((item) => item.id === id);
              setSelectedId(span?.nodeId ?? id);
            }}
          />
          <DriftPanel findings={DEMO_DRIFT} />
          <BlastRadiusPanel targetId={selectedId ?? "openai"} />
          <p>
            <button
              type="button"
              onClick={() =>
                exportSummary({
                  verdict,
                  kpis,
                  graph: DEMO_GRAPH,
                  spans: DEMO_SPANS,
                })
              }
            >
              Export JSON
            </button>
          </p>
        </>
      ) : null}
      <p>
        <a href={pageURL("setup")}>Open Setup</a>
        {" · "}
        <a href={pageURL("protocols")}>AI Agent & MCP Protocols</a>
      </p>
    </main>
  );
}
