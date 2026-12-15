import { useEffect, useMemo, useRef, useState } from "react";
import { pageURL } from "../app/urlState";
import {
  SearchAccessDeniedError,
  requireNoSearchErrors,
  type SearchClient,
} from "../data/searchClient";
import type { Row } from "../rows";
import {
  SuggestCombobox,
  filterSuggestOptions,
  type SuggestOption,
} from "../SuggestCombobox";
import type { Theme } from "../theme";
import type {
  AgentCoverageStatus,
  AgentFleetKpi,
  AgentFleetRow,
  AgentTimeWindow,
} from "./contract";
import {
  DEMO_DRIFT,
  DEMO_FLEET,
  DEMO_GRAPH,
  DEMO_KPIS,
  DEMO_SPANS,
  DEMO_VERDICT,
} from "./demoData";
import { DriftPanel } from "./drift/DriftPanel";
import { BlastRadiusPanel } from "./impact/BlastRadiusPanel";
import { InspectorDrawer } from "./InspectorDrawer";
import {
  buildAgentHubbleEvidenceSearch,
  buildAgentObsSearch,
  buildAgentTraceSearch,
  buildAgentIndexProbe,
} from "./queries";
import { AgentTopologyGraph } from "./topology/AgentTopologyGraph";
import { buildLiveAgentAnalysis, type LiveAgentAnalysis } from "./transform";
import { SessionWaterfall } from "./waterfall/SessionWaterfall";
import { loadAgentPathContext, type AgentPathContext } from "./pathContext";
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

const STATUS_LABEL: Record<AgentCoverageStatus, string> = {
  ok: "OK",
  attention: "Attention",
  not_covered: "Not covered",
  none_observed: "None observed",
  unknown: "Unknown",
};

const RELATIVE_AGENT_PRESETS = ["-15m", "-1h", "-4h", "-24h"] as const;

export function isRelativeAgentPreset(
  earliest: string,
  latest: string,
): boolean {
  return (
    (RELATIVE_AGENT_PRESETS as readonly string[]).includes(earliest) &&
    latest === "now"
  );
}

function readInitialQuery(): {
  otelIndex: string;
  aoIndex: string;
  agent: string;
  conversationId: string;
  traceId: string;
  earliest: string;
  latest: string;
} {
  const params =
    typeof window !== "undefined"
      ? new URLSearchParams(window.location.search)
      : new URLSearchParams();
  return {
    otelIndex: params.get("ag_index") || "otel_traces",
    aoIndex: params.get("ag_ao_index") || "",
    agent: params.get("ag_agent") || "",
    conversationId: params.get("ag_conv") || "",
    traceId: params.get("ag_trace") || "",
    earliest: params.get("ag_earliest") || "-15m",
    latest: params.get("ag_latest") || "now",
  };
}

function syncAgentsUrl(values: {
  otelIndex: string;
  aoIndex: string;
  agent: string;
  conversationId: string;
  traceId: string;
  earliest: string;
  latest: string;
}): void {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  const setOrDelete = (key: string, val: string, fallback = "") => {
    const trimmed = val.trim();
    if (trimmed && trimmed !== fallback) url.searchParams.set(key, trimmed);
    else url.searchParams.delete(key);
  };
  setOrDelete("ag_index", values.otelIndex, "otel_traces");
  setOrDelete("ag_ao_index", values.aoIndex);
  setOrDelete("ag_agent", values.agent);
  setOrDelete("ag_conv", values.conversationId);
  setOrDelete("ag_trace", values.traceId);
  setOrDelete("ag_earliest", values.earliest, "-15m");
  setOrDelete("ag_latest", values.latest, "now");
  url.searchParams.set("earliest", values.earliest.trim() || "-15m");
  url.searchParams.set("latest", values.latest.trim() || "now");
  window.history.replaceState(null, "", url.toString());
}

/** Translate the Agents page's private query keys into Map page state. */
export function networkMapParamsForAgents(search: string): URLSearchParams {
  const params = new URLSearchParams(search);
  // Preserve the agent filters so a round trip restores the investigation.
  if (params.has("ag_earliest") || params.has("ag_latest")) {
    params.set("earliest", params.get("ag_earliest") || "-15m");
    params.set("latest", params.get("ag_latest") || "now");
  }
  params.delete("agent_mode");
  return params;
}

function downloadBlob(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

function csvCell(value: string | number | undefined): string {
  const text = String(value ?? "");
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replaceAll('"', '""')}"`;
}

function renderCsv(fleet: readonly AgentFleetRow[]): string {
  const header = [
    "agent",
    "service",
    "environment",
    "cluster",
    "namespace",
    "status",
    "calls",
    "errors",
    "tokens",
    "p95_ms",
    "conversations",
    "last_trace_id",
  ].join(",");
  const lines = fleet.map((row) =>
    [
      row.agentName,
      row.serviceName,
      row.environment,
      row.cluster,
      row.namespace,
      row.status,
      row.calls,
      row.errors,
      row.tokens,
      row.p95Ms,
      row.conversations,
      row.lastTraceId,
    ]
      .map(csvCell)
      .join(","),
  );
  return `${header}\n${lines.join("\n")}\n`;
}

function Sparkline({ points }: { points: readonly number[] }) {
  if (points.length < 2) return null;
  const min = Math.min(...points);
  const max = Math.max(...points);
  const span = Math.max(1, max - min);
  const coords = points
    .map((val, index) => {
      const x = (index / (points.length - 1)) * 76 + 2;
      const y = 20 - ((val - min) / span) * 16;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return (
    <svg
      className="agents-sparkline"
      viewBox="0 0 80 24"
      aria-hidden="true"
      focusable="false"
    >
      <polyline
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        points={coords}
      />
    </svg>
  );
}

export function AgentsPage({ client, live, timezone }: AgentsPageProps) {
  const initial = useMemo(() => readInitialQuery(), []);
  const [otelIndex, setOtelIndex] = useState(initial.otelIndex);
  const [aoIndex, setAoIndex] = useState(initial.aoIndex);
  const [agentFilter, setAgentFilter] = useState(initial.agent);
  const [conversationId, setConversationId] = useState(initial.conversationId);
  const [traceId, setTraceId] = useState(initial.traceId);
  const [earliest, setEarliest] = useState(initial.earliest);
  const [latest, setLatest] = useState(initial.latest);
  const [customWindow, setCustomWindow] = useState(
    () => !isRelativeAgentPreset(initial.earliest, initial.latest),
  );
  const [busy, setBusy] = useState(false);
  const [liveResult, setLiveResult] = useState<LiveAgentAnalysis>();
  const [hubbleRows, setHubbleRows] = useState<Row[]>([]);
  const [pathContext, setPathContext] = useState<AgentPathContext>();
  const [hubbleStatus, setHubbleStatus] = useState<
    "not_run" | "matched" | "none" | "unavailable"
  >("not_run");
  const [liveError, setLiveError] = useState<string>();
  const [liveStatus, setLiveStatus] =
    useState<AgentCoverageStatus>("not_covered");
  const [showAllFleet, setShowAllFleet] = useState(false);
  const [selectedId, setSelectedId] = useState<string | undefined>(
    live ? undefined : "incident-triage-agent",
  );
  const [hiddenLayers, setHiddenLayers] = useState<Set<string>>(new Set());
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => () => abortRef.current?.abort(), []);
  const mapParams = networkMapParamsForAgents(
    typeof location === "undefined" ? "" : location.search,
  );
  const networkMapHref = pageURL("map", mapParams);
  const onMap =
    typeof location !== "undefined" && location.pathname.endsWith("/map");
  const timeWindow: AgentTimeWindow = { earliest, latest };

  const runLiveInvestigation = async () => {
    if (!client) {
      setLiveStatus("not_covered");
      setLiveError("Search client is unavailable in this context.");
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    setLiveResult(undefined);
    setLiveStatus("not_covered");
    setLiveError(undefined);
    setHubbleRows([]);
    setHubbleStatus("not_run");
    setPathContext(undefined);
    syncAgentsUrl({
      otelIndex,
      aoIndex,
      agent: agentFilter,
      conversationId,
      traceId,
      earliest,
      latest,
    });
    try {
      const traceSpl = buildAgentTraceSearch({
        index: otelIndex.trim(),
        agentName: agentFilter.trim() || undefined,
        conversationId: conversationId.trim() || undefined,
        traceId: traceId.trim() || undefined,
        maxRows: 256,
      });
      const traceRun = requireNoSearchErrors(
        await client.search({
          search: traceSpl,
          earliest: earliest.trim() || "-15m",
          latest: latest.trim() || "now",
          timezone,
          maxRows: 256,
          allowEmpty: true,
          overflow: "truncate",
          signal: controller.signal,
        }),
        "Agent trace search",
      );
      if (
        traceRun.warnings.length ||
        traceRun.truncated ||
        traceRun.rows.some((row) => Number(row.adm_input_rows) > 2048)
      ) {
        throw new Error(
          "Partial trace coverage. Narrow the time window or select a single trace to draw its dependencies.",
        );
      }
      if (!traceRun.rows.length && client.verifiesIndexVisibility) {
        const visibility = requireNoSearchErrors(
          await client.search({
            search: buildAgentIndexProbe(otelIndex.trim()),
            earliest: "-1m",
            latest: "now",
            maxRows: 1,
            allowEmpty: true,
            signal: controller.signal,
          }),
          "Trace index visibility",
        );
        if (!visibility.rows.some((row) => row.index === otelIndex.trim()))
          throw new SearchAccessDeniedError();
      }
      let aoRows: Row[] = [];
      if (aoIndex.trim() && !traceId && !conversationId && !agentFilter) {
        try {
          const aoSpl = buildAgentObsSearch({ index: aoIndex.trim() });
          const aoRun = await client.search({
            search: aoSpl,
            earliest: earliest.trim() || "-15m",
            latest: latest.trim() || "now",
            timezone,
            maxRows: 64,
            allowEmpty: true,
            overflow: "truncate",
            optionalSource: "agent_obs",
            signal: controller.signal,
          });
          requireNoSearchErrors(aoRun, "Agent observability");
          if (!aoRun.warnings.length && !aoRun.truncated) aoRows = aoRun.rows;
        } catch {
          // Optional AO enrichment stays fail-closed without blocking OTel trace view.
          aoRows = [];
        }
      }
      if (controller.signal.aborted) return;
      const analysis = buildLiveAgentAnalysis({
        traceRows: traceRun.rows,
        aoRows,
      });
      let observedHubbleRows: Row[] = [];
      let coverage: typeof hubbleStatus = "not_run";
      const hubbleSpl = buildAgentHubbleEvidenceSearch(analysis.spans);
      if (hubbleSpl) {
        try {
          const hubbleRun = await client.search({
            search: hubbleSpl,
            earliest: earliest.trim() || "-15m",
            latest: latest.trim() || "now",
            timezone,
            maxRows: 256,
            allowEmpty: true,
            overflow: "truncate",
            optionalSource: "hubble_agent_evidence",
            signal: controller.signal,
          });
          requireNoSearchErrors(hubbleRun, "Hubble");
          if (hubbleRun.truncated || hubbleRun.warnings.length)
            throw new Error("Incomplete Hubble search");
          observedHubbleRows = hubbleRun.rows;
          coverage = observedHubbleRows.length ? "matched" : "none";
        } catch {
          observedHubbleRows = [];
          coverage = "unavailable";
        }
      }
      if (controller.signal.aborted) return;
      setLiveResult(analysis);
      setHubbleStatus(coverage);
      setHubbleRows(observedHubbleRows);
      setLiveStatus(analysis.status);
      setSelectedId(
        analysis.graph.nodes.find((node) => node.kind === "agent")?.id ??
          analysis.graph.nodes[0]?.id,
      );
      if (observedHubbleRows.length) {
        setPathContext({ status: "loading" });
        const context = await loadAgentPathContext(
          client,
          analysis.spans,
          observedHubbleRows,
          controller.signal,
          timezone,
        );
        if (!controller.signal.aborted) setPathContext(context);
      }
    } catch (error) {
      if (controller.signal.aborted) return;
      setLiveResult(undefined);
      setHubbleRows([]);
      setPathContext(undefined);
      if (error instanceof SearchAccessDeniedError) {
        setLiveStatus("unknown");
        setLiveError(
          "Unknown: caller lacks search access to the selected OTel trace index.",
        );
      } else {
        setLiveStatus("unknown");
        setLiveError(
          error instanceof Error
            ? error.message
            : "Agent trace investigation failed.",
        );
      }
    } finally {
      if (abortRef.current === controller) setBusy(false);
    }
  };

  const activeGraph = live ? liveResult?.graph : DEMO_GRAPH;
  const activeSpans = live ? (liveResult?.spans ?? []) : DEMO_SPANS;
  const activeFleet = useMemo(
    () => (live ? (liveResult?.fleet ?? []) : DEMO_FLEET),
    [live, liveResult],
  );
  const activeFindings = live ? (liveResult?.findings ?? []) : DEMO_DRIFT;
  const kpis = live ? (liveResult?.kpis ?? EMPTY_KPIS) : DEMO_KPIS;
  const status: AgentCoverageStatus = live ? liveStatus : "attention";
  const verdict = live
    ? liveError
      ? liveError
      : liveResult
        ? liveResult.verdict
        : "Not covered — click Investigate to trace OTel gen_ai/MCP spans and network hops for this window."
    : DEMO_VERDICT;

  const hasData = Boolean(activeGraph && activeGraph.nodes.length > 0);
  const selectedNode = useMemo(
    () => activeGraph?.nodes.find((node) => node.id === selectedId),
    [activeGraph, selectedId],
  );
  const preset = customWindow
    ? "custom"
    : isRelativeAgentPreset(earliest, latest)
      ? earliest
      : "custom";
  const agentSuggestOptions = useMemo((): SuggestOption[] => {
    const seen = new Set<string>();
    const options: SuggestOption[] = [];
    const add = (value: string | undefined) => {
      const trimmed = value?.trim();
      if (!trimmed || seen.has(trimmed)) return;
      seen.add(trimmed);
      options.push({ value: trimmed });
    };
    for (const row of activeFleet) {
      add(row.agentName);
      add(row.serviceName);
    }
    for (const node of activeGraph?.nodes ?? []) {
      add(node.label);
      add(node.serviceName);
    }
    return options;
  }, [activeFleet, activeGraph]);
  const visibleFleet = showAllFleet
    ? activeFleet
    : (() => {
        const attention = activeFleet.filter((row) => row.attention);
        return attention.length ? attention : activeFleet.slice(0, 5);
      })();

  return (
    <main
      className="atlas-page atlas-page-wide agents-page"
      data-testid="agents-page"
    >
      <header className="atlas-page-head">
        <h1>
          {onMap
            ? "Agent dependencies"
            : initial.traceId
              ? "Agent dependency trace"
              : "Agents"}
        </h1>
        {onMap && <a href={networkMapHref}>Network map</a>}
        <span className="agents-status" data-status={status}>
          {STATUS_LABEL[status]}
        </span>
        <p
          data-testid="agents-verdict"
          title={verdict}
          aria-label={`Summary: ${verdict}`}
        >
          {verdict}
        </p>
      </header>
      <form
        className="agents-controls"
        aria-label="Agent time window and trace filters"
        onSubmit={(event) => {
          event.preventDefault();
          if (live) void runLiveInvestigation();
        }}
      >
        <label>
          Window
          <select
            aria-label="Time preset"
            value={preset}
            onChange={(event) => {
              const next = event.target.value;
              if (next === "custom") {
                setCustomWindow(true);
                return;
              }
              setCustomWindow(false);
              setEarliest(next);
              setLatest("now");
            }}
          >
            <option value="-15m">Last 15m</option>
            <option value="-1h">Last 1h</option>
            <option value="-4h">Last 4h</option>
            <option value="-24h">Last 24h</option>
            <option value="custom">Custom</option>
          </select>
        </label>
        {preset === "custom" ? (
          <>
            <label>
              Earliest
              <input
                type="text"
                value={earliest}
                onChange={(event) => setEarliest(event.target.value)}
                placeholder="-15m or epoch"
              />
            </label>
            <label>
              Latest
              <input
                type="text"
                value={latest}
                onChange={(event) => setLatest(event.target.value)}
                placeholder="now or epoch"
              />
            </label>
          </>
        ) : null}
        <label>
          Agent / service
          <SuggestCombobox
            type="text"
            aria-label="Agent / service"
            value={agentFilter}
            onChange={setAgentFilter}
            placeholder="incident-triage-agent"
            options={filterSuggestOptions(agentSuggestOptions, agentFilter)}
          />
        </label>
        <label>
          Conversation / Trace ID
          <input
            type="text"
            value={traceId || conversationId}
            onChange={(event) => {
              const val = event.target.value;
              if (/^[0-9a-f]{16,32}$/i.test(val.trim())) {
                setTraceId(val);
                setConversationId("");
              } else {
                setConversationId(val);
                setTraceId("");
              }
            }}
            placeholder="conv-inc-42 or trace_id"
          />
        </label>
        {live ? (
          <>
            <details className="agents-advanced">
              <summary>Indexes</summary>
              <label>
                OTel index
                <input
                  type="text"
                  value={otelIndex}
                  onChange={(event) => setOtelIndex(event.target.value)}
                  placeholder="otel_traces"
                />
              </label>
              <label>
                AO index (optional)
                <input
                  type="text"
                  value={aoIndex}
                  onChange={(event) => setAoIndex(event.target.value)}
                  placeholder="atlas_agent_obs"
                />
              </label>
            </details>
            <button type="submit" disabled={busy}>
              {busy ? "Investigating…" : "Investigate"}
            </button>
          </>
        ) : null}
      </form>
      {!onMap && (
        <section aria-label="Fleet KPIs" className="agents-kpi-row">
          {kpis.map((kpi) => (
            <article key={kpi.id} data-testid={`agents-kpi-${kpi.id}`}>
              <h2>{kpi.label}</h2>
              <p>
                {kpi.value} {kpi.unit}
              </p>
              {kpi.sparkline ? <Sparkline points={kpi.sparkline} /> : null}
            </article>
          ))}
        </section>
      )}
      {hasData && activeGraph ? (
        <>
          <div className="agents-workspace">
            <AgentTopologyGraph
              graph={activeGraph}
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
                window={timeWindow}
                edges={activeGraph.edges}
                nodes={activeGraph.nodes}
                onClose={() => setSelectedId(undefined)}
              />
            ) : null}
          </div>
          {activeFleet.length ? (
            <section className="agents-fleet" aria-label="Agent fleet">
              <div className="agents-fleet-head">
                <h2>Agent fleet</h2>
                {activeFleet.length > visibleFleet.length || showAllFleet ? (
                  <button
                    type="button"
                    onClick={() => setShowAllFleet((v) => !v)}
                  >
                    {showAllFleet
                      ? "Attention only"
                      : `Show all (${activeFleet.length})`}
                  </button>
                ) : null}
              </div>
              <div
                className="agents-fleet-table"
                role="region"
                aria-label="Agent fleet table"
                tabIndex={0}
              >
                <table>
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Status</th>
                      <th>Calls</th>
                      <th>Errors</th>
                      <th>Tokens</th>
                      <th>p95</th>
                      <th>Cluster / Namespace</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFleet.map((row) => (
                      <tr
                        key={row.id}
                        onClick={() => setSelectedId(row.id)}
                        className={
                          selectedId === row.id
                            ? "agents-fleet-selected"
                            : undefined
                        }
                      >
                        <td>
                          <button
                            type="button"
                            className="agents-fleet-btn"
                            onClick={(event) => {
                              event.stopPropagation();
                              setSelectedId(row.id);
                            }}
                          >
                            {row.agentName}
                          </button>
                        </td>
                        <td>{STATUS_LABEL[row.status]}</td>
                        <td>{row.calls}</td>
                        <td>{row.errors}</td>
                        <td>{row.tokens}</td>
                        <td>{row.p95Ms} ms</td>
                        <td>
                          {[row.cluster, row.namespace]
                            .filter(Boolean)
                            .join(" / ") || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}
          <SessionWaterfall
            spans={activeSpans}
            selectedId={selectedId}
            window={timeWindow}
            onSelect={setSelectedId}
          />
          {live && hubbleStatus !== "not_run" && (
            <section
              className="agents-hubble-evidence"
              aria-label="Hubble flow evidence"
            >
              <h2>Hubble flow evidence</h2>
              {hubbleStatus === "unavailable" && (
                <p role="status">Hubble search unavailable or incomplete.</p>
              )}
              {hubbleStatus === "none" && (
                <p role="status">
                  No matching Hubble flows in the tool-call interval.
                </p>
              )}
              {hubbleRows.length > 0 && (
                <ul>
                  {hubbleRows.map((row) => {
                    const span = activeSpans.find(
                      (s) => s.id === row.span_id && s.traceId === row.trace_id,
                    );
                    if (!span) return null;
                    const reply = row.direction === "reverse";
                    const caller = `${span.clientAddress}:${span.clientPort}`;
                    const peer = `${span.serverAddress}:${span.serverPort}`;
                    return (
                      <li
                        key={[
                          row.trace_id,
                          row.span_id,
                          row.direction,
                          row.node,
                          row.verdict,
                        ].join("/")}
                      >
                        <strong>{span.name}</strong> ·{" "}
                        {reply ? "Reply" : "Request"} · {reply ? peer : caller}{" "}
                        → {reply ? caller : peer} · {String(row.verdict)} on{" "}
                        {String(row.node)} · {String(row.records)}{" "}
                        {Number(row.records) === 1 ? "record" : "records"}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          )}
          {live && pathContext && (
            <section
              className="agents-path-context"
              aria-label="Scoped network path context"
            >
              <h2>Network observations for the endpoint pair</h2>
              {pathContext.status === "loading" && (
                <p role="status">Checking the network path…</p>
              )}
              {pathContext.status === "ambiguous" && (
                <p>
                  Select one tool call with a verified routing scope to see its
                  network observations.
                </p>
              )}
              {pathContext.status === "unavailable" && (
                <p role="status">The scoped path search was incomplete.</p>
              )}
              {pathContext.status === "complete" && (
                <>
                  <p>
                    {pathContext.pair} · {pathContext.scope} · tool interval
                    rounded outward to whole seconds
                  </p>
                  {pathContext.observations.length ? (
                    <ul>
                      {pathContext.observations.map((label) => (
                        <li key={label}>{label}</li>
                      ))}
                    </ul>
                  ) : (
                    <p>
                      No network observer reported this pair in the path search.
                    </p>
                  )}
                  {pathContext.captures > 0 && (
                    <p>Supporting path captures: {pathContext.captures}</p>
                  )}
                </>
              )}
            </section>
          )}
          {!onMap && (
            <>
              <DriftPanel findings={activeFindings} />
              <BlastRadiusPanel
                targetId={selectedId ?? activeGraph.nodes[0]?.id ?? "openai"}
                graph={live ? activeGraph : undefined}
              />
            </>
          )}
          <p className="agents-exports">
            <button
              type="button"
              onClick={() =>
                downloadBlob(
                  "atlas-agents-summary.json",
                  JSON.stringify(
                    {
                      window: timeWindow,
                      verdict,
                      kpis,
                      fleet: activeFleet,
                      graph: activeGraph,
                      spans: activeSpans,
                      findings: activeFindings,
                    },
                    null,
                    2,
                  ),
                  "application/json",
                )
              }
            >
              Export JSON
            </button>
            <button
              type="button"
              onClick={() =>
                downloadBlob(
                  "atlas-agents-fleet.csv",
                  renderCsv(activeFleet),
                  "text/csv;charset=utf-8",
                )
              }
            >
              Export CSV
            </button>
          </p>
        </>
      ) : null}
      <p>
        {!onMap && (
          <>
            <a href={networkMapHref}>Network map</a>
            {" · "}
          </>
        )}
        <a href={pageURL("setup")}>Open Setup</a>
        {" · "}
        <a href={pageURL("protocols")}>AI Agent &amp; MCP Protocols</a>
      </p>
    </main>
  );
}
