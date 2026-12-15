import { useEffect, useMemo, useRef, useState } from "react";
import { pageURL } from "../../../app/urlState";
import type { ProtocolLensComponentProps } from "../../shared/contract";
import {
  HeatMatrix,
  ProtocolLensLayout,
  type ProtocolTableColumn,
} from "../../shared/ui";
import {
  emptyAgentProtocolsResult,
  investigateAgentProtocols,
  type AgentProtocolsInvestigationResult,
  type AgentProtocolsRow,
} from "./adapter";
import { validateAgentProtocolsExtra } from "./validate";

const EMPTY_EXTRA_METRICS: readonly string[] = [];

export type AgentProtocolsLensPageProps = ProtocolLensComponentProps & {
  initialResult?: AgentProtocolsInvestigationResult;
};

const FILTER_FIELDS = [
  {
    key: "src" as const,
    label: "Workload",
    placeholder: "service or pod",
    primary: true,
  },
  {
    key: "dst" as const,
    label: "AI endpoint",
    placeholder: "api.openai.com",
    primary: true,
  },
];

const COLUMNS: readonly ProtocolTableColumn<AgentProtocolsRow>[] = [
  { key: "workload", header: "Workload", render: (row) => row.workload },
  { key: "endpoint", header: "AI endpoint", render: (row) => row.endpoint },
  {
    key: "calls",
    header: "Calls",
    align: "right",
    render: (row) => String(row.calls),
  },
  {
    key: "errors",
    header: "Errors",
    align: "right",
    render: (row) => String(row.errors),
  },
  {
    key: "p95",
    header: "p95",
    align: "right",
    render: (row) => `${row.p95Ms} ms`,
  },
  {
    key: "mode",
    header: "Mode",
    render: (row) => (row.instrumented ? "Instrumented" : "Shadow AI"),
  },
];

export function AgentProtocolsLensPage({
  client,
  live,
  timezone,
  theme,
  scope,
  scopes,
  earliest,
  latest,
  view,
  filter,
  extraMetrics = EMPTY_EXTRA_METRICS,
  selectedItem,
  configuration,
  profileValidators,
  onChangeParams,
  onBackToHub,
  initialResult,
}: AgentProtocolsLensPageProps) {
  void timezone;
  void theme;
  void validateAgentProtocolsExtra;
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AgentProtocolsInvestigationResult>(
    () => initialResult ?? emptyAgentProtocolsResult(scope, live),
  );
  const abortRef = useRef<AbortController | null>(null);
  useEffect(() => {
    if (initialResult) return;
    abortRef.current?.abort();
    setBusy(false);
    setResult(emptyAgentProtocolsResult(scope, live));
    return () => abortRef.current?.abort();
  }, [
    initialResult,
    scope,
    earliest,
    latest,
    live,
    filter,
    extraMetrics,
    configuration.fingerprint,
  ]);
  const selected = useMemo(
    () => result.rows.find((row) => row.id === selectedItem),
    [result.rows, selectedItem],
  );
  const run = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    try {
      const next = await investigateAgentProtocols(
        client,
        {
          version: 1,
          lens: "agent_protocols",
          scope,
          earliest,
          latest,
          filter,
          ...(extraMetrics.length ? { extraMetrics } : {}),
        },
        configuration,
        controller.signal,
        { profileValidators },
      );
      if (controller.signal.aborted) return;
      setResult(next);
    } catch (error) {
      if (controller.signal.aborted) return;
      setResult({
        ...emptyAgentProtocolsResult(scope, live),
        verdict:
          error instanceof Error
            ? error.message
            : "Agent protocol investigation failed.",
        verdictStatus: "unknown",
        coverageStatus: "unknown",
        coverageLabel: "Unknown",
        bannerState: "unavailable",
        bannerReason: "Investigation failed.",
      });
    } finally {
      if (abortRef.current === controller) setBusy(false);
    }
  };
  return (
    <ProtocolLensLayout
      title="AI Agent & MCP Protocols"
      lensId="agent_protocols"
      extraMetrics={extraMetrics}
      selectedId={selectedItem}
      onExtraMetricsChange={(ids) => {
        onChangeParams({ extraMetrics: ids });
      }}
      scope={scope}
      scopes={scopes}
      earliest={earliest}
      latest={latest}
      view={view}
      coverageStatus={result.coverageStatus}
      coverageLabel={result.coverageLabel}
      verdict={result.verdict}
      verdictStatus={result.verdictStatus}
      kpis={result.kpis}
      banner={
        result.bannerState
          ? { state: result.bannerState, reason: result.bannerReason }
          : undefined
      }
      rows={result.rows}
      columns={COLUMNS}
      busy={busy}
      filter={filter}
      filterFields={FILTER_FIELDS}
      supportsBidirectional
      drawerOpen={Boolean(selected)}
      drawerTitle={selected?.workload}
      drawerBody={
        selected ? (
          <>
            <dl>
              <dt>Workload</dt>
              <dd>{selected.workload}</dd>
              <dt>Endpoint</dt>
              <dd>{selected.endpoint}</dd>
              <dt>Calls / Errors</dt>
              <dd>
                {selected.calls} / {selected.errors}
              </dd>
              <dt>p95 latency</dt>
              <dd>{selected.p95Ms} ms</dd>
              <dt>Mode</dt>
              <dd>{selected.instrumented ? "Instrumented" : "Shadow AI"}</dd>
            </dl>
            <p>
              <a
                href={pageURL(
                  "map",
                  new URLSearchParams({
                    trace_src: selected.workload,
                    trace_dst: selected.endpoint,
                    earliest: String(earliest),
                    latest: String(latest),
                  }),
                )}
              >
                Trace across network
              </a>
              {" · "}
              <a
                href={pageURL(
                  "agents",
                  new URLSearchParams({
                    ag_agent: selected.workload,
                    ag_earliest: String(earliest),
                    ag_latest: String(latest),
                  }),
                )}
              >
                Open in Agents
              </a>
            </p>
          </>
        ) : undefined
      }
      matrixView={
        result.cells.length ? (
          <HeatMatrix
            title="Workload × AI endpoint"
            rowHeader="Workload"
            rows={[...new Set(result.rows.map((row) => row.workload))]}
            columns={[...new Set(result.rows.map((row) => row.endpoint))]}
            cells={result.cells}
            onSelectCell={(cell) =>
              onChangeParams({ item: cell.itemId ?? undefined })
            }
          />
        ) : undefined
      }
      onApplyFilter={(next) => onChangeParams({ filter: next })}
      onWindowChange={(nextEarliest, nextLatest) =>
        onChangeParams({ earliest: nextEarliest, latest: nextLatest })
      }
      onScopeChange={(next) => onChangeParams({ scope: next })}
      onViewChange={(next) => onChangeParams({ view: next })}
      onInvestigate={() => {
        void run();
      }}
      onBackToHub={onBackToHub}
      onSelectRow={(row) => onChangeParams({ item: row.id })}
      onCloseDrawer={() => onChangeParams({ item: undefined })}
    />
  );
}
