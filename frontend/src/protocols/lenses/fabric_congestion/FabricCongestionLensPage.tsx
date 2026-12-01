import { useEffect, useMemo, useRef, useState } from "react";
import type {
  ProtocolFilter,
  ProtocolFilterFieldSpec,
  ProtocolLensComponentProps,
  ProtocolMatrixCell,
  ProtocolStatus,
} from "../../shared/contract";
import { collectFilterSuggestions } from "../../shared/filterSpl";
import { formatCount, formatUtcTimestamp } from "../../shared/format";
import {
  CopyableIp,
  HeatMatrix,
  ProtocolLensLayout,
  StatusChip,
  SwimlaneTimeline,
  type BannerState,
  type ProtocolTableColumn,
} from "../../shared/ui";
import {
  buildFabricCongestionRawEventsUrl,
  investigateFabricCongestion,
  type FabricCongestionConcreteKind,
  type FabricCongestionInvestigationResult,
  type FabricCongestionRow,
} from "./adapter";

export interface FabricCongestionLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: FabricCongestionInvestigationResult;
  /** Optional override to skip live KVStore config recheck in isolated test harnesses. */
  skipConfigRecheck?: boolean;
}

interface QueryStamp {
  scope: string;
  earliest: number;
  latest: number;
  filterKey: string;
}

function serializeFilter(filter: ProtocolLensComponentProps["filter"]): string {
  if (!filter) return "";
  return JSON.stringify(
    Object.entries(filter)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b)),
  );
}

function safeRawEventsUrl(options: {
  index: string;
  sourceKind: FabricCongestionConcreteKind;
  sourcetypes: readonly string[];
  switchName: string;
  fabric?: string;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildFabricCongestionRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const FABRIC_CONGESTION_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "Switch or Fabric",
    placeholder: "Switch / Fabric",
    primary: true,
  },
  {
    key: "iface",
    label: "Interface or Port",
    placeholder: "Interface / Port",
    primary: true,
  },
];

export function FabricCongestionLensPage({
  client,
  live,
  scope,
  scopes,
  earliest,
  latest,
  view,
  filter,
  extraMetrics = [],
  selectedItem,
  configuration,
  profileValidators,
  onChangeParams,
  onBackToHub,
  onRefreshConfig,
  initialResult,
  skipConfigRecheck,
}: FabricCongestionLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: FabricCongestionInvestigationResult } | undefined
  >(() =>
    initialResult
      ? { stamp: currentStampKey, value: initialResult }
      : undefined,
  );

  const [missingCell, setMissingCell] = useState<
    { row: string; col: string; status: ProtocolStatus } | undefined
  >();
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (initialResult) {
      setStampedResult({
        stamp: currentStampRef.current,
        value: initialResult,
      });
    } else {
      setStampedResult(undefined);
    }
  }, [initialResult]);

  // Abort any in-flight search whenever scope, UTC window, or filters change.
  const prevStampRef = useRef<string>(currentStampKey);
  const pendingAutoInvestigateRef = useRef(false);
  const handleInvestigateRef = useRef<(force?: boolean) => Promise<void>>(
    async () => {},
  );
  useEffect(() => {
    if (prevStampRef.current !== currentStampKey) {
      prevStampRef.current = currentStampKey;
      abortRef.current?.abort();
      abortRef.current = null;
      setBusy(false);
      setMissingCell(undefined);
      if (!initialResult) {
        setStampedResult(undefined);
      }
      if (pendingAutoInvestigateRef.current) {
        pendingAutoInvestigateRef.current = false;
        void handleInvestigateRef.current(true);
      }
    }
  }, [currentStampKey, initialResult]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const result =
    stampedResult && stampedResult.stamp === currentStampKey
      ? stampedResult.value
      : undefined;

  const scopedProfiles = useMemo(
    () =>
      configuration.profiles.filter(
        (p) => p.lens === "fabric_congestion" && p.scope === scope,
      ),
    [configuration.profiles, scope],
  );

  const selectedRow = useMemo(
    () =>
      selectedItem && result
        ? result.rows.find((r) => r.id === selectedItem)
        : undefined,
    [result, selectedItem],
  );

  const selectedCell = useMemo(() => {
    if (selectedRow) {
      return {
        row: `${selectedRow.fabric} · ${selectedRow.switchName}`,
        col: selectedRow.subsystem,
      };
    }
    return missingCell
      ? { row: missingCell.row, col: missingCell.col }
      : undefined;
  }, [selectedRow, missingCell]);

  const handleInvestigate = async (force = false) => {
    if (!client || (busy && !force)) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const requestStamp: QueryStamp = { scope, earliest, latest, filterKey };
    const stampKey = `${requestStamp.scope}|${requestStamp.earliest}|${requestStamp.latest}|${requestStamp.filterKey}`;
    setBusy(true);
    setMissingCell(undefined);
    try {
      const next = await investigateFabricCongestion(
        client,
        {
          version: 1,
          lens: "fabric_congestion",
          scope,
          earliest,
          latest,
          ...(filter ? { filter } : {}),
          ...(extraMetrics.length ? { extraMetrics } : {}),
        },
        configuration,
        controller.signal,
        { skipConfigRecheck, profileValidators },
      );
      if (!controller.signal.aborted && currentStampRef.current === stampKey) {
        setStampedResult({ stamp: stampKey, value: next });
      }
    } catch (error) {
      if (!controller.signal.aborted && currentStampRef.current === stampKey) {
        const message =
          error instanceof Error
            ? error.message
            : "Fabric congestion investigation failed.";
        setStampedResult({
          stamp: stampKey,
          value: {
            verdict: message,
            verdictStatus: "unknown",
            coverageStatus: "unknown",
            coverageLabel: "Unavailable",
            kpis: [],
            rows: [],
            matrixRows: [],
            matrixCols: [],
            matrixCells: [],
            timelineEvents: [],
            outcomes: [],
            capped: false,
            bannerState: "unavailable",
            bannerReason: message,
            checkedAt: Math.floor(Date.now() / 1000),
          },
        });
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setBusy(false);
      }
    }
  };

  handleInvestigateRef.current = handleInvestigate;

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setBusy(false);
  };

  const columns: ProtocolTableColumn<FabricCongestionRow>[] = [
    {
      key: "domain",
      header: "Domain",
      render: (r) => <span className="pl-mono">{r.sourceLabel}</span>,
    },
    {
      key: "fabric",
      header: "Fabric",
      render: (r) => <span className="pl-mono">{r.fabric}</span>,
    },
    {
      key: "switch",
      header: "Switch",
      render: (r) => <CopyableIp value={r.switchName} label="switch" />,
    },
    {
      key: "subsystem",
      header: "Subsystem",
      render: (r) => (
        <span className="pl-mono">
          {r.interfaceOrQueue
            ? `${r.subsystem} · ${r.interfaceOrQueue}`
            : r.subsystem}
        </span>
      ),
    },
    {
      key: "signal",
      header: "Signal",
      render: (r) =>
        r.hasCongestionTelemetry ? (
          <span>{r.signalLabel}</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Subsystem lacks congestion, PFC/ECN, B2B-zero, or drop counters"
          />
        ),
    },
    {
      key: "count",
      header: "Count",
      align: "right",
      render: (r) =>
        r.signalCount !== undefined ? (
          formatCount(r.signalCount)
        ) : (
          <StatusChip status="not_covered" />
        ),
    },
    {
      key: "status",
      header: "Status",
      render: (r) => (
        <StatusChip
          status={r.status}
          title={r.reasons.length ? r.reasons.join("; ") : undefined}
        />
      ),
    },
  ];

  let banner:
    | {
        state: BannerState;
        reason?: string;
        onAction?: () => void;
        actionLabel?: string;
      }
    | undefined;

  if (busy) {
    banner = { state: "loading" };
  } else if (result?.bannerState) {
    if (result.bannerState === "stale_config") {
      banner = {
        state: "stale_config",
        reason: result.bannerReason,
        onAction: () => {
          onRefreshConfig();
        },
        actionLabel: "Refresh sources",
      };
    } else {
      banner = {
        state: result.bannerState,
        reason: result.bannerReason,
      };
    }
  } else if (!result && scopedProfiles.length === 0) {
    banner = {
      state: "unavailable",
      reason: live
        ? `Not covered — no fabric_congestion profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured fabric_congestion profile to investigate.",
    };
  }

  const coverageStatus: ProtocolStatus = result
    ? result.coverageStatus
    : scopedProfiles.length > 0
      ? "unknown"
      : "not_covered";
  const coverageLabel = result
    ? result.coverageLabel
    : scopedProfiles.length > 0
      ? "Not checked"
      : "Not covered";
  const verdict = result
    ? result.verdict
    : scopedProfiles.length > 0
      ? "Click Investigate to check fabric congestion."
      : "No active source profile covers this scope.";
  const verdictStatus: ProtocolStatus = result
    ? result.verdictStatus
    : scopedProfiles.length > 0
      ? "unknown"
      : "not_covered";

  const drawerOpen = Boolean(selectedRow || missingCell);

  const rawEventsLink = selectedRow
    ? safeRawEventsUrl({
        index: selectedRow.indexName,
        sourceKind: selectedRow.sourceKind,
        sourcetypes: selectedRow.sourcetypes,
        switchName: selectedRow.switchName,
        fabric: selectedRow.fabric,
        earliest,
        latest,
      })
    : undefined;

  const matrixMissingStatus: ProtocolStatus =
    result?.capped || result?.bannerState === "partial"
      ? "unknown"
      : "none_observed";

  return (
    <ProtocolLensLayout
      title="Fabric Congestion & PFC/ECN"
      lensId="fabric_congestion"
      extraMetrics={extraMetrics}
      selectedId={selectedItem}
      onExtraMetricsChange={(ids) => {
        onChangeParams({ extraMetrics: ids });
      }}
      scope={scope}
      scopes={scopes.length ? scopes : scope ? [scope] : ["unconfigured"]}
      earliest={earliest}
      latest={latest}
      view={view}
      coverageStatus={coverageStatus}
      coverageLabel={coverageLabel}
      verdict={verdict}
      verdictStatus={verdictStatus}
      kpis={result?.kpis ?? []}
      banner={banner}
      rows={result?.rows ?? []}
      columns={columns}
      busy={busy}
      matrixView={
        result ? (
          <HeatMatrix
            title="Fabric / switch × subsystem"
            rowHeader="Fabric / Switch"
            rows={result.matrixRows}
            columns={result.matrixCols}
            cells={result.matrixCells}
            missingStatus={matrixMissingStatus}
            selectedCell={selectedCell}
            onSelectCell={(cell: ProtocolMatrixCell) => {
              if (cell.itemId) {
                setMissingCell(undefined);
                onChangeParams({ item: cell.itemId });
              } else {
                onChangeParams({ item: undefined });
                setMissingCell({
                  row: cell.row,
                  col: cell.col,
                  status: cell.status,
                });
              }
            }}
          />
        ) : undefined
      }
      extraOverview={
        result?.timelineEvents.length ? (
          <SwimlaneTimeline
            title="Congestion timeline"
            earliest={earliest}
            latest={latest}
            events={result.timelineEvents}
            onSelectEvent={(ev) => {
              const rowId = ev.id.split("\u001f")[0];
              if (rowId && result.rows.some((r) => r.id === rowId)) {
                setMissingCell(undefined);
                onChangeParams({ item: rowId });
              }
            }}
          />
        ) : undefined
      }
      drawerTitle={
        selectedRow
          ? `${selectedRow.fabric} · ${selectedRow.switchName}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <span className="pl-mono">{selectedRow.fabric}</span> ·{" "}
            <CopyableIp value={selectedRow.switchName} label="switch" />
          </span>
        ) : missingCell ? (
          <span className="pl-mono">
            {missingCell.row} · {missingCell.col}
          </span>
        ) : undefined
      }
      drawerOpen={drawerOpen}
      drawerBody={
        selectedRow ? (
          <dl className="pl-kv">
            <dt>Status</dt>
            <dd>
              <StatusChip status={selectedRow.status} />
            </dd>
            <dt>Domain</dt>
            <dd className="pl-mono">{selectedRow.sourceLabel}</dd>
            <dt>Fabric</dt>
            <dd className="pl-mono">{selectedRow.fabric}</dd>
            <dt>Switch</dt>
            <dd>
              <CopyableIp value={selectedRow.switchName} label="switch" />
            </dd>
            <dt>Subsystem</dt>
            <dd className="pl-mono">
              {selectedRow.subsystem}
              {selectedRow.interfaceOrQueue
                ? ` · ${selectedRow.interfaceOrQueue}`
                : ""}
            </dd>
            <dt>PFC / ECN</dt>
            <dd className="pl-mono">
              {selectedRow.pfcCount !== undefined ||
              selectedRow.ecnCount !== undefined ? (
                <>
                  PFC:{" "}
                  {selectedRow.pfcCount !== undefined
                    ? formatCount(selectedRow.pfcCount)
                    : "Not covered"}{" "}
                  · ECN:{" "}
                  {selectedRow.ecnCount !== undefined
                    ? formatCount(selectedRow.ecnCount)
                    : "Not covered"}
                </>
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>B2B-0 / Drops</dt>
            <dd className="pl-mono">
              {selectedRow.b2bZeroCount !== undefined ||
              selectedRow.pauseOrDropCount !== undefined ? (
                <>
                  B2B-0:{" "}
                  {selectedRow.b2bZeroCount !== undefined
                    ? formatCount(selectedRow.b2bZeroCount)
                    : "Not covered"}{" "}
                  · Pause/Drops:{" "}
                  {selectedRow.pauseOrDropCount !== undefined
                    ? formatCount(selectedRow.pauseOrDropCount)
                    : "Not covered"}
                </>
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            {selectedRow.txWaitTicks !== undefined ||
            selectedRow.creditLossCount !== undefined ? (
              <>
                <dt>SAN txWait / Credit Loss</dt>
                <dd className="pl-mono">
                  {selectedRow.txWaitTicks !== undefined
                    ? `txWait: ${formatCount(selectedRow.txWaitTicks)} ticks (${formatCount(selectedRow.txWaitTicks * 2.5)} µs)`
                    : "txWait: Not covered"}
                  {" · "}
                  {selectedRow.creditLossCount !== undefined
                    ? `Credit Loss: ${formatCount(selectedRow.creditLossCount)} ${selectedRow.creditLossCount === 1 ? "event" : "events"}`
                    : "Credit Loss: Not covered"}
                </dd>
              </>
            ) : null}
            {selectedRow.lanzQueue !== undefined ||
            selectedRow.lanzLatency !== undefined ? (
              <>
                <dt>LANZ (Unqualified)</dt>
                <dd className="pl-mono">
                  {selectedRow.lanzQueue !== undefined
                    ? `queue: ${formatCount(selectedRow.lanzQueue)} entries`
                    : ""}
                  {selectedRow.lanzQueue !== undefined &&
                  selectedRow.lanzLatency !== undefined
                    ? " · "
                    : ""}
                  {selectedRow.lanzLatency !== undefined
                    ? `latency: ${formatCount(selectedRow.lanzLatency)} ns`
                    : ""}
                </dd>
              </>
            ) : null}
            {selectedRow.firstSeen !== undefined ? (
              <>
                <dt>Observed</dt>
                <dd className="pl-mono">
                  {formatUtcTimestamp(selectedRow.firstSeen)}
                  {selectedRow.lastSeen !== undefined &&
                  selectedRow.lastSeen !== selectedRow.firstSeen
                    ? ` – ${formatUtcTimestamp(selectedRow.lastSeen)}`
                    : ""}
                </dd>
              </>
            ) : null}
            {selectedRow.nativeDetails.length ? (
              <>
                <dt>Native details</dt>
                <dd>
                  <ul className="pl-kv-list">
                    {selectedRow.nativeDetails.map((detail) => (
                      <li key={detail} className="pl-mono">
                        {detail}
                      </li>
                    ))}
                  </ul>
                </dd>
              </>
            ) : null}
            {selectedRow.reasons.length ? (
              <>
                <dt>Exceptions</dt>
                <dd>
                  <ul className="pl-kv-list">
                    {selectedRow.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                </dd>
              </>
            ) : null}
          </dl>
        ) : missingCell ? (
          <dl className="pl-kv">
            <dt>Observation</dt>
            <dd>
              <StatusChip status={missingCell.status} />
            </dd>
            <dt>Detail</dt>
            <dd>
              {missingCell.status === "unknown"
                ? "Result hit the search row cap — unseen congestion events may exist for this switch and subsystem outside the capped rows."
                : "No congestion events observed for this fabric/switch and subsystem in the configured sources for this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={FABRIC_CONGESTION_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.switchName, r.fabric]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.interfaceOrQueue ?? ""),
        ),
      }}
      onApplyFilter={(next: ProtocolFilter | undefined) => {
        if (serializeFilter(next) !== filterKey) {
          pendingAutoInvestigateRef.current = Boolean(client);
          onChangeParams({ filter: next, item: undefined });
        } else {
          void handleInvestigate();
        }
      }}
      onWindowChange={(nextEarliest, nextLatest) => {
        if ((result || busy) && client) {
          pendingAutoInvestigateRef.current = true;
        }
        onChangeParams({
          earliest: nextEarliest,
          latest: nextLatest,
          item: undefined,
        });
      }}
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStampedResult(undefined);
        onChangeParams({ scope: nextScope, item: undefined });
      }}
      onViewChange={(nextView) => onChangeParams({ view: nextView })}
      onInvestigate={() => void handleInvestigate()}
      onCancel={handleCancel}
      onBackToHub={onBackToHub}
      onSelectRow={(row) => {
        setMissingCell(undefined);
        onChangeParams({ item: row.id });
      }}
      onCloseDrawer={() => {
        setMissingCell(undefined);
        onChangeParams({ item: undefined });
      }}
    />
  );
}

export default FabricCongestionLensPage;
