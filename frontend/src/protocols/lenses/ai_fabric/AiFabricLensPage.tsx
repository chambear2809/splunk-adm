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
  buildAiFabricRawEventsUrl,
  investigateAiFabric,
  isMstatsOnlyAiFabricSourceKind,
  type AiFabricConcreteKind,
  type AiFabricInvestigationResult,
  type AiFabricRow,
} from "./adapter";

export interface AiFabricLensPageProps extends ProtocolLensComponentProps {
  initialResult?: AiFabricInvestigationResult;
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
  sourceKind: AiFabricConcreteKind;
  device: string;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildAiFabricRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const AI_FABRIC_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "Node or Switch",
    placeholder: "Node / Switch",
    primary: true,
  },
  {
    key: "iface",
    label: "Rail or Port",
    placeholder: "Rail / Port",
    primary: true,
  },
];

export function AiFabricLensPage({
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
}: AiFabricLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: AiFabricInvestigationResult } | undefined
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
        (p) => p.lens === "ai_fabric" && p.scope === scope,
      ),
    [configuration.profiles, scope],
  );

  const isMetricsOnlyScope =
    scopedProfiles.length > 0 &&
    scopedProfiles.every((p) =>
      isMstatsOnlyAiFabricSourceKind(p.extra?.sourceKind),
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
        row: `${selectedRow.fabric} · ${selectedRow.device}`,
        col: selectedRow.rail,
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
      const next = await investigateAiFabric(
        client,
        {
          version: 1,
          lens: "ai_fabric",
          scope,
          earliest,
          latest,
          ...(isMetricsOnlyScope ? { windowMode: "metrics" as const } : {}),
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
            : "AI fabric investigation failed.";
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

  const columns: ProtocolTableColumn<AiFabricRow>[] = [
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
      key: "device",
      header: "Node",
      render: (r) => <CopyableIp value={r.device} label="node" />,
    },
    {
      key: "rail",
      header: "Rail",
      render: (r) => <span className="pl-mono">{r.rail}</span>,
    },
    {
      key: "signal",
      header: "Signal",
      render: (r) => <span>{r.signalLabel}</span>,
    },
    {
      key: "count",
      header: "Value",
      align: "right",
      render: (r) =>
        r.signalCount !== undefined ? (
          <span className="pl-mono">
            {formatCount(r.signalCount)}
            {r.signalUnit ? ` ${r.signalUnit}` : ""}
          </span>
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
        ? `Not covered — no ai_fabric profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured ai_fabric profile to investigate.",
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
      ? "Click Investigate to check AI fabric RDMA health."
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
        device: selectedRow.device,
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
      title="AI Fabric & RDMA"
      lensId="ai_fabric"
      extraMetrics={extraMetrics}
      selectedId={selectedItem}
      onExtraMetricsChange={(ids) => {
        onChangeParams({ extraMetrics: ids });
      }}
      scope={scope}
      scopes={scopes.length ? scopes : scope ? [scope] : ["unconfigured"]}
      earliest={earliest}
      latest={latest}
      metricsPresets={isMetricsOnlyScope}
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
            title="Node × rail"
            rowHeader="Fabric / Node"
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
            title="AI fabric timeline"
            earliest={earliest}
            latest={latest}
            events={result.timelineEvents}
            onSelectEvent={(ev) => {
              const device = ev.lane;
              const match = result.rows.find((r) => r.device === device);
              if (match) {
                setMissingCell(undefined);
                onChangeParams({ item: match.id });
              }
            }}
          />
        ) : undefined
      }
      drawerTitle={
        selectedRow
          ? `${selectedRow.fabric} · ${selectedRow.device}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <span className="pl-mono">{selectedRow.fabric}</span> ·{" "}
            <CopyableIp value={selectedRow.device} label="node" />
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
            <dt>Node</dt>
            <dd>
              <CopyableIp value={selectedRow.device} label="node" />
            </dd>
            <dt>Rail / Port</dt>
            <dd className="pl-mono">
              {selectedRow.rail}
              {selectedRow.interfaceOrPort
                ? ` · ${selectedRow.interfaceOrPort}`
                : ""}
            </dd>
            <dt>RDMA retransmits</dt>
            <dd className="pl-mono">
              {selectedRow.rdmaRetransmits !== undefined ? (
                formatCount(selectedRow.rdmaRetransmits)
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>PFC watchdog</dt>
            <dd className="pl-mono">
              {selectedRow.pfcWatchdog !== undefined ? (
                formatCount(selectedRow.pfcWatchdog)
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>Uncorrected FEC</dt>
            <dd className="pl-mono">
              {selectedRow.fecUncorrected !== undefined ? (
                formatCount(selectedRow.fecUncorrected)
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>IB XmitWait</dt>
            <dd className="pl-mono">
              {selectedRow.xmitWait !== undefined ? (
                formatCount(selectedRow.xmitWait)
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            {selectedRow.railSkewPct !== undefined ? (
              <>
                <dt>Rail skew</dt>
                <dd className="pl-mono">
                  {Math.round(selectedRow.railSkewPct)}%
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
                ? "Result hit the search row cap — unseen AI fabric events may exist for this node and rail outside the capped rows."
                : "No AI fabric events observed for this node and rail in the configured sources for this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={AI_FABRIC_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.device, r.fabric]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.rail),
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
          windowMode: isMetricsOnlyScope ? "metrics" : undefined,
        });
      }}
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStampedResult(undefined);
        const nextScoped = configuration.profiles.filter(
          (p) => p.lens === "ai_fabric" && p.scope === nextScope,
        );
        const nextMetricsOnly =
          nextScoped.length > 0 &&
          nextScoped.every((p) =>
            isMstatsOnlyAiFabricSourceKind(p.extra?.sourceKind),
          );
        onChangeParams({
          scope: nextScope,
          item: undefined,
          windowMode: nextMetricsOnly ? "metrics" : undefined,
        });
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

export default AiFabricLensPage;
