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
  buildNetworkAccessRawEventsUrl,
  fetchNetworkAccessRowExpansion,
  investigateNetworkAccess,
  type NetworkAccessConcreteKind,
  type NetworkAccessIdentityEntry,
  type NetworkAccessInvestigationResult,
  type NetworkAccessRow,
  type NetworkAccessRowExpansionResult,
} from "./adapter";

export interface NetworkAccessLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: NetworkAccessInvestigationResult;
  /** Optional pre-populated single-row expansion result for tests. */
  initialExpansion?: {
    rowId: string;
    result: NetworkAccessRowExpansionResult;
  };
  /** Optional override to skip live KVStore config recheck in isolated test harnesses. */
  skipConfigRecheck?: boolean;
}

export function describeRowExpansionOutcome(
  expansion: NetworkAccessRowExpansionResult,
): {
  status: "ok" | "partial" | "none_observed" | "unknown";
  note?: string;
} {
  const { outcome, capped, entries } = expansion;
  if (outcome.state === "blocked" || outcome.state === "unavailable") {
    return {
      status: "unknown",
      note:
        outcome.detail ??
        (outcome.state === "blocked"
          ? "Role cannot query this index."
          : "Source unavailable for this window."),
    };
  }
  if (entries.length > 0) {
    return capped || outcome.state === "partial"
      ? {
          status: "partial",
          note: "Results capped; additional identities may exist.",
        }
      : { status: "ok" };
  }
  if (capped || outcome.state === "partial") {
    return {
      status: "unknown",
      note:
        outcome.detail ??
        "Search hit the row cap before any identity value was seen.",
    };
  }
  return { status: "none_observed" };
}

function formatIdentityEntry(entry: NetworkAccessIdentityEntry): string {
  const parts: string[] = [];
  if (entry.userName) parts.push(`user_name: ${entry.userName}`);
  if (entry.srcMac) parts.push(`src_mac: ${entry.srcMac}`);
  if (entry.srcIp) parts.push(`src_ip: ${entry.srcIp}`);
  if (entry.callingStationId) {
    parts.push(`calling_station_id: ${entry.callingStationId}`);
  }
  if (entry.framedIp) parts.push(`framed_ip: ${entry.framedIp}`);
  if (entry.authProtocol) parts.push(entry.authProtocol);
  return parts.join(" · ");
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
  sourceKind: NetworkAccessConcreteKind;
  sourcetypes: readonly string[];
  nasSwitch: string;
  nasIp?: string;
  nasPort?: string;
  messageCodes?: readonly string[];
  outcomeStatus?: "success" | "failure";
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildNetworkAccessRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const NETWORK_ACCESS_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "NAS Switch or IP",
    placeholder: "NAS / IP",
    primary: true,
  },
  {
    key: "iface",
    label: "NAS Port",
    placeholder: "Port",
    primary: true,
  },
  {
    key: "src",
    label: "Endpoint IP",
    placeholder: "Endpoint IP",
    primary: false,
  },
];

export function NetworkAccessLensPage({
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
  initialExpansion,
  skipConfigRecheck,
}: NetworkAccessLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: NetworkAccessInvestigationResult } | undefined
  >(() =>
    initialResult
      ? { stamp: currentStampKey, value: initialResult }
      : undefined,
  );
  const [rowExpansionState, setRowExpansionState] = useState<
    | {
        rowId: string;
        loading: boolean;
        result?: NetworkAccessRowExpansionResult;
        error?: string;
      }
    | undefined
  >(() =>
    initialExpansion
      ? {
          rowId: initialExpansion.rowId,
          loading: false,
          result: initialExpansion.result,
        }
      : undefined,
  );

  const [missingCell, setMissingCell] = useState<
    { row: string; col: string; status: ProtocolStatus } | undefined
  >();
  const abortRef = useRef<AbortController | null>(null);
  const expansionAbortRef = useRef<AbortController | null>(null);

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

  useEffect(() => {
    if (initialExpansion) {
      setRowExpansionState({
        rowId: initialExpansion.rowId,
        loading: false,
        result: initialExpansion.result,
      });
    } else {
      setRowExpansionState(undefined);
    }
  }, [initialExpansion]);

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
      expansionAbortRef.current?.abort();
      expansionAbortRef.current = null;
      setBusy(false);
      setMissingCell(undefined);
      if (!initialExpansion) {
        setRowExpansionState(undefined);
      }
      if (!initialResult) {
        setStampedResult(undefined);
      }
      if (pendingAutoInvestigateRef.current) {
        pendingAutoInvestigateRef.current = false;
        void handleInvestigateRef.current(true);
      }
    }
  }, [currentStampKey, initialResult, initialExpansion]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      expansionAbortRef.current?.abort();
    };
  }, []);

  const result =
    stampedResult && stampedResult.stamp === currentStampKey
      ? stampedResult.value
      : undefined;

  const scopedProfiles = useMemo(
    () =>
      configuration.profiles.filter(
        (p) => p.lens === "network_access" && p.scope === scope,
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
      const col =
        selectedRow.failureCount > 0
          ? selectedRow.reason
          : selectedRow.passedCount > 0
            ? `Passed (${selectedRow.authSummary})`
            : `Unclassified (${selectedRow.authSummary})`;
      return { row: selectedRow.nasSwitch, col };
    }
    return missingCell
      ? { row: missingCell.row, col: missingCell.col }
      : undefined;
  }, [selectedRow, missingCell]);

  const handleInvestigate = async (force = false) => {
    if (!client || (busy && !force)) return;
    abortRef.current?.abort();
    expansionAbortRef.current?.abort();
    expansionAbortRef.current = null;
    const controller = new AbortController();
    abortRef.current = controller;
    const requestStamp: QueryStamp = { scope, earliest, latest, filterKey };
    const stampKey = `${requestStamp.scope}|${requestStamp.earliest}|${requestStamp.latest}|${requestStamp.filterKey}`;
    setBusy(true);
    setMissingCell(undefined);
    setRowExpansionState(undefined);
    try {
      const next = await investigateNetworkAccess(
        client,
        {
          version: 1,
          lens: "network_access",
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
            : "Network access investigation failed.";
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

  const handleLoadRowExpansion = async (row: NetworkAccessRow) => {
    if (!client) return;
    const profile =
      scopedProfiles.find((p) => p.index === row.indexName) ??
      scopedProfiles[0];
    if (!profile) return;
    expansionAbortRef.current?.abort();
    const controller = new AbortController();
    expansionAbortRef.current = controller;
    const stampKey = currentStampRef.current;
    const rowId = row.id;
    setRowExpansionState({ rowId, loading: true });
    try {
      const expansion = await fetchNetworkAccessRowExpansion(client, {
        profile,
        row,
        ...(filter ? { filter } : {}),
        earliest,
        latest,
        signal: controller.signal,
      });
      if (
        !controller.signal.aborted &&
        currentStampRef.current === stampKey &&
        selectedRow?.id === rowId
      ) {
        setRowExpansionState({ rowId, loading: false, result: expansion });
      }
    } catch (error) {
      if (!controller.signal.aborted && currentStampRef.current === stampKey) {
        setRowExpansionState({
          rowId,
          loading: false,
          error:
            error instanceof Error
              ? error.message
              : "Failed to expand row identity.",
        });
      }
    }
  };

  handleInvestigateRef.current = handleInvestigate;

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setBusy(false);
  };

  // <= 8 columns; NEVER includes user, user_name, src_mac, src_ip, or calling_station_id.
  const columns: ProtocolTableColumn<NetworkAccessRow>[] = [
    {
      key: "nas",
      header: "NAS",
      render: (r) => <CopyableIp value={r.nasSwitch} label="NAS" />,
    },
    {
      key: "port",
      header: "Port",
      render: (r) => <span className="pl-mono">{r.nasPort}</span>,
    },
    {
      key: "auth",
      header: "Auth",
      render: (r) => <span className="pl-mono">{r.authSummary}</span>,
    },
    {
      key: "policy",
      header: "Policy",
      render: (r) =>
        r.policySummary ? (
          <span className="pl-mono">{r.policySummary}</span>
        ) : (
          <span className="pl-muted-note">—</span>
        ),
    },
    {
      key: "reason",
      header: "Reason",
      render: (r) => <span>{r.reason}</span>,
    },
    {
      key: "failures",
      header: "Failures",
      align: "right",
      render: (r) => formatCount(r.failureCount),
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
        ? `Not covered — no network_access profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured network_access profile to investigate.",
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
      ? "Click Investigate to inspect ISE 802.1X, MAB, and RADIUS outcomes."
      : "No active source profile covers this scope.";
  const verdictStatus: ProtocolStatus = result
    ? result.verdictStatus
    : scopedProfiles.length > 0
      ? "unknown"
      : "not_covered";

  const drawerOpen = Boolean(selectedRow || missingCell);
  const activeExpansion =
    selectedRow && rowExpansionState?.rowId === selectedRow.id
      ? rowExpansionState
      : undefined;

  const selectedRowOutcomeStatus =
    selectedRow && selectedRow.failureCount > 0 && selectedRow.passedCount === 0
      ? ("failure" as const)
      : selectedRow &&
          selectedRow.passedCount > 0 &&
          selectedRow.failureCount === 0
        ? ("success" as const)
        : undefined;

  const rawEventsLink = selectedRow
    ? safeRawEventsUrl({
        index: selectedRow.indexName,
        sourceKind: selectedRow.sourceKind,
        sourcetypes: selectedRow.sourcetypes,
        nasSwitch: selectedRow.nasSwitch,
        nasIp: selectedRow.nasIp,
        nasPort: selectedRow.nasPort,
        messageCodes: selectedRow.messageCodes,
        ...(selectedRowOutcomeStatus
          ? { outcomeStatus: selectedRowOutcomeStatus }
          : {}),
        filter,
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
      title="Network Access (ISE)"
      lensId="network_access"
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
            title="Switch × failure reason / auth profile"
            rowHeader="NAS Switch"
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
            title="Auth timeline"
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
          ? `${selectedRow.nasSwitch} · ${selectedRow.nasPort}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.nasSwitch} label="NAS switch" /> ·{" "}
            <span className="pl-mono">{selectedRow.nasPort}</span>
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
            <dt>Source</dt>
            <dd className="pl-mono">{selectedRow.sourceLabel}</dd>
            <dt>NAS Switch</dt>
            <dd>
              <CopyableIp value={selectedRow.nasSwitch} label="NAS switch" />
            </dd>
            {selectedRow.nasIp ? (
              <>
                <dt>NAS IP</dt>
                <dd>
                  <CopyableIp value={selectedRow.nasIp} label="NAS IP" />
                </dd>
              </>
            ) : null}
            <dt>Port</dt>
            <dd className="pl-mono">{selectedRow.nasPort}</dd>
            <dt>Auth Method</dt>
            <dd className="pl-mono">{selectedRow.authSummary}</dd>
            <dt>Reason</dt>
            <dd>{selectedRow.reason}</dd>
            {selectedRow.policySummary ? (
              <>
                <dt>Policy / VLAN</dt>
                <dd className="pl-mono">{selectedRow.policySummary}</dd>
              </>
            ) : null}
            <dt>Counts</dt>
            <dd className="pl-mono">
              {formatCount(selectedRow.failureCount)} failed ·{" "}
              {formatCount(selectedRow.passedCount)} passed
            </dd>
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
            {client || activeExpansion ? (
              <>
                <dt>Identity (expansion)</dt>
                <dd>
                  {activeExpansion?.loading ? (
                    <span className="pl-mono">Loading…</span>
                  ) : activeExpansion?.error ? (
                    <span className="pl-mono">{activeExpansion.error}</span>
                  ) : activeExpansion?.result ? (
                    (() => {
                      const desc = describeRowExpansionOutcome(
                        activeExpansion.result,
                      );
                      if (desc.status === "unknown") {
                        return (
                          <div>
                            <StatusChip status="unknown" title={desc.note} />
                            {desc.note ? (
                              <span className="pl-mono">{` ${desc.note}`}</span>
                            ) : null}
                          </div>
                        );
                      }
                      if (activeExpansion.result.entries.length) {
                        return (
                          <div>
                            <ul className="pl-kv-list">
                              {activeExpansion.result.entries.map(
                                (entry, idx) => (
                                  <li
                                    key={`${idx}-${entry.userName ?? entry.srcMac ?? entry.callingStationId ?? "id"}`}
                                    className="pl-mono"
                                  >
                                    {formatIdentityEntry(entry)}
                                  </li>
                                ),
                              )}
                            </ul>
                            {desc.status === "partial" && desc.note ? (
                              <span className="pl-mono">{desc.note}</span>
                            ) : null}
                          </div>
                        );
                      }
                      return <StatusChip status="none_observed" />;
                    })()
                  ) : (
                    <button
                      type="button"
                      className="pl-btn-secondary"
                      data-testid="network-access-expand-identity"
                      onClick={() => void handleLoadRowExpansion(selectedRow)}
                    >
                      Expand row identity
                    </button>
                  )}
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
                ? "Result hit the search row cap — unseen auth events may exist for this switch and reason outside the capped rows."
                : "No matching 802.1X, MAB, or RADIUS events observed for this switch and reason in this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={NETWORK_ACCESS_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.nasSwitch, r.nasIp ?? ""]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.nasPort),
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
        expansionAbortRef.current?.abort();
        expansionAbortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setRowExpansionState(undefined);
        setStampedResult(undefined);
        onChangeParams({ scope: nextScope, item: undefined });
      }}
      onViewChange={(nextView) => onChangeParams({ view: nextView })}
      onInvestigate={() => void handleInvestigate()}
      onCancel={handleCancel}
      onBackToHub={onBackToHub}
      onSelectRow={(row) => {
        setMissingCell(undefined);
        setRowExpansionState(undefined);
        onChangeParams({ item: row.id });
      }}
      onCloseDrawer={() => {
        setMissingCell(undefined);
        setRowExpansionState(undefined);
        onChangeParams({ item: undefined });
      }}
    />
  );
}

export default NetworkAccessLensPage;
