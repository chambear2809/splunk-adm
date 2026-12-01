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
  buildRemoteSaseRawEventsUrl,
  fetchRemoteSaseRowExpansion,
  investigateRemoteSase,
  type RemoteSaseConcreteKind,
  type RemoteSaseIdentityEntry,
  type RemoteSaseInvestigationResult,
  type RemoteSaseRow,
  type RemoteSaseRowExpansionResult,
} from "./adapter";

export interface RemoteSaseLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: RemoteSaseInvestigationResult;
  /** Optional pre-populated single-row expansion result for tests. */
  initialExpansion?: {
    rowId: string;
    result: RemoteSaseRowExpansionResult;
  };
  /** Optional override to skip live KVStore config recheck in isolated test harnesses. */
  skipConfigRecheck?: boolean;
}

export function describeRowExpansionOutcome(
  expansion: RemoteSaseRowExpansionResult,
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

function formatIdentityEntry(entry: RemoteSaseIdentityEntry): string {
  const parts: string[] = [];
  if (entry.userName) parts.push(`user_name: ${entry.userName}`);
  if (entry.username && entry.username !== entry.userName) {
    parts.push(`username: ${entry.username}`);
  }
  if (
    entry.user &&
    entry.user !== entry.userName &&
    entry.user !== entry.username
  ) {
    parts.push(`user: ${entry.user}`);
  }
  if (entry.srcUserName) parts.push(`src_user_name: ${entry.srcUserName}`);
  if (entry.srcIp) parts.push(`src_ip: ${entry.srcIp}`);
  if (entry.privateIp && entry.privateIp !== entry.srcIp) {
    parts.push(`private_ip: ${entry.privateIp}`);
  }
  if (entry.publicIp && entry.publicIp !== entry.srcIp) {
    parts.push(`public_ip: ${entry.publicIp}`);
  }
  if (entry.action) parts.push(entry.action);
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
  sourceKind: RemoteSaseConcreteKind;
  sourcetypes: readonly string[];
  gateway: string;
  tunnel?: string;
  filter?: ProtocolFilter;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildRemoteSaseRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const REMOTE_SASE_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "Gateway or Host",
    placeholder: "Gateway",
    primary: true,
  },
  {
    key: "iface",
    label: "Tunnel or VPN",
    placeholder: "Tunnel",
    primary: true,
  },
  {
    key: "src",
    label: "Client IP",
    placeholder: "Client IP",
    primary: false,
  },
  {
    key: "dst",
    label: "Dest IP",
    placeholder: "Dest IP",
    primary: false,
  },
];

export function RemoteSaseLensPage({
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
}: RemoteSaseLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: RemoteSaseInvestigationResult } | undefined
  >(() =>
    initialResult
      ? { stamp: currentStampKey, value: initialResult }
      : undefined,
  );
  const [rowExpansionState, setRowExpansionState] = useState<
    | {
        rowId: string;
        loading: boolean;
        result?: RemoteSaseRowExpansionResult;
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
        (p) => p.lens === "remote_sase" && p.scope === scope,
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
      return { row: selectedRow.gateway, col: selectedRow.actionReason };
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
      const next = await investigateRemoteSase(
        client,
        {
          version: 1,
          lens: "remote_sase",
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
            : "Remote/SASE investigation failed.";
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

  const handleLoadRowExpansion = async (row: RemoteSaseRow) => {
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
      const expansion = await fetchRemoteSaseRowExpansion(client, {
        profile,
        row,
        filter,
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

  // <= 8 columns (7 columns); NEVER includes user, user_name, username, or src_user_name.
  const columns: ProtocolTableColumn<RemoteSaseRow>[] = [
    {
      key: "source",
      header: "Source",
      render: (r) => <span className="pl-mono">{r.sourceLabel}</span>,
    },
    {
      key: "gateway",
      header: "Gateway",
      render: (r) => <CopyableIp value={r.gateway} label="gateway" />,
    },
    {
      key: "tunnel",
      header: "Tunnel",
      render: (r) => <span className="pl-mono">{r.tunnelSummary}</span>,
    },
    {
      key: "outcome",
      header: "Outcome",
      render: (r) => <span>{r.actionReason}</span>,
    },
    {
      key: "latency",
      header: "Latency",
      align: "right",
      render: (r) =>
        r.maxLatencyMs !== undefined ? (
          <span className="pl-mono">{formatCount(r.maxLatencyMs)} ms</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Source did not report latency telemetry"
          />
        ),
    },
    {
      key: "events",
      header: "Events",
      align: "right",
      render: (r) => formatCount(r.eventCount),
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
        ? `Not covered — no remote_sase profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured remote_sase profile to investigate.",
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
      ? "Investigate SASE, VPN, and NVM health."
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

  const rawEventsLink = selectedRow
    ? safeRawEventsUrl({
        index: selectedRow.indexName,
        sourceKind: selectedRow.sourceKind,
        sourcetypes: selectedRow.sourcetypes,
        gateway: selectedRow.gateway,
        tunnel: selectedRow.tunnel,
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
      title="Remote & SASE"
      lensId="remote_sase"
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
            title="Gateway × action / reason"
            rowHeader="Gateway"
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
            title="Connectivity timeline"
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
          ? `${selectedRow.gateway} · ${selectedRow.tunnel}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.gateway} label="gateway" /> ·{" "}
            <span className="pl-mono">{selectedRow.tunnel}</span>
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
            <dt>Gateway</dt>
            <dd>
              <CopyableIp value={selectedRow.gateway} label="gateway" />
            </dd>
            <dt>Tunnel / VPN</dt>
            <dd className="pl-mono">{selectedRow.tunnelSummary}</dd>
            <dt>Outcome</dt>
            <dd>{selectedRow.actionReason}</dd>
            <dt>Latency</dt>
            <dd className="pl-mono">
              {selectedRow.maxLatencyMs !== undefined ? (
                `${formatCount(selectedRow.maxLatencyMs)} ms`
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            {selectedRow.org || selectedRow.location ? (
              <>
                <dt>Org / Location</dt>
                <dd className="pl-mono">
                  {[selectedRow.org, selectedRow.location]
                    .filter(Boolean)
                    .join(" · ")}
                </dd>
              </>
            ) : null}
            {selectedRow.processNames.length ? (
              <>
                <dt>Process (NVM)</dt>
                <dd className="pl-mono">
                  {selectedRow.processNames.join(", ")}
                </dd>
              </>
            ) : null}
            <dt>Counts</dt>
            <dd className="pl-mono">
              {formatCount(selectedRow.blockedCount)} blocked ·{" "}
              {formatCount(selectedRow.flapCount)} flaps ·{" "}
              {formatCount(selectedRow.lossCount)} loss ·{" "}
              {formatCount(selectedRow.eventCount)} total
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
                                    key={`${idx}-${entry.userName ?? entry.username ?? entry.user ?? entry.srcUserName ?? "id"}`}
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
                      data-testid="remote-sase-expand-identity"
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
                ? "Result hit the search row cap — unseen SASE or VPN events may exist for this gateway and outcome outside the capped rows."
                : "No matching SASE, VPN, or NVM events observed for this gateway and outcome in this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={REMOTE_SASE_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.gateway),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.tunnel),
        ),
        src: collectFilterSuggestions([]),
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

export default RemoteSaseLensPage;
