import { useEffect, useMemo, useRef, useState } from "react";
import type {
  ProtocolFilter,
  ProtocolFilterFieldSpec,
  ProtocolLensComponentProps,
  ProtocolMatrixCell,
  ProtocolStatus,
} from "../../shared/contract";
import { collectFilterSuggestions } from "../../shared/filterSpl";
import { formatUtcTimestamp } from "../../shared/format";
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
  buildWirelessRfRawEventsUrl,
  investigateWirelessRf,
  type WirelessRfConcreteKind,
  type WirelessRfInvestigationResult,
  type WirelessRfRow,
} from "./adapter";

export interface WirelessRfLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: WirelessRfInvestigationResult;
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
  sourceKind: WirelessRfConcreteKind;
  sourcetypes: readonly string[];
  apName: string;
  wlc?: string;
  serial?: string;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildWirelessRfRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const WIRELESS_RF_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "AP or WLC",
    placeholder: "AP / WLC / Serial",
    primary: true,
  },
  {
    key: "iface",
    label: "Radio or SSID",
    placeholder: "SSID / Band / Ch",
    primary: true,
  },
];

function formatRfSignalCell(r: WirelessRfRow) {
  if (r.rssiDbm === undefined && r.snrDb === undefined) {
    return (
      <StatusChip
        status="not_covered"
        title="RSSI and SNR telemetry are not covered by this source"
      />
    );
  }
  const parts: string[] = [];
  if (r.rssiDbm !== undefined) parts.push(`${r.rssiDbm} dBm`);
  if (r.snrDb !== undefined) parts.push(`${r.snrDb} dB`);
  return <span className="pl-mono">{parts.join(" / ")}</span>;
}

function formatLossRetryCell(r: WirelessRfRow) {
  if (r.packetLossPct === undefined && r.retryPct === undefined) {
    return (
      <StatusChip
        status="not_covered"
        title="Packet loss and retry percentage are not covered by this source"
      />
    );
  }
  const parts: string[] = [];
  if (r.packetLossPct !== undefined) {
    parts.push(`${r.packetLossPct.toFixed(1)}% loss`);
  }
  if (r.retryPct !== undefined) {
    parts.push(`${r.retryPct.toFixed(0)}% retry`);
  }
  return <span className="pl-mono">{parts.join(" · ")}</span>;
}

export function WirelessRfLensPage({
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
}: WirelessRfLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: WirelessRfInvestigationResult } | undefined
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
        (p) => p.lens === "wireless_rf" && p.scope === scope,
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
      const rowLabel =
        selectedRow.wlc && selectedRow.wlc !== selectedRow.apName
          ? `${selectedRow.apName} (${selectedRow.wlc})`
          : selectedRow.apName;
      return {
        row: rowLabel,
        col: selectedRow.issueCategory,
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
      const next = await investigateWirelessRf(
        client,
        {
          version: 1,
          lens: "wireless_rf",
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
            : "Wireless RF investigation failed.";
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

  const columns: ProtocolTableColumn<WirelessRfRow>[] = [
    {
      key: "domain",
      header: "Domain",
      render: (r) => <span className="pl-mono">{r.sourceLabel}</span>,
    },
    {
      key: "ap",
      header: "AP / Site",
      render: (r) => <CopyableIp value={r.apName} label="AP" />,
    },
    {
      key: "band",
      header: "Band / Ch",
      render: (r) =>
        r.bandChannel ? (
          <span className="pl-mono">{r.bandChannel}</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Band and channel are not reported by this source"
          />
        ),
    },
    {
      key: "issue",
      header: "Issue",
      render: (r) =>
        r.hasRfTelemetry ? (
          <span>{r.issueLabel}</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Source lacks live RF telemetry"
          />
        ),
    },
    {
      key: "loss",
      header: "Loss / Retry",
      align: "right",
      render: formatLossRetryCell,
    },
    {
      key: "signal",
      header: "RSSI / SNR",
      align: "right",
      render: formatRfSignalCell,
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
        ? `Not covered — no wireless_rf profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured wireless_rf profile to investigate.",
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
      ? "Click Investigate to inspect wireless RF loss, SNR, DFS, and rogues."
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
        apName: selectedRow.apName,
        wlc: selectedRow.wlc,
        serial: selectedRow.serial,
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
      title="Wireless RF"
      lensId="wireless_rf"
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
            title="AP × RF issue"
            rowHeader="AP / Site"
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
            title="RF event timeline"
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
          ? `${selectedRow.apName} · ${selectedRow.issueCategory}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.apName} label="AP" /> ·{" "}
            <span className="pl-mono">{selectedRow.issueCategory}</span>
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
            <dt>AP / Site</dt>
            <dd>
              <CopyableIp value={selectedRow.apName} label="AP" />
            </dd>
            <dt>WLC / Network</dt>
            <dd className="pl-mono">{selectedRow.wlc}</dd>
            {selectedRow.neighborIp ? (
              <>
                <dt>Neighbor IP</dt>
                <dd>
                  <CopyableIp value={selectedRow.neighborIp} label="IP" />
                </dd>
              </>
            ) : null}
            {selectedRow.serial ? (
              <>
                <dt>Serial</dt>
                <dd className="pl-mono">{selectedRow.serial}</dd>
              </>
            ) : null}
            {selectedRow.mac ? (
              <>
                <dt>AP / BSSID MAC</dt>
                <dd className="pl-mono">{selectedRow.mac}</dd>
              </>
            ) : null}
            {selectedRow.ssid ? (
              <>
                <dt>SSID</dt>
                <dd className="pl-mono">{selectedRow.ssid}</dd>
              </>
            ) : null}
            <dt>Band / Ch</dt>
            <dd className="pl-mono">
              {selectedRow.bandChannel ?? <StatusChip status="not_covered" />}
            </dd>
            <dt>RSSI / SNR</dt>
            <dd className="pl-mono">
              {selectedRow.rssiDbm !== undefined ||
              selectedRow.snrDb !== undefined ? (
                <>
                  RSSI:{" "}
                  {selectedRow.rssiDbm !== undefined
                    ? `${selectedRow.rssiDbm} dBm`
                    : "Not covered"}{" "}
                  · SNR:{" "}
                  {selectedRow.snrDb !== undefined
                    ? `${selectedRow.snrDb} dB`
                    : "Not covered"}
                </>
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>Loss / Retry</dt>
            <dd className="pl-mono">
              {selectedRow.packetLossPct !== undefined ||
              selectedRow.retryPct !== undefined ? (
                <>
                  Loss:{" "}
                  {selectedRow.packetLossPct !== undefined
                    ? `${selectedRow.packetLossPct.toFixed(1)}%`
                    : "Not covered"}{" "}
                  · Retry:{" "}
                  {selectedRow.retryPct !== undefined
                    ? `${selectedRow.retryPct.toFixed(0)}%`
                    : "Not covered"}
                </>
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            {selectedRow.airtimePct !== undefined ||
            selectedRow.clientCount !== undefined ? (
              <>
                <dt>Airtime / Clients</dt>
                <dd className="pl-mono">
                  {selectedRow.airtimePct !== undefined
                    ? `airtime: ${selectedRow.airtimePct}%`
                    : ""}
                  {selectedRow.airtimePct !== undefined &&
                  selectedRow.clientCount !== undefined
                    ? " · "
                    : ""}
                  {selectedRow.clientCount !== undefined
                    ? `clients: ${selectedRow.clientCount}`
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
                ? "Result hit the search row cap — unseen RF events may exist for this AP and issue outside the capped rows."
                : "No RF events observed for this AP and issue in the configured sources for this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={WIRELESS_RF_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [
            r.apName,
            r.wlc,
            r.serial ?? "",
          ]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [
            r.ssid ?? "",
            r.bandChannel ?? "",
          ]),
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

export default WirelessRfLensPage;
