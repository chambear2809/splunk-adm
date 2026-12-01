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
  buildWanTunnelsRawEventsUrl,
  formatSlaValue,
  investigateWanTunnels,
  type WanTunnelRow,
  type WanTunnelsInvestigationResult,
  type WanTunnelsSourceFamily,
} from "./adapter";

export interface WanTunnelsLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: WanTunnelsInvestigationResult;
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
  sourceFamily: WanTunnelsSourceFamily;
  sourcetypes: readonly string[];
  site: string;
  transport: string;
  localSystemIp?: string;
  remoteSystemIp?: string;
  device?: string;
  siteFields?: readonly string[];
  transportFields?: readonly string[];
  localIpFields?: readonly string[];
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildWanTunnelsRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const WAN_TUNNELS_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  { key: "src", label: "Local IP", placeholder: "Local IP", primary: true },
  { key: "dst", label: "Remote IP", placeholder: "Remote IP", primary: true },
  {
    key: "device",
    label: "Site or device",
    placeholder: "Site / Device",
    primary: true,
  },
  { key: "iface", label: "Transport or uplink", placeholder: "Transport" },
];

export function WanTunnelsLensPage({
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
}: WanTunnelsLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: WanTunnelsInvestigationResult } | undefined
  >(() =>
    initialResult
      ? { stamp: currentStampKey, value: initialResult }
      : undefined,
  );
  const stampedResultRef = useRef(stampedResult);
  stampedResultRef.current = stampedResult;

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
        (p) => p.lens === "wan_tunnels" && p.scope === scope,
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
      return { row: selectedRow.site, col: selectedRow.transport };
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
      const next = await investigateWanTunnels(
        client,
        {
          version: 1,
          lens: "wan_tunnels",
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
            : "WAN tunnel SLA investigation failed.";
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

  const columns: ProtocolTableColumn<WanTunnelRow>[] = [
    {
      key: "site",
      header: "Site",
      render: (r) => <span className="pl-mono">{r.site}</span>,
    },
    {
      key: "transport",
      header: "Transport",
      render: (r) => <span className="pl-mono">{r.transport}</span>,
    },
    {
      key: "tunnel",
      header: "Tunnel",
      render: (r) => (
        <span className="pl-mono" data-source-kind={r.sourceFamily}>
          {r.tunnelName} · {r.sourceLabel}
        </span>
      ),
    },
    {
      key: "loss",
      header: "Loss",
      align: "right",
      render: (r) =>
        r.lossPct !== undefined ? (
          <span className="pl-mono">{formatSlaValue(r.lossPct)}%</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Packet loss not collected by this source"
          />
        ),
    },
    {
      key: "latency",
      header: "Latency",
      align: "right",
      render: (r) =>
        r.latencyMs !== undefined ? (
          <span className="pl-mono">{formatSlaValue(r.latencyMs)} ms</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Latency not collected by this source"
          />
        ),
    },
    {
      key: "jitter",
      header: "Jitter",
      align: "right",
      render: (r) =>
        r.jitterMs !== undefined ? (
          <span className="pl-mono">{formatSlaValue(r.jitterMs)} ms</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Jitter not collected by this source"
          />
        ),
    },
    {
      key: "flaps",
      header: "Flaps",
      align: "right",
      render: (r) =>
        r.flapCount !== undefined ? (
          <span className="pl-mono">{formatCount(r.flapCount)}</span>
        ) : (
          <StatusChip
            status="not_covered"
            title="Flap count not collected by this source"
          />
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
        ? `Not covered — no wan_tunnels profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured wan_tunnels profile to investigate.",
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
      ? "Click Investigate to inspect WAN tunnel SLA."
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
        sourceFamily: selectedRow.sourceFamily,
        sourcetypes: selectedRow.sourcetypes,
        site: selectedRow.site,
        transport: selectedRow.transport,
        localSystemIp: selectedRow.localSystemIps[0],
        remoteSystemIp: selectedRow.remoteSystemIps[0],
        device: selectedRow.devices[0],
        siteFields: selectedRow.siteFields,
        transportFields: selectedRow.transportFields,
        localIpFields: selectedRow.localIpFields,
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
      title="WAN Tunnels & SLA"
      lensId="wan_tunnels"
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
            title="Site × transport WAN SLA"
            rowHeader="Site"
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
            title="Flaps & SLA transitions"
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
          ? `${selectedRow.site} · ${selectedRow.transport}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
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
            <dd className="pl-mono" data-source-kind={selectedRow.sourceFamily}>
              {selectedRow.sourceLabel} · {selectedRow.devices.join(", ")}
            </dd>
            <dt>Site / Transport</dt>
            <dd className="pl-mono">
              {selectedRow.site} · {selectedRow.transport}
            </dd>
            <dt>Tunnel</dt>
            <dd className="pl-mono">{selectedRow.tunnelName}</dd>
            {selectedRow.localSystemIps.length ? (
              <>
                <dt>Local IP</dt>
                <dd>
                  {selectedRow.localSystemIps.map((ip) => (
                    <CopyableIp key={ip} value={ip} label="local IP" />
                  ))}
                </dd>
              </>
            ) : null}
            {selectedRow.remoteSystemIps.length ? (
              <>
                <dt>Remote IP</dt>
                <dd>
                  {selectedRow.remoteSystemIps.map((ip) => (
                    <CopyableIp key={ip} value={ip} label="remote IP" />
                  ))}
                </dd>
              </>
            ) : null}
            <dt>Loss</dt>
            <dd className="pl-mono">
              {selectedRow.lossPct !== undefined ? (
                `${formatSlaValue(selectedRow.lossPct)}%`
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>Latency</dt>
            <dd className="pl-mono">
              {selectedRow.latencyMs !== undefined ? (
                `${formatSlaValue(selectedRow.latencyMs)} ms`
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>Jitter</dt>
            <dd className="pl-mono">
              {selectedRow.jitterMs !== undefined ? (
                `${formatSlaValue(selectedRow.jitterMs)} ms`
              ) : (
                <StatusChip status="not_covered" />
              )}
            </dd>
            <dt>Flaps</dt>
            <dd className="pl-mono">
              {selectedRow.flapCount !== undefined ? (
                formatCount(selectedRow.flapCount)
              ) : (
                <StatusChip status="not_covered" />
              )}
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
                ? "Result hit the search row cap — unseen WAN tunnel events may exist for this site and transport outside the capped rows."
                : "No WAN tunnel events observed for this site and transport in configured sources for this UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={WAN_TUNNELS_FILTER_FIELDS}
      supportsBidirectional
      filterSuggestions={{
        src: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => r.localSystemIps),
        ),
        dst: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => r.remoteSystemIps),
        ),
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.site, ...r.devices]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.transport),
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
        if ((result || busy) && client)
          pendingAutoInvestigateRef.current = true;
        onChangeParams({
          earliest: nextEarliest,
          latest: nextLatest,
          item: undefined,
        });
      }}
      onFocusFlow={
        selectedRow &&
        (selectedRow.localSystemIps.length > 0 ||
          selectedRow.remoteSystemIps.length > 0 ||
          selectedRow.devices.length > 0)
          ? () => {
              const next: ProtocolFilter = {
                ...(selectedRow.localSystemIps[0]
                  ? { src: selectedRow.localSystemIps[0] }
                  : {}),
                ...(selectedRow.remoteSystemIps[0]
                  ? { dst: selectedRow.remoteSystemIps[0] }
                  : {}),
                ...(!selectedRow.localSystemIps[0] &&
                !selectedRow.remoteSystemIps[0] &&
                selectedRow.devices[0]
                  ? { device: selectedRow.devices[0] }
                  : {}),
                ...(selectedRow.localSystemIps[0] ||
                selectedRow.remoteSystemIps[0]
                  ? { bidirectional: true }
                  : {}),
              };
              setMissingCell(undefined);
              if (serializeFilter(next) !== filterKey) {
                pendingAutoInvestigateRef.current = Boolean(client);
                onChangeParams({ filter: next, item: undefined });
              } else {
                onChangeParams({ item: undefined });
                void handleInvestigate();
              }
            }
          : undefined
      }
      focusFlowLabel="Focus tunnel"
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

export default WanTunnelsLensPage;
