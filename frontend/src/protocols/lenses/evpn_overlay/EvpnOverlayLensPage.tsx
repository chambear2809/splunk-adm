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
  AdjacencyOverlay,
  CopyableIp,
  HeatMatrix,
  ProtocolLensLayout,
  StatusChip,
  SwimlaneTimeline,
  type BannerState,
  type ProtocolTableColumn,
} from "../../shared/ui";
import {
  buildEvpnOverlayRawEventsUrl,
  investigateEvpnOverlay,
  isMstatsOnlyEvpnSourceKind,
  type EvpnOverlayInvestigationResult,
  type EvpnOverlayRow,
} from "./adapter";

export interface EvpnOverlayLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: EvpnOverlayInvestigationResult;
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

function safeRawEventsUrl(
  options: Parameters<typeof buildEvpnOverlayRawEventsUrl>[0],
): string | undefined {
  try {
    return buildEvpnOverlayRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const EVPN_OVERLAY_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "VTEP / Device",
    placeholder: "VTEP / Device",
    primary: true,
  },
  {
    key: "vni",
    label: "VXLAN VNI",
    placeholder: "VNI",
    primary: true,
  },
  {
    key: "dst",
    label: "Overlay / BGP Peer",
    placeholder: "Peer IP",
    primary: true,
  },
  {
    key: "iface",
    label: "NVE Interface",
    placeholder: "nve1",
    primary: false,
  },
];

function matrixColumnForRow(r: EvpnOverlayRow): string {
  return r.recordKind === "nve_peer"
    ? r.vni
      ? `VNI ${r.vni}`
      : (r.nvePeer ?? r.peerLabel)
    : `BGP ${r.bgpPeer ?? r.peerLabel}`;
}

export function EvpnOverlayLensPage({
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
}: EvpnOverlayLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: EvpnOverlayInvestigationResult } | undefined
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
        (p) => p.lens === "evpn_overlay" && p.scope === scope,
      ),
    [configuration.profiles, scope],
  );

  const isMetricsOnlyScope =
    scopedProfiles.length > 0 &&
    scopedProfiles.every((p) =>
      isMstatsOnlyEvpnSourceKind(p.extra?.sourceKind),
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
      return { row: selectedRow.device, col: matrixColumnForRow(selectedRow) };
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
      const next = await investigateEvpnOverlay(
        client,
        {
          version: 1,
          lens: "evpn_overlay",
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
            : "EVPN overlay investigation failed.";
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
            adjacencyNodes: [],
            adjacencyEdges: [],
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

  const columns: ProtocolTableColumn<EvpnOverlayRow>[] = [
    {
      key: "device",
      header: "VTEP",
      render: (r) => <CopyableIp value={r.device} label="VTEP" />,
    },
    {
      key: "peer",
      header: "Peer",
      render: (r) => (
        <span className="pl-mono">
          {r.nvePeer || r.bgpPeer ? (
            <CopyableIp value={(r.nvePeer ?? r.bgpPeer)!} label="peer" />
          ) : (
            r.peerLabel
          )}
          {r.nve ? ` · ${r.nve}` : ""}
        </span>
      ),
    },
    {
      key: "vniVrf",
      header: "VNI / VRF",
      render: (r) => {
        const parts: string[] = [];
        if (r.vni) parts.push(`VNI ${r.vni}`);
        if (r.vrf) parts.push(r.vrf);
        return parts.length ? (
          <span className="pl-mono">{parts.join(" · ")}</span>
        ) : (
          "—"
        );
      },
    },
    {
      key: "state",
      header: "State",
      render: (r) => {
        const st = r.nveState ?? r.bgpState;
        if (!st) return <StatusChip status="not_covered" />;
        return <span className="pl-mono">{st}</span>;
      },
    },
    {
      key: "routeCount",
      header: "EVPN Routes",
      align: "right",
      render: (r) => {
        if (r.routeCount !== undefined) {
          return <span className="pl-mono">{formatCount(r.routeCount)}</span>;
        }
        if (r.recordKind === "bgp_evpn") {
          return (
            <StatusChip
              status="not_covered"
              title="BGP EVPN route_count metric not collected"
            />
          );
        }
        return "—";
      },
    },
    {
      key: "holdTime",
      header: "Hold Time",
      align: "right",
      render: (r) => {
        if (r.holdTimeSec !== undefined) {
          return <span className="pl-mono">{`${r.holdTimeSec}s`}</span>;
        }
        if (r.recordKind === "bgp_evpn") {
          return (
            <StatusChip
              status="not_covered"
              title="BGP EVPN hold_time metric not collected"
            />
          );
        }
        return "—";
      },
    },
    {
      key: "source",
      header: "Source",
      render: (r) => <span className="pl-mono">{r.sourceLabel}</span>,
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
        ? `Not covered — no evpn_overlay profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured evpn_overlay profile to investigate.",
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
      ? "Click Investigate to inspect EVPN overlay telemetry."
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
        recordKind: selectedRow.recordKind,
        ...(selectedRow.vendor ? { vendor: selectedRow.vendor } : {}),
        device: selectedRow.device,
        ...(selectedRow.nve ? { nve: selectedRow.nve } : {}),
        ...(selectedRow.nvePeer ? { nvePeer: selectedRow.nvePeer } : {}),
        ...(selectedRow.vni ? { vni: selectedRow.vni } : {}),
        ...(selectedRow.vrf ? { vrf: selectedRow.vrf } : {}),
        ...(selectedRow.bgpPeer ? { bgpPeer: selectedRow.bgpPeer } : {}),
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
      title="EVPN Overlay"
      lensId="evpn_overlay"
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
          <>
            <AdjacencyOverlay
              title="VTEP ↔ overlay peer adjacencies"
              nodes={result.adjacencyNodes}
              edges={result.adjacencyEdges}
              onSelectNode={(node) => {
                const match =
                  node.role === "device"
                    ? result.rows.find((r) => `dev:${r.device}` === node.id)
                    : result.rows.find(
                        (r) => `peer:${r.peerLabel}` === node.id,
                      );
                if (match) {
                  setMissingCell(undefined);
                  onChangeParams({ item: match.id });
                }
              }}
            />
            <HeatMatrix
              title="VTEP × VNI / peer"
              rowHeader="VTEP"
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
          </>
        ) : undefined
      }
      extraOverview={
        result?.timelineEvents.length ? (
          <SwimlaneTimeline
            title="EVPN overlay timeline"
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
          ? `${selectedRow.device} · ${selectedRow.peerLabel}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.device} label="VTEP" /> ·{" "}
            <span className="pl-mono">{selectedRow.peerLabel}</span>
          </span>
        ) : missingCell ? (
          <span>
            <CopyableIp value={missingCell.row} label="VTEP" /> ·{" "}
            <span className="pl-mono">{missingCell.col}</span>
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
            <dt>Receiver Maturity</dt>
            <dd>
              <span className="pl-neutral-tag">Alpha (Opt-in)</span>{" "}
              <span>
                OTel yang_grpc / OpenConfig EVPN receiver is alpha; metric names
                require live lab verification.
              </span>
            </dd>
            <dt>VTEP</dt>
            <dd>
              <CopyableIp value={selectedRow.device} label="VTEP" />
            </dd>
            <dt>Peer</dt>
            <dd>
              {selectedRow.nvePeer || selectedRow.bgpPeer ? (
                <CopyableIp
                  value={(selectedRow.nvePeer ?? selectedRow.bgpPeer)!}
                  label="peer"
                />
              ) : (
                <span className="pl-mono">{selectedRow.peerLabel}</span>
              )}
            </dd>
            {selectedRow.nve ? (
              <>
                <dt>NVE Interface</dt>
                <dd className="pl-mono">{selectedRow.nve}</dd>
              </>
            ) : null}
            {selectedRow.vni ? (
              <>
                <dt>VNI</dt>
                <dd className="pl-mono">{selectedRow.vni}</dd>
              </>
            ) : null}
            {selectedRow.vrf ? (
              <>
                <dt>VRF</dt>
                <dd className="pl-mono">
                  {selectedRow.vrf}
                  {selectedRow.vniVrfMismatch ? " (mismatch)" : ""}
                </dd>
              </>
            ) : null}
            <dt>Source</dt>
            <dd className="pl-mono">{selectedRow.sourceLabel}</dd>
            {selectedRow.recordKind === "bgp_evpn" ? (
              <>
                <dt>EVPN Routes</dt>
                <dd className="pl-mono">
                  {selectedRow.routeCount !== undefined ? (
                    formatCount(selectedRow.routeCount)
                  ) : (
                    <StatusChip
                      status="not_covered"
                      title="BGP EVPN route_count metric not collected"
                    />
                  )}
                </dd>
                <dt>Hold Time</dt>
                <dd className="pl-mono">
                  {selectedRow.holdTimeSec !== undefined ? (
                    `${selectedRow.holdTimeSec}s`
                  ) : (
                    <StatusChip
                      status="not_covered"
                      title="BGP EVPN hold_time metric not collected"
                    />
                  )}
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
                ? "Result hit the search row cap — unseen EVPN overlay telemetry may exist outside the capped rows."
                : "No NVE peer or BGP EVPN metrics observed for this VTEP and VNI/peer in the selected UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={EVPN_OVERLAY_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.device),
        ),
        vni: collectFilterSuggestions((result?.rows ?? []).map((r) => r.vni)),
        dst: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.nvePeer, r.bgpPeer]),
        ),
        iface: collectFilterSuggestions((result?.rows ?? []).map((r) => r.nve)),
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
      onFocusFlow={
        selectedRow
          ? () => {
              const next: ProtocolFilter = {
                device: selectedRow.device,
                ...(selectedRow.vni ? { vni: selectedRow.vni } : {}),
                ...(selectedRow.nvePeer || selectedRow.bgpPeer
                  ? { dst: (selectedRow.nvePeer ?? selectedRow.bgpPeer)! }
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
      focusFlowLabel="Focus VTEP"
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStampedResult(undefined);
        const nextScoped = configuration.profiles.filter(
          (p) => p.lens === "evpn_overlay" && p.scope === nextScope,
        );
        const nextMetricsOnly =
          nextScoped.length > 0 &&
          nextScoped.every((p) =>
            isMstatsOnlyEvpnSourceKind(p.extra?.sourceKind),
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

export default EvpnOverlayLensPage;
