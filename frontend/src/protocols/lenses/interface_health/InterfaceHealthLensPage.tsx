import { useEffect, useMemo, useRef, useState } from "react";
import type {
  ProtocolFilter,
  ProtocolFilterFieldSpec,
  ProtocolLensComponentProps,
  ProtocolMatrixCell,
  ProtocolStatus,
  ProtocolTimelineEvent,
} from "../../shared/contract";
import { collectFilterSuggestions } from "../../shared/filterSpl";
import {
  formatBytes,
  formatCount,
  formatUtcTimestamp,
} from "../../shared/format";
import {
  CopyableIp,
  DistributionBar,
  HeatMatrix,
  ProtocolLensLayout,
  StatusChip,
  SwimlaneTimeline,
  type BannerState,
  type ProtocolTableColumn,
} from "../../shared/ui";
import {
  buildInterfaceRawEventsUrl,
  investigateInterfaceHealth,
  type InterfaceHealthInvestigationResult,
  type InterfaceHealthRow,
  type InterfaceRawEventsSourceMode,
} from "./adapter";

export interface InterfaceHealthLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: InterfaceHealthInvestigationResult;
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
  device: string;
  iface: string;
  sourceMode: InterfaceRawEventsSourceMode;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildInterfaceRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const INTERFACE_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "Device",
    placeholder: "Device IP / Host",
    primary: true,
  },
  {
    key: "iface",
    label: "Interface (e.g. eth1/1)",
    placeholder: "Interface",
    primary: true,
  },
];

export function InterfaceHealthLensPage({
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
}: InterfaceHealthLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: InterfaceHealthInvestigationResult } | undefined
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
        (p) => p.lens === "interface_health" && p.scope === scope,
      ),
    [configuration.profiles, scope],
  );

  const isMetricsOnlyScope =
    scopedProfiles.length > 0 &&
    scopedProfiles.every((p) => p.extra?.sourceKind === "sc4snmp_metrics");

  const selectedRow = useMemo(
    () =>
      selectedItem && result
        ? result.rows.find((r) => r.id === selectedItem)
        : undefined,
    [result, selectedItem],
  );

  const selectedCell = useMemo(() => {
    if (selectedRow) {
      return { row: selectedRow.device, col: selectedRow.interface };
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
      const next = await investigateInterfaceHealth(
        client,
        {
          version: 1,
          lens: "interface_health",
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
            : "Interface health investigation failed.";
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
            distribution: [],
            distributionTitle: "",
            timelineEvents: [],
            outcomes: [],
            capped: false,
            sourceMode: "none",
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

  const isSyslogOnlyMode =
    result?.sourceMode === "syslog_only" &&
    !result.rows.some((r) => r.hasCounterCoverage);

  const hasAnyState = Boolean(result?.rows.some((r) => r.hasStateCoverage));
  const hasAnyCounters = Boolean(
    result?.rows.some((r) => r.hasCounterCoverage),
  );
  const hasAnyFlaps = Boolean(
    result?.rows.some((r) => r.flapCount !== undefined),
  );
  const hasAnyUtil = Boolean(
    result?.rows.some((r) => r.utilizationPct !== undefined),
  );

  const columns: ProtocolTableColumn<InterfaceHealthRow>[] = isSyslogOnlyMode
    ? [
        {
          key: "device",
          header: "Device",
          render: (r) => <CopyableIp value={r.device} label="device" />,
        },
        {
          key: "interface",
          header: "Interface",
          render: (r) => <span className="pl-mono">{r.interface}</span>,
        },
        {
          key: "flaps",
          header: "Flaps",
          align: "right",
          render: (r) =>
            r.flapCount !== undefined ? formatCount(r.flapCount) : "0",
        },
        {
          key: "lastMnemonic",
          header: "Last Mnemonic",
          render: (r) => (
            <span className="pl-mono">{r.lastMnemonic ?? "—"}</span>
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
      ]
    : [
        {
          key: "device",
          header: "Device",
          render: (r) => <CopyableIp value={r.device} label="device" />,
        },
        {
          key: "interface",
          header: "Interface",
          render: (r) => <span className="pl-mono">{r.interface}</span>,
        },
        ...(hasAnyState
          ? [
              {
                key: "state",
                header: "Admin / Oper",
                render: (r: InterfaceHealthRow) =>
                  r.hasStateCoverage ? (
                    <span className="pl-mono">
                      {`${r.adminState ?? "—"} / ${r.operState ?? "—"}`}
                    </span>
                  ) : (
                    "Not covered"
                  ),
              },
            ]
          : []),
        ...(hasAnyCounters
          ? [
              {
                key: "errors",
                header: "Errors",
                align: "right" as const,
                render: (r: InterfaceHealthRow) =>
                  r.hasCounterCoverage && r.totalErrors !== undefined
                    ? formatCount(r.totalErrors)
                    : "Not covered",
              },
              {
                key: "discards",
                header: "Discards",
                align: "right" as const,
                render: (r: InterfaceHealthRow) =>
                  r.hasCounterCoverage && r.totalDiscards !== undefined
                    ? formatCount(r.totalDiscards)
                    : "Not covered",
              },
            ]
          : []),
        ...(hasAnyFlaps
          ? [
              {
                key: "flaps",
                header: "Flaps",
                align: "right" as const,
                render: (r: InterfaceHealthRow) =>
                  r.flapCount !== undefined
                    ? formatCount(r.flapCount)
                    : "Not covered",
              },
            ]
          : []),
        ...(hasAnyUtil
          ? [
              {
                key: "util",
                header: "Util",
                align: "right" as const,
                render: (r: InterfaceHealthRow) =>
                  r.utilizationPct !== undefined
                    ? `${r.utilizationPct < 10 ? r.utilizationPct.toFixed(1) : Math.round(r.utilizationPct)}%`
                    : "Not covered",
              },
            ]
          : []),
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
        ? `Not covered — no interface_health profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured interface_health profile to investigate.",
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
      ? "Click Investigate to inspect interface counters, state, and link flaps."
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
        device: selectedRow.device,
        iface: selectedRow.interface,
        sourceMode:
          selectedRow.sourceKind === "syslog_only"
            ? "syslog"
            : selectedRow.sourceKind === "dme_only"
              ? "dme"
              : selectedRow.sourceKind === "sc4snmp_metrics"
                ? "sc4snmp_metrics"
                : selectedRow.sourceKind === "catalyst_interface"
                  ? "catalyst_interface"
                  : selectedRow.sourceKind === "meraki_switch"
                    ? "meraki_switch"
                    : selectedRow.sourceKind === "sflow_phy"
                      ? "sflow_phy"
                      : "mixed",
        earliest,
        latest,
      })
    : undefined;

  const matrixMissingStatus: ProtocolStatus =
    result?.capped || result?.bannerState === "partial"
      ? "unknown"
      : "none_observed";

  const handleSelectTimelineEvent = (ev: ProtocolTimelineEvent) => {
    if (!result) return;
    const match = result.rows.find(
      (r) => `${r.device} ${r.interface}` === ev.lane,
    );
    if (match) {
      setMissingCell(undefined);
      onChangeParams({ item: match.id });
    }
  };

  return (
    <ProtocolLensLayout
      title="Interface & Link Health"
      lensId="interface_health"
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
            <HeatMatrix
              title="Device × interface health"
              rowHeader="Device"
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
            {result.timelineEvents.length > 0 ? (
              <SwimlaneTimeline
                title="Link flap & state timeline"
                earliest={earliest}
                latest={latest}
                events={result.timelineEvents}
                onSelectEvent={handleSelectTimelineEvent}
              />
            ) : null}
          </>
        ) : undefined
      }
      extraOverview={
        result?.distribution.length ? (
          <DistributionBar
            title={result.distributionTitle}
            items={result.distribution}
            mode={
              result.distributionTitle === "Errors & discards"
                ? "count"
                : "percentile"
            }
          />
        ) : undefined
      }
      drawerTitle={
        selectedRow
          ? `${selectedRow.device} · ${selectedRow.interface}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.device} label="device" /> ·{" "}
            <span className="pl-mono">{selectedRow.interface}</span>
          </span>
        ) : missingCell ? (
          <span>
            <CopyableIp value={missingCell.row} label="device" /> ·{" "}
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
            <dt>Source</dt>
            <dd className="pl-mono">
              {selectedRow.sourceKind === "dme_and_syslog"
                ? "DME counters + NX-OS/ACI syslog"
                : selectedRow.sourceKind === "dme_only"
                  ? "DME / ND interface counters"
                  : selectedRow.sourceKind === "sc4snmp_metrics"
                    ? "SC4SNMP IF-MIB | mstats"
                    : selectedRow.sourceKind === "catalyst_interface"
                      ? "Catalyst Center interface health"
                      : selectedRow.sourceKind === "meraki_switch"
                        ? "Meraki switchport telemetry"
                        : selectedRow.sourceKind === "sflow_phy"
                          ? "Splunk Stream sFlow PHY"
                          : "Syslog link events only"}
            </dd>
            {selectedRow.descr ? (
              <>
                <dt>Description</dt>
                <dd>{selectedRow.descr}</dd>
              </>
            ) : null}
            <dt>Admin / Oper</dt>
            <dd className="pl-mono">
              {selectedRow.hasStateCoverage
                ? `${selectedRow.adminState ?? "—"} / ${selectedRow.operState ?? "—"}`
                : "Not covered"}
            </dd>
            <dt>Speed / MTU</dt>
            <dd className="pl-mono">
              {selectedRow.speed || selectedRow.mtu !== undefined
                ? `${selectedRow.speed ?? "—"} / ${selectedRow.mtu ?? "—"}`
                : "Not covered"}
            </dd>
            <dt>Errors (CRC / In / Out)</dt>
            <dd className="pl-mono">
              {selectedRow.hasCounterCoverage
                ? `${selectedRow.crcErrors ?? "—"} / ${selectedRow.inErrors ?? "—"} / ${selectedRow.outErrors ?? "—"}`
                : "Not covered"}
            </dd>
            {selectedRow.fcsErrors !== undefined ||
            selectedRow.symbolErrors !== undefined ? (
              <>
                <dt>PHY (FCS / Symbol)</dt>
                <dd className="pl-mono">
                  {`${selectedRow.fcsErrors ?? "Not covered"} / ${selectedRow.symbolErrors ?? "Not covered"}`}
                </dd>
              </>
            ) : null}
            <dt>Discards / Drops (In / Out)</dt>
            <dd className="pl-mono">
              {selectedRow.hasCounterCoverage
                ? `${(selectedRow.inDiscards ?? 0) + (selectedRow.rxDrops ?? 0)} / ${(selectedRow.outDiscards ?? 0) + (selectedRow.txDrops ?? 0)}`
                : "Not covered"}
            </dd>
            <dt>Link flaps</dt>
            <dd className="pl-mono">
              {selectedRow.flapCount !== undefined
                ? formatCount(selectedRow.flapCount)
                : "Not covered"}
            </dd>
            <dt>Peak utilization</dt>
            <dd className="pl-mono">
              {selectedRow.utilizationPct !== undefined
                ? `${selectedRow.utilizationPct.toFixed(1)}%`
                : "Not covered"}
            </dd>
            {selectedRow.isRateMetrics ||
            selectedRow.utilInPct !== undefined ||
            selectedRow.utilOutPct !== undefined ? (
              <>
                <dt>Util (In / Out)</dt>
                <dd className="pl-mono">
                  {`${selectedRow.utilInPct !== undefined ? `${selectedRow.utilInPct.toFixed(1)}%` : "Not covered"} / ${selectedRow.utilOutPct !== undefined ? `${selectedRow.utilOutPct.toFixed(1)}%` : "Not covered"}`}
                </dd>
              </>
            ) : null}
            {selectedRow.inOctets !== undefined ||
            selectedRow.outOctets !== undefined ? (
              <>
                <dt>Octets (RX / TX)</dt>
                <dd className="pl-mono">
                  {`${formatBytes(selectedRow.inOctets)} / ${formatBytes(selectedRow.outOctets)}`}
                </dd>
              </>
            ) : null}
            {selectedRow.recentSyslog.length ? (
              <>
                <dt>Recent syslog</dt>
                <dd>
                  <ul className="pl-kv-list">
                    {selectedRow.recentSyslog.map((ev, i) => (
                      <li key={`${ev.timestamp}-${ev.mnemonic}-${i}`}>
                        <span className="pl-mono">
                          {formatUtcTimestamp(ev.timestamp)} {ev.mnemonic}
                        </span>
                        {ev.summary ? ` — ${ev.summary}` : ""}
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
                ? "Result hit the search row cap — this interface may have unseen events outside the capped rows."
                : "No DME counter snapshots or syslog link events observed for this device and interface in the selected UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={INTERFACE_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.device),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.interface),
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
          windowMode: isMetricsOnlyScope ? "metrics" : undefined,
        });
      }}
      onFocusFlow={
        selectedRow
          ? () => {
              const next: ProtocolFilter = {
                device: selectedRow.device,
                iface: selectedRow.interface,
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
      focusFlowLabel="Focus interface"
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStampedResult(undefined);
        const nextScoped = configuration.profiles.filter(
          (p) => p.lens === "interface_health" && p.scope === nextScope,
        );
        const nextMetricsOnly =
          nextScoped.length > 0 &&
          nextScoped.every((p) => p.extra?.sourceKind === "sc4snmp_metrics");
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

export default InterfaceHealthLensPage;
