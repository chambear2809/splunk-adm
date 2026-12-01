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
  buildOpticsRawEventsUrl,
  investigateOpticsHardware,
  type OpticsHardwareInvestigationResult,
  type OpticsHardwareRow,
} from "./adapter";

export interface OpticsHardwareLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: OpticsHardwareInvestigationResult;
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
  options: Parameters<typeof buildOpticsRawEventsUrl>[0],
): string | undefined {
  try {
    return buildOpticsRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const OPTICS_HARDWARE_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  {
    key: "device",
    label: "Device",
    placeholder: "Device / Serial",
    primary: true,
  },
  {
    key: "iface",
    label: "Interface or Transceiver",
    placeholder: "Port / Sensor",
    primary: true,
  },
];

function formatOpticalSummary(r: OpticsHardwareRow): string | null {
  const parts: string[] = [];
  if (r.domRxPowerDbm !== undefined) {
    parts.push(`Rx ${r.domRxPowerDbm.toFixed(1)} dBm`);
  }
  if (r.domTxPowerDbm !== undefined) {
    parts.push(`Tx ${r.domTxPowerDbm.toFixed(1)} dBm`);
  }
  if (r.lossOfSignal && parts.length === 0) {
    parts.push("LOS (<=0 W)");
  }
  if (r.domTempC !== undefined && parts.length === 0) {
    parts.push(`${r.domTempC.toFixed(1)}°C`);
  }
  if (r.domVoltageV !== undefined && parts.length === 0) {
    parts.push(`${r.domVoltageV.toFixed(2)}V`);
  }
  return parts.length ? parts.join(" · ") : null;
}

export function OpticsHardwareLensPage({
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
}: OpticsHardwareLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: OpticsHardwareInvestigationResult } | undefined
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
        (p) => p.lens === "optics_hardware" && p.scope === scope,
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
      return { row: selectedRow.device, col: selectedRow.subsystem };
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
      const next = await investigateOpticsHardware(
        client,
        {
          version: 1,
          lens: "optics_hardware",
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
            : "Optics and hardware investigation failed.";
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

  const columns: ProtocolTableColumn<OpticsHardwareRow>[] = [
    {
      key: "device",
      header: "Device",
      render: (r) => <CopyableIp value={r.device} label="device" />,
    },
    {
      key: "subsystem",
      header: "Subsystem",
      render: (r) => (
        <span className="pl-mono">
          {r.transceiver && r.transceiver !== r.subsystem
            ? `${r.subsystem} · ${r.transceiver}`
            : r.subsystem}
        </span>
      ),
    },
    {
      key: "optical",
      header: "Optical",
      render: (r) => {
        const text = formatOpticalSummary(r);
        if (text) return <span className="pl-mono">{text}</span>;
        if (r.isOpticalSensor) {
          return (
            <StatusChip
              status="not_covered"
              title="Optical dBm or scale/precision not collected"
            />
          );
        }
        return "—";
      },
    },
    {
      key: "psuEnv",
      header: "PSU / Env",
      render: (r) => {
        const parts: string[] = [];
        if (r.psuStatus) parts.push(`PSU ${r.psuStatus}`);
        if (r.fanStatus) parts.push(`Fan ${r.fanStatus}`);
        if (r.domTempC !== undefined) parts.push(`${r.domTempC.toFixed(1)}°C`);
        return parts.length ? (
          <span className="pl-mono">{parts.join(" · ")}</span>
        ) : (
          "—"
        );
      },
    },
    {
      key: "cpuMem",
      header: "CPU / Mem",
      align: "right",
      render: (r) => {
        if (r.cpuPct === undefined && r.memPct === undefined) return "—";
        const cpu = r.cpuPct !== undefined ? `${Math.round(r.cpuPct)}%` : "—";
        const mem = r.memPct !== undefined ? `${Math.round(r.memPct)}%` : "—";
        return <span className="pl-mono">{`${cpu} / ${mem}`}</span>;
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
        ? `Not covered — no optics_hardware profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured optics_hardware profile to investigate.",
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
      ? "Click Investigate to inspect optical DOM, PSU, and chassis health."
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
        device: selectedRow.device,
        subsystem: selectedRow.subsystem,
        ...(selectedRow.interfaceName
          ? { interfaceName: selectedRow.interfaceName }
          : {}),
        ...(selectedRow.entPhysicalName
          ? { entPhysicalName: selectedRow.entPhysicalName }
          : {}),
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
      title="Optics & Hardware"
      lensId="optics_hardware"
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
            title="Device × transceiver / subsystem"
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
        ) : undefined
      }
      extraOverview={
        result?.timelineEvents.length ? (
          <SwimlaneTimeline
            title="Hardware & DOM timeline"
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
          ? `${selectedRow.device} · ${selectedRow.subsystem}`
          : missingCell
            ? `${missingCell.row} · ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp value={selectedRow.device} label="device" /> ·{" "}
            <span className="pl-mono">{selectedRow.subsystem}</span>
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
            <dt>Device</dt>
            <dd>
              <CopyableIp value={selectedRow.device} label="device" />
            </dd>
            <dt>Subsystem</dt>
            <dd className="pl-mono">{selectedRow.subsystem}</dd>
            <dt>Source</dt>
            <dd className="pl-mono">{selectedRow.sourceLabel}</dd>
            {selectedRow.serial ? (
              <>
                <dt>Serial</dt>
                <dd className="pl-mono">{selectedRow.serial}</dd>
              </>
            ) : null}
            {selectedRow.isOpticalSensor ? (
              <>
                <dt>Optical DOM</dt>
                <dd className="pl-mono">
                  {selectedRow.hasOpticalCoverage ? (
                    <>
                      {selectedRow.domRxPowerDbm !== undefined
                        ? `Rx: ${selectedRow.domRxPowerDbm.toFixed(2)} dBm`
                        : null}
                      {selectedRow.domRxPowerDbm !== undefined &&
                      selectedRow.domTxPowerDbm !== undefined
                        ? " · "
                        : null}
                      {selectedRow.domTxPowerDbm !== undefined
                        ? `Tx: ${selectedRow.domTxPowerDbm.toFixed(2)} dBm`
                        : null}
                      {selectedRow.lossOfSignal &&
                      selectedRow.domRxPowerDbm === undefined &&
                      selectedRow.domTxPowerDbm === undefined
                        ? "LOS (<= 0 W)"
                        : null}
                      {selectedRow.domTempC !== undefined
                        ? ` · Temp: ${selectedRow.domTempC.toFixed(1)}°C`
                        : null}
                      {selectedRow.domVoltageV !== undefined
                        ? ` · Vcc: ${selectedRow.domVoltageV.toFixed(2)}V`
                        : null}
                    </>
                  ) : (
                    <StatusChip
                      status="not_covered"
                      title="Missing entPhySensorScale/precision or DOM power fields"
                    />
                  )}
                </dd>
                {selectedRow.rawSensorValue !== undefined ? (
                  <>
                    <dt>Raw Sensor &amp; Scale</dt>
                    <dd className="pl-mono">
                      {`raw=${selectedRow.rawSensorValue}`}
                      {selectedRow.scaleName !== undefined &&
                      selectedRow.scaleExponent !== undefined
                        ? ` · scale=${selectedRow.scaleName}(${selectedRow.scaleCode}, 10^${selectedRow.scaleExponent})`
                        : " · scale=missing"}
                      {selectedRow.precision !== undefined
                        ? ` · precision=${selectedRow.precision}`
                        : " · precision=missing"}
                    </dd>
                  </>
                ) : null}
                <dt>DOM Thresholds</dt>
                <dd>
                  {selectedRow.hasThresholdCoverage ? (
                    <StatusChip status="ok" label="Covered" />
                  ) : (
                    <StatusChip
                      status="not_covered"
                      title="Vendor DOM threshold MIBs absent"
                    />
                  )}
                </dd>
              </>
            ) : null}
            {selectedRow.psuStatus !== undefined ? (
              <>
                <dt>PSU Status</dt>
                <dd className="pl-mono">{selectedRow.psuStatus}</dd>
                {selectedRow.psuRedundancyCue ? (
                  <>
                    <dt>PSU Redundancy</dt>
                    <dd>{selectedRow.psuRedundancyCue}</dd>
                  </>
                ) : null}
              </>
            ) : null}
            {selectedRow.fanStatus !== undefined ? (
              <>
                <dt>Fan Status</dt>
                <dd className="pl-mono">{selectedRow.fanStatus}</dd>
              </>
            ) : null}
            {selectedRow.cpuPct !== undefined ||
            selectedRow.memPct !== undefined ? (
              <>
                <dt>CPU / Memory</dt>
                <dd className="pl-mono">
                  {`${selectedRow.cpuPct !== undefined ? `${selectedRow.cpuPct.toFixed(1)}%` : "Not covered"} / ${selectedRow.memPct !== undefined ? `${selectedRow.memPct.toFixed(1)}%` : "Not covered"}`}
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
                ? "Result hit the search row cap — unseen optical or hardware telemetry may exist outside the capped rows."
                : "No optical DOM, PSU, or chassis sensor events observed for this device and subsystem in the selected UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={OPTICS_HARDWARE_FILTER_FIELDS}
      filterSuggestions={{
        device: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [r.device, r.serial]),
        ),
        iface: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => [
            r.subsystem,
            r.interfaceName,
            r.transceiver,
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
          windowMode: isMetricsOnlyScope ? "metrics" : undefined,
        });
      }}
      onFocusFlow={
        selectedRow
          ? () => {
              const next: ProtocolFilter = {
                device: selectedRow.device,
                ...(selectedRow.interfaceName
                  ? { iface: selectedRow.interfaceName }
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
      focusFlowLabel="Focus device"
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStampedResult(undefined);
        const nextScoped = configuration.profiles.filter(
          (p) => p.lens === "optics_hardware" && p.scope === nextScope,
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

export default OpticsHardwareLensPage;
