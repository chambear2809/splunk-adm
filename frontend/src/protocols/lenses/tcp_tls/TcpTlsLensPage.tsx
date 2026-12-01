import { useEffect, useMemo, useRef, useState } from "react";
import type {
  ProtocolFilter,
  ProtocolFilterFieldSpec,
  ProtocolLensComponentProps,
  ProtocolMatrixCell,
  ProtocolStatus,
} from "../../shared/contract";
import { collectFilterSuggestions } from "../../shared/filterSpl";
import {
  formatBytes,
  formatCount,
  formatDurationMs,
} from "../../shared/format";
import { selectActiveProfiles } from "../../shared/runner";
import { checkStreamEstimateMode } from "../../shared/streamReadiness";
import {
  CopyableIp,
  DistributionBar,
  HeatMatrix,
  ProtocolLensLayout,
  StatusChip,
  type BannerState,
  type ProtocolTableColumn,
} from "../../shared/ui";
import {
  buildTcpTlsRawEventsUrl,
  investigateTcpTls,
  matrixRowLabelForTcpTls,
  resolveTcpTlsProfileKind,
  type TcpTlsInvestigationResult,
  type TcpTlsPairRow,
} from "./adapter";

export interface TcpTlsLensPageProps extends ProtocolLensComponentProps {
  /** Optional pre-populated investigation result for tests and showcase harnesses. */
  initialResult?: TcpTlsInvestigationResult;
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

function formatRttPair(p50?: number, p95?: number): string {
  if (p50 === undefined && p95 === undefined) return "Not covered";
  return `${formatDurationMs(p50)} / ${formatDurationMs(p95)}`;
}

function safeRawEventsUrl(options: {
  index: string;
  sourcetype?: "stream:tcp" | "stream:netflow";
  sourceKind?: "stream_tcp" | "netflow_only" | "tcp_check" | "tls_check";
  client: string;
  server: string;
  destPort?: number;
  earliest: number;
  latest: number;
}): string | undefined {
  try {
    return buildTcpTlsRawEventsUrl(options);
  } catch {
    return undefined;
  }
}

const TCP_TLS_FILTER_FIELDS: readonly ProtocolFilterFieldSpec[] = [
  { key: "src", label: "Source IP", placeholder: "Source IP", primary: true },
  {
    key: "dst",
    label: "Destination IP",
    placeholder: "Dest IP",
    primary: true,
  },
  { key: "port", label: "Port", placeholder: "Port", primary: true },
  { key: "device", label: "Exporter or host", placeholder: "Exporter / Host" },
  { key: "vni", label: "VXLAN VNI", placeholder: "VNI" },
];

export function TcpTlsLensPage({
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
}: TcpTlsLensPageProps) {
  const filterKey = serializeFilter(filter);
  const currentStampKey = `${scope}|${earliest}|${latest}|${filterKey}`;
  const currentStampRef = useRef<string>(currentStampKey);
  currentStampRef.current = currentStampKey;

  const [busy, setBusy] = useState(false);
  const [stampedResult, setStampedResult] = useState<
    { stamp: string; value: TcpTlsInvestigationResult } | undefined
  >(() =>
    initialResult
      ? { stamp: currentStampKey, value: initialResult }
      : undefined,
  );
  const stampedResultRef = useRef(stampedResult);
  stampedResultRef.current = stampedResult;
  const [streamModeNotice, setStreamModeNotice] = useState<
    { state: BannerState; reason: string; verdict?: string } | undefined
  >();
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
      setStreamModeNotice(undefined);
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
      selectActiveProfiles(
        configuration.profiles,
        "tcp_tls",
        scope,
        earliest,
        latest,
      ),
    [configuration.profiles, scope, earliest, latest],
  );
  const hasTcpProfile = useMemo(
    () =>
      scopedProfiles.some((p) => {
        const kind = resolveTcpTlsProfileKind(p);
        return kind === "stream_tcp" || kind === "happy_eyeballs";
      }),
    [scopedProfiles],
  );
  const isMetricsOnlyScope = useMemo(
    () =>
      scopedProfiles.length > 0 &&
      scopedProfiles.every((p) => {
        const kind = resolveTcpTlsProfileKind(p);
        return kind === "tcp_check" || kind === "tls_check";
      }),
    [scopedProfiles],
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
        row: matrixRowLabelForTcpTls(selectedRow),
        col: selectedRow.server,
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
    setStreamModeNotice(undefined);
    try {
      const next = await investigateTcpTls(
        client,
        {
          version: 1,
          lens: "tcp_tls",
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
            : "TCP/TLS investigation failed.";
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

  const handleCheckStreamMode = async () => {
    if (!client || busy) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const stampKey = currentStampRef.current;
    setBusy(true);
    try {
      const [entry] = await checkStreamEstimateMode(
        client,
        ["tcp"],
        controller.signal,
      );
      if (
        controller.signal.aborted ||
        !entry ||
        currentStampRef.current !== stampKey
      ) {
        return;
      }
      const current = stampedResultRef.current;
      if (!current || current.stamp !== stampKey) {
        // Do not synthesize a completed event search when none ran yet.
        setStreamModeNotice({
          state:
            entry.state === "estimate_only" ? "estimate_only" : "unavailable",
          reason: entry.detail,
          ...(entry.state === "estimate_only"
            ? {
                verdict:
                  "Stream tcp is in Estimate mode (statsOnly=true); no event rows are indexed.",
              }
            : {}),
        });
        return;
      }
      setStampedResult((prev) => {
        if (!prev || prev.stamp !== stampKey) return prev;
        const nextBannerState: TcpTlsInvestigationResult["bannerState"] =
          entry.state === "estimate_only"
            ? "estimate_only"
            : prev.value.rows.length === 0
              ? "empty"
              : prev.value.bannerState;
        return {
          stamp: prev.stamp,
          value: {
            ...prev.value,
            streamReadiness: entry,
            bannerState: nextBannerState,
            bannerReason: entry.detail,
            ...(entry.state === "estimate_only" && prev.value.rows.length === 0
              ? {
                  verdict:
                    "Stream tcp is in Estimate mode (statsOnly=true); no event rows are indexed.",
                  verdictStatus: "unknown" as ProtocolStatus,
                  coverageStatus: "unknown" as ProtocolStatus,
                  coverageLabel: "Estimate mode",
                }
              : {}),
          },
        };
      });
    } catch (error) {
      if (!controller.signal.aborted && currentStampRef.current === stampKey) {
        setStreamModeNotice({
          state: "unavailable",
          reason:
            error instanceof Error
              ? error.message
              : "Could not inspect Splunk Stream mode.",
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

  const isNetflowOnlyMode = result?.sourceMode === "netflow_only";
  const isProbeOnlyMode = result?.sourceMode === "synthetic_probe";

  const columns: ProtocolTableColumn<TcpTlsPairRow>[] = isNetflowOnlyMode
    ? [
        {
          key: "client",
          header: "Source",
          render: (r) => <CopyableIp value={r.client} label="source" />,
        },
        {
          key: "server",
          header: "Destination",
          render: (r) => <CopyableIp value={r.server} label="destination" />,
        },
        {
          key: "destPorts",
          header: "Dest ports",
          align: "right",
          render: (r) => {
            if (!r.destPorts.length) return "—";
            const shown = r.destPorts.slice(0, 2).join(", ");
            const extra = r.destPorts.length - 2;
            const full = r.destPorts.join(", ");
            return (
              <span className="pl-mono" title={full}>
                {extra > 0 ? `${shown} +${extra}` : shown}
              </span>
            );
          },
        },
        {
          key: "flows",
          header: "Flows",
          align: "right",
          render: (r) => formatCount(r.flowCount),
        },
        {
          key: "bytes",
          header: "Bytes",
          align: "right",
          render: (r) => formatBytes(r.totalBytes),
        },
      ]
    : isProbeOnlyMode
      ? [
          {
            key: "client",
            header: "Probe Host",
            render: (r) => <CopyableIp value={r.client} label="probe host" />,
          },
          {
            key: "server",
            header: "Target",
            render: (r) => <CopyableIp value={r.server} label="target" />,
          },
          {
            key: "destPorts",
            header: "Port",
            align: "right",
            render: (r) =>
              r.destPorts.length ? (
                <span className="pl-mono">{r.destPorts.join(", ")}</span>
              ) : (
                "—"
              ),
          },
          {
            key: "probeLatency",
            header: "Latency",
            align: "right",
            render: (r) =>
              r.probeLatencyMs !== undefined
                ? formatDurationMs(r.probeLatencyMs)
                : "Not covered",
          },
          {
            key: "tls",
            header: "Cert Expiry",
            render: (r) => (
              <StatusChip
                status={r.tlsStatus}
                label={r.tlsPostureLabel}
                title={
                  r.sourceKind === "tls_check"
                    ? "Proactive certificate check via OTel tls_check (Synthetic Probe)"
                    : "TCP reachability probe does not inspect TLS certificates"
                }
              />
            ),
          },
          {
            key: "probeType",
            header: "Type",
            render: () => (
              <span className="pl-neutral-tag">Synthetic Probe</span>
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
            key: "client",
            header: "Client",
            render: (r) =>
              r.isSyntheticProbe ? (
                <span>
                  <CopyableIp value={r.client} label="probe host" />{" "}
                  <span className="pl-neutral-tag">Synthetic Probe</span>
                </span>
              ) : (
                <CopyableIp value={r.client} label="client" />
              ),
          },
          {
            key: "server",
            header: "Server",
            render: (r) => (
              <CopyableIp
                value={r.server}
                label={r.isSyntheticProbe ? "target" : "server"}
              />
            ),
          },
          {
            key: "serverRtt",
            header: "Server RTT p95",
            align: "right",
            render: (r) =>
              r.isSyntheticProbe
                ? "Not covered"
                : r.serverRttP95Ms !== undefined
                  ? formatDurationMs(r.serverRttP95Ms)
                  : "Not covered",
          },
          {
            key: "clientRtt",
            header: "Client RTT p95",
            align: "right",
            render: (r) =>
              r.isSyntheticProbe
                ? r.probeLatencyMs !== undefined
                  ? `${formatDurationMs(r.probeLatencyMs)} (probe)`
                  : "Not covered"
                : r.clientRttP95Ms !== undefined
                  ? formatDurationMs(r.clientRttP95Ms)
                  : "Not covered",
          },
          {
            key: "retransResets",
            header: "Retrans / Resets",
            align: "right",
            render: (r) =>
              r.sourceKind === "netflow_only" || r.isSyntheticProbe
                ? "Not covered"
                : `${(r.retransmitPct ?? 0).toFixed(1)}% / ${r.resets}`,
          },
          {
            key: "tls",
            header: "TLS Posture",
            render: (r) => (
              <StatusChip
                status={r.tlsStatus}
                label={r.tlsPostureLabel}
                title={
                  r.isSyntheticProbe
                    ? r.sourceKind === "tls_check"
                      ? "Proactive certificate check via OTel tls_check (Synthetic Probe)"
                      : "TCP reachability probe does not inspect TLS certificates"
                    : (r.sslError ??
                      r.certIssuer ??
                      (r.hasTlsData
                        ? undefined
                        : "TLS metadata not present in feed"))
                }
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

  // Determine banner, verdict, and coverage without auto-searching on mount.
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
    } else if (
      (result.bannerState === "empty" ||
        result.bannerState === "estimate_only") &&
      hasTcpProfile &&
      client
    ) {
      banner = {
        state: result.bannerState,
        reason: result.bannerReason,
        onAction: () => void handleCheckStreamMode(),
        actionLabel:
          result.bannerState === "estimate_only"
            ? "Re-check Stream mode"
            : "Check Stream mode",
      };
    } else {
      banner = {
        state: result.bannerState,
        reason: result.bannerReason,
      };
    }
  } else if (streamModeNotice) {
    banner = {
      state: streamModeNotice.state,
      reason: streamModeNotice.reason,
      ...(hasTcpProfile && client
        ? {
            onAction: () => void handleCheckStreamMode(),
            actionLabel: "Re-check Stream mode",
          }
        : {}),
    };
  } else if (!result && scopedProfiles.length === 0) {
    banner = {
      state: "unavailable",
      reason: live
        ? `Not covered — no tcp_tls profile configured for scope "${scope || "default"}".`
        : "Not covered — connect to Splunk with a configured tcp_tls profile to investigate.",
    };
  }

  const coverageStatus: ProtocolStatus = result
    ? result.coverageStatus
    : streamModeNotice?.state === "estimate_only"
      ? "unknown"
      : scopedProfiles.length > 0
        ? "unknown"
        : "not_covered";
  const coverageLabel = result
    ? result.coverageLabel
    : streamModeNotice?.state === "estimate_only"
      ? "Estimate mode"
      : scopedProfiles.length > 0
        ? "Not checked"
        : "Not covered";
  const verdict = result
    ? result.verdict
    : streamModeNotice?.verdict
      ? streamModeNotice.verdict
      : scopedProfiles.length > 0
        ? isMetricsOnlyScope
          ? "Click Investigate to run OTel synthetic TCP/TLS probe checks."
          : "Click Investigate to inspect TCP RTT, retransmits, and TLS posture."
        : "No active source profile covers this scope.";
  const verdictStatus: ProtocolStatus = result
    ? result.verdictStatus
    : streamModeNotice?.state === "estimate_only"
      ? "unknown"
      : scopedProfiles.length > 0
        ? "unknown"
        : "not_covered";

  const drawerOpen = Boolean(selectedRow || missingCell);

  const rawEventsLink = selectedRow
    ? safeRawEventsUrl({
        index: selectedRow.indexName,
        sourcetype:
          selectedRow.sourceKind === "netflow_only"
            ? "stream:netflow"
            : "stream:tcp",
        sourceKind: selectedRow.sourceKind,
        client: selectedRow.client,
        server: selectedRow.server,
        destPort: selectedRow.destPorts[0],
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
      title="TCP Health & TLS"
      lensId="tcp_tls"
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
            title="Client × server TCP/TLS health"
            rowHeader="Client"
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
        result?.distribution.length ? (
          <DistributionBar
            title="Server RTT p50 / p95"
            items={result.distribution}
          />
        ) : undefined
      }
      drawerTitle={
        selectedRow
          ? `${selectedRow.client} → ${selectedRow.server}`
          : missingCell
            ? `${missingCell.row} → ${missingCell.col}`
            : undefined
      }
      drawerTitleNode={
        selectedRow ? (
          <span>
            <CopyableIp
              value={selectedRow.client}
              label={selectedRow.isSyntheticProbe ? "probe host" : "client"}
            />{" "}
            →{" "}
            <CopyableIp
              value={selectedRow.server}
              label={selectedRow.isSyntheticProbe ? "target" : "server"}
            />
          </span>
        ) : missingCell ? (
          <span>
            <CopyableIp value={missingCell.row} label="client" /> →{" "}
            <CopyableIp value={missingCell.col} label="server" />
          </span>
        ) : undefined
      }
      drawerOpen={drawerOpen}
      drawerBody={
        selectedRow ? (
          selectedRow.isSyntheticProbe ? (
            <dl className="pl-kv">
              <dt>Status</dt>
              <dd>
                <StatusChip status={selectedRow.status} />{" "}
                <span className="pl-neutral-tag">Synthetic Probe</span>
              </dd>
              <dt>Source</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "tls_check"
                  ? "OTel tls_check (Synthetic Probe)"
                  : "OTel tcp_check (Synthetic Probe)"}
              </dd>
              <dt>Dest ports</dt>
              <dd className="pl-mono">
                {selectedRow.destPorts.length
                  ? selectedRow.destPorts.join(", ")
                  : "—"}
              </dd>
              <dt>Probe status</dt>
              <dd className="pl-mono">
                {selectedRow.probeStatusLabel ?? "Not covered"}
              </dd>
              <dt>Probe latency</dt>
              <dd className="pl-mono">
                {selectedRow.probeLatencyMs !== undefined
                  ? formatDurationMs(selectedRow.probeLatencyMs)
                  : "Not covered"}
              </dd>
              <dt>Proactive cert expiry</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "tls_check" &&
                selectedRow.certDaysRemaining !== undefined
                  ? `${selectedRow.certDaysRemaining}d`
                  : "Not covered"}
              </dd>
              <dt>Passive wire RTT</dt>
              <dd className="pl-mono">Not covered</dd>
              <dt>Retransmits / Resets</dt>
              <dd className="pl-mono">Not covered</dd>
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
          ) : (
            <dl className="pl-kv">
              <dt>Status</dt>
              <dd>
                <StatusChip status={selectedRow.status} />
              </dd>
              <dt>Source</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "netflow_only"
                  ? "stream:netflow (fallback)"
                  : "stream:tcp"}
              </dd>
              <dt>Dest ports</dt>
              <dd className="pl-mono">
                {selectedRow.destPorts.length
                  ? selectedRow.destPorts.join(", ")
                  : "—"}
              </dd>
              <dt>Client RTT (p50 / p95)</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "netflow_only"
                  ? "Not covered"
                  : formatRttPair(
                      selectedRow.clientRttP50Ms,
                      selectedRow.clientRttP95Ms,
                    )}
              </dd>
              <dt>Server RTT (p50 / p95)</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "netflow_only"
                  ? "Not covered"
                  : formatRttPair(
                      selectedRow.serverRttP50Ms,
                      selectedRow.serverRttP95Ms,
                    )}
              </dd>
              <dt>Retransmits / Resets</dt>
              <dd className="pl-mono">
                {selectedRow.sourceKind === "netflow_only"
                  ? "Not covered"
                  : `${selectedRow.retransmits} (${(selectedRow.retransmitPct ?? 0).toFixed(1)}% ${selectedRow.retransmitBasis}) / ${selectedRow.resets} resets`}
              </dd>
              <dt>Bytes / Packets</dt>
              <dd className="pl-mono">
                {formatBytes(selectedRow.totalBytes)} /{" "}
                {formatCount(selectedRow.totalPackets)} pkts
              </dd>
              {selectedRow.sourceKind === "stream_tcp" ? (
                <>
                  <dt>Happy Eyeballs</dt>
                  <dd>
                    {selectedRow.happy_eyeballs ? (
                      <StatusChip status="attention" label="IPv4 fallback" />
                    ) : selectedRow.happyEyeballsStatus === "ok" ? (
                      <StatusChip status="ok" label="IPv6 OK" />
                    ) : (
                      <StatusChip status="not_covered" />
                    )}
                  </dd>
                </>
              ) : null}
              {selectedRow.hasTlsData ? (
                <>
                  <dt>TLS version</dt>
                  <dd className="pl-mono">{selectedRow.tlsVersion ?? "—"}</dd>
                  <dt>Cipher suite</dt>
                  <dd className="pl-mono">{selectedRow.cipher ?? "—"}</dd>
                  <dt>Cert subject</dt>
                  <dd className="pl-mono">{selectedRow.certSubject ?? "—"}</dd>
                  <dt>Cert issuer</dt>
                  <dd className="pl-mono">{selectedRow.certIssuer ?? "—"}</dd>
                  <dt>Days remaining</dt>
                  <dd className="pl-mono">
                    {selectedRow.certDaysRemaining !== undefined
                      ? `${selectedRow.certDaysRemaining}d`
                      : (selectedRow.certNotAfter ?? "—")}
                  </dd>
                  {selectedRow.sni ? (
                    <>
                      <dt>SNI</dt>
                      <dd className="pl-mono">{selectedRow.sni}</dd>
                    </>
                  ) : null}
                  {selectedRow.sslError ? (
                    <>
                      <dt>SSL error</dt>
                      <dd className="pl-mono">{selectedRow.sslError}</dd>
                    </>
                  ) : null}
                </>
              ) : (
                <>
                  <dt>TLS posture</dt>
                  <dd>
                    <StatusChip status="not_covered" />
                  </dd>
                </>
              )}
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
          )
        ) : missingCell ? (
          <dl className="pl-kv">
            <dt>Observation</dt>
            <dd>
              <StatusChip status={missingCell.status} />
            </dd>
            <dt>Detail</dt>
            <dd>
              {missingCell.status === "unknown"
                ? "Result hit the search row cap — this pair may have unseen traffic outside the capped rows."
                : "No TCP, NetFlow, or probe events observed for this pair in the selected UTC window."}
            </dd>
          </dl>
        ) : undefined
      }
      rawEventsLink={rawEventsLink}
      filter={filter}
      filterFields={TCP_TLS_FILTER_FIELDS}
      supportsBidirectional
      filterSuggestions={{
        src: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.client),
        ),
        dst: collectFilterSuggestions(
          (result?.rows ?? []).map((r) => r.server),
        ),
        port: collectFilterSuggestions(
          (result?.rows ?? []).flatMap((r) => r.destPorts),
        ),
      }}
      onApplyFilter={(next: ProtocolFilter | undefined) => {
        const nextKey = serializeFilter(next);
        if (nextKey !== filterKey) {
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
              const singlePort =
                selectedRow.destPorts.length === 1 &&
                selectedRow.destPorts[0] <= 32767
                  ? String(selectedRow.destPorts[0])
                  : undefined;
              const next: ProtocolFilter = selectedRow.isSyntheticProbe
                ? {
                    device: selectedRow.client,
                    dst: selectedRow.server,
                    ...(singlePort ? { port: singlePort } : {}),
                  }
                : {
                    src: selectedRow.client,
                    dst: selectedRow.server,
                    ...(singlePort ? { port: singlePort } : {}),
                    bidirectional: true,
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
      onScopeChange={(nextScope) => {
        pendingAutoInvestigateRef.current = false;
        abortRef.current?.abort();
        abortRef.current = null;
        setBusy(false);
        setMissingCell(undefined);
        setStreamModeNotice(undefined);
        setStampedResult(undefined);
        const nextActive = selectActiveProfiles(
          configuration.profiles,
          "tcp_tls",
          nextScope,
          earliest,
          latest,
        );
        const nextMetricsOnly =
          nextActive.length > 0 &&
          nextActive.every((p) => {
            const kind = resolveTcpTlsProfileKind(p);
            return kind === "tcp_check" || kind === "tls_check";
          });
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

export default TcpTlsLensPage;
