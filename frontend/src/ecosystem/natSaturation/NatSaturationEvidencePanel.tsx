import { useEffect, useRef, useState } from "react";
import type { EvidenceSelection } from "../../data/evidence";
import {
  evidenceConfigClient,
  type EvidenceConfigClient,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
import { CoverageList, ResultHeader, timestamp } from "../EvidenceFrame";
import { NAT_SATURATION_CONTRACTS, NAT_SATURATION_SOURCES } from "./contracts";
import { investigateNatSaturation } from "./normalize";
import type {
  NatSaturationInvestigation,
  NatSaturationObservation,
  NatSaturationSource,
  NatSaturationSourceSummary,
  NatSaturationStatus,
} from "./types";

const STATUS_CHIP: Record<NatSaturationStatus, string> = {
  ok: "OK",
  attention: "Attention",
  not_covered: "Not covered",
  none_observed: "None observed",
  unknown: "Unknown",
};

function formatMetricSummary(record: NatSaturationObservation): string {
  const parts: string[] = [];
  if (record.errorCount !== undefined)
    parts.push(`${record.errorCount} ${record.metricUnit}`);
  if (record.activeCount !== undefined) {
    parts.push(
      record.limitCount !== undefined
        ? `${record.activeCount}/${record.limitCount} Connections`
        : `${record.activeCount} Connections`,
    );
  }
  if (record.peakCount !== undefined)
    parts.push(`peak ${record.peakCount} Connections`);
  if (record.utilizationPct !== undefined)
    parts.push(`${record.utilizationPct} Percent`);
  if (record.cpuPct !== undefined) parts.push(`CPU ${record.cpuPct} Percent`);
  if (record.storageUsed !== undefined)
    parts.push(`Storage ${record.storageUsed} Raw`);
  if (!parts.length) return `${record.metricName} (${record.metricUnit})`;
  return `${record.metricName}: ${parts.join(" · ")}`;
}

export function NatSaturationEvidencePanel({
  selection,
  client,
  configurationClient = evidenceConfigClient,
  initialSource = "all",
  metricsIndex,
}: {
  selection: EvidenceSelection;
  client: SearchClient;
  configurationClient?: EvidenceConfigClient;
  initialSource?: NatSaturationSource | "all";
  metricsIndex?: string;
}) {
  const [selectedSource, setSelectedSource] = useState<
    NatSaturationSource | "all"
  >(initialSource);
  const [investigation, setInvestigation] =
    useState<NatSaturationInvestigation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const generation = useRef(0);
  const active = useRef<AbortController>();
  const resetKey =
    selectedSource +
    ":" +
    (metricsIndex ?? "") +
    ":" +
    JSON.stringify(selection);

  useEffect(() => {
    generation.current++;
    active.current?.abort();
    setInvestigation(undefined);
    setError(undefined);
    setBusy(false);
    return () => {
      active.current?.abort();
    };
  }, [resetKey, client, configurationClient]);

  const run = async () => {
    active.current?.abort();
    const controller = new AbortController();
    active.current = controller;
    const current = ++generation.current;
    setInvestigation(undefined);
    setError(undefined);
    setBusy(true);
    try {
      const sources =
        selectedSource === "all" ? NAT_SATURATION_SOURCES : [selectedSource];
      const next = await investigateNatSaturation(
        client,
        selection,
        controller.signal,
        { sources, configurationClient, metricsIndex },
      );
      if (current === generation.current && !controller.signal.aborted)
        setInvestigation(next);
    } catch {
      if (current === generation.current)
        setError(
          controller.signal.aborted
            ? "Cancelled. Native cleanup may remain pending."
            : "NAT & session saturation evidence unavailable. Refresh the selection or check the source mapping and permissions.",
        );
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };

  return (
    <section
      className="dns-evidence inspector-body ecosystem-evidence"
      aria-label="Optional NAT/CGNAT & session-table saturation evidence"
    >
      <h3>NAT / CGNAT &amp; session-table saturation</h3>
      <div>
        <label htmlFor="nat-saturation-source-select">Sensor </label>
        <select
          id="nat-saturation-source-select"
          value={selectedSource}
          disabled={busy}
          onChange={(event) =>
            setSelectedSource(event.target.value as NatSaturationSource | "all")
          }
        >
          <option value="all">All NAT &amp; session sensors (isolated)</option>
          {NAT_SATURATION_SOURCES.map((source) => (
            <option key={source} value={source}>
              {NAT_SATURATION_CONTRACTS[source].label}
            </option>
          ))}
        </select>{" "}
        <button type="button" onClick={() => void run()} disabled={busy}>
          {investigation
            ? "Refresh NAT saturation evidence"
            : "Inspect NAT saturation evidence"}
        </button>{" "}
        {busy && (
          <button type="button" onClick={() => active.current?.abort()}>
            Cancel search
          </button>
        )}
      </div>
      <p role="status">
        {busy
          ? "Loading optional NAT & session saturation evidence…"
          : (error ??
            (investigation
              ? `Inspected ${investigation.sources.length} isolated NAT/session sensor(s); ${investigation.sources.reduce((sum, item) => sum + item.result.records.length, 0)} visible records.`
              : "NAT & session saturation stays off unless an administrator activates a schema-qualified source. Not live-validated."))}
      </p>
      {investigation && (
        <NatSaturationResultView investigation={investigation} />
      )}
    </section>
  );
}

/** Presentation of isolated NAT/session saturation results; performs no search. */
export function NatSaturationResultView({
  investigation,
}: {
  investigation: NatSaturationInvestigation;
}) {
  return (
    <>
      <p>
        Vendors and sensors are queried and shown separately with no
        cross-device sums or dependency edges. Port exhaustion or session
        saturation proves pressure on that device only; NAT addresses are
        translation context, not identity.
      </p>
      {investigation.sources.map((summary) => (
        <NatSourceSection key={summary.natSource} summary={summary} />
      ))}
      <CoverageList items={investigation.coverage} />
    </>
  );
}

function NatSourceSection({
  summary,
}: {
  summary: NatSaturationSourceSummary;
}) {
  const { result } = summary;
  return (
    <div data-nat-source={summary.natSource}>
      <p>
        <strong>{summary.label}</strong> (TA {summary.splunkbaseId}) ·{" "}
        <span data-status-chip={summary.status}>
          {STATUS_CHIP[summary.status]}
        </span>{" "}
        · Port exhaustion {summary.exhaustionEvents} · Table saturation{" "}
        {summary.saturationAlerts}
        {summary.lowerBound ? " (lower bound; partial result)" : ""}
        {summary.maxUtilizationPct !== undefined
          ? ` · Peak util ${summary.maxUtilizationPct} Percent`
          : ""}
        {summary.maxActiveCount !== undefined
          ? ` · Peak active ${summary.maxActiveCount} Connections`
          : ""}
      </p>
      <ResultHeader
        result={result}
        rejectedHint="Rejected rows can mean an unqualified schema, missing saturation fields, excluded auth/general logs, or an unmapped observer host."
      />
      {result.error && <p role="alert">{result.error}</p>}
      {result.records.length > 0 ? (
        <div className="dns-table-scroll">
          <table>
            <caption>{summary.label} source records</caption>
            <thead>
              <tr>
                <th>Time</th>
                <th>Device / pool</th>
                <th>Signal / metric</th>
                <th>Status</th>
                <th>Observer / context</th>
              </tr>
            </thead>
            <tbody>
              {result.records.map((record, index) => (
                <tr
                  key={
                    (record.eventFingerprint ?? record.authority) + ":" + index
                  }
                >
                  <td>
                    {timestamp(record.eventTime)}
                    <small>{record.sourcetype}</small>
                  </td>
                  <td>
                    {record.device ?? record.authority}
                    {record.poolName && <small>Pool: {record.poolName}</small>}
                    {record.virtualContext && (
                      <small>Context: {record.virtualContext}</small>
                    )}
                  </td>
                  <td>
                    {formatMetricSummary(record)}
                    {record.statistic && (
                      <small>
                        {record.statistic}
                        {record.periodSeconds !== undefined
                          ? ` (${record.periodSeconds}s)`
                          : ""}
                      </small>
                    )}
                    <small>{record.honestMeaning}</small>
                  </td>
                  <td>
                    <span data-status-chip={record.status}>
                      {record.status === "attention"
                        ? "Attention"
                        : record.status === "unknown"
                          ? "Unknown"
                          : "OK"}
                    </span>
                    <small>{record.signalKind}</small>
                  </td>
                  <td>
                    {record.authority} · {record.scope}
                    {record.observerContext.map((item) => (
                      <small key={item.label}>
                        {item.label}: {item.value}
                      </small>
                    ))}
                    {record.matchedAddressFields &&
                      record.matchedAddressFields.length > 0 && (
                        <small>
                          Matched {record.matchedAddressFields.join(", ")}{" "}
                          (context only)
                        </small>
                      )}
                    <small>{record.index}</small>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p>
          {summary.status === "not_covered"
            ? "Not covered: source is unselected, staged, or adm_nat_saturation_schema_qualified=0."
            : summary.status === "none_observed"
              ? "None observed in this window. This does not prove NAT/session headroom."
              : summary.lowerBound
                ? "Partial or incomplete result: older or unparsed NAT saturation records may be hidden by caps, rejections, or oversized rows."
                : "No verified NAT saturation records returned."}
        </p>
      )}
    </div>
  );
}
