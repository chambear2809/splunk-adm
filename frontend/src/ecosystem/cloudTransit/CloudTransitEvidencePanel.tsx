import { useEffect, useId, useRef, useState } from "react";
import type { EvidenceSelection } from "../../data/evidence";
import {
  evidenceConfigClient,
  type EvidenceConfigClient,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
import { CoverageList, ResultHeader, timestamp } from "../EvidenceFrame";
import { CLOUD_TRANSIT_CONTRACTS, CLOUD_TRANSIT_SOURCES } from "./contracts";
import { investigateCloudTransit } from "./normalize";
import type {
  CloudTransitInvestigation,
  CloudTransitProvider,
  CloudTransitSource,
  CloudTransitSourceSummary,
  CloudTransitStatus,
} from "./types";

const STATUS_CHIP: Record<CloudTransitStatus, string> = {
  ok: "OK",
  attention: "Attention",
  not_covered: "Not covered",
  none_observed: "None observed",
  unknown: "Unknown",
};

const PROVIDER_LABEL: Record<CloudTransitProvider, string> = {
  aws: "AWS",
  azure: "Azure",
  gcp: "GCP",
};

export function CloudTransitEvidencePanel({
  selection,
  client,
  configurationClient = evidenceConfigClient,
  initialSource = "all",
}: {
  selection: EvidenceSelection;
  client: SearchClient;
  configurationClient?: EvidenceConfigClient;
  initialSource?: CloudTransitSource | "all";
}) {
  const sourceSelectId = useId();
  const [selectedSource, setSelectedSource] = useState<
    CloudTransitSource | "all"
  >(initialSource);
  const [investigation, setInvestigation] =
    useState<CloudTransitInvestigation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const generation = useRef(0);
  const active = useRef<AbortController>();
  const resetKey = selectedSource + ":" + JSON.stringify(selection);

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
        selectedSource === "all" ? CLOUD_TRANSIT_SOURCES : [selectedSource];
      const next = await investigateCloudTransit(
        client,
        selection,
        controller.signal,
        { sources, configurationClient },
      );
      if (current === generation.current && !controller.signal.aborted)
        setInvestigation(next);
    } catch {
      if (current === generation.current)
        setError(
          controller.signal.aborted
            ? "Cancelled. Native cleanup may remain pending."
            : "Hybrid cloud transit evidence unavailable. Refresh the selection or check the source mapping and permissions.",
        );
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };

  return (
    <section
      className="dns-evidence inspector-body ecosystem-evidence"
      aria-label="Optional Hybrid cloud transit evidence"
    >
      <h3>
        Hybrid cloud transit (DX / TGW / NATGW / ExpressRoute / VWAN / GCP)
      </h3>
      <div>
        <label htmlFor={sourceSelectId}>Transit sensor </label>
        <select
          id={sourceSelectId}
          value={selectedSource}
          disabled={busy}
          onChange={(event) =>
            setSelectedSource(event.target.value as CloudTransitSource | "all")
          }
        >
          <option value="all">All cloud transit sensors (isolated)</option>
          {CLOUD_TRANSIT_SOURCES.map((source) => (
            <option key={source} value={source}>
              {CLOUD_TRANSIT_CONTRACTS[source].label}
            </option>
          ))}
        </select>{" "}
        <button type="button" onClick={() => void run()} disabled={busy}>
          {investigation
            ? "Refresh cloud transit evidence"
            : "Inspect cloud transit evidence"}
        </button>{" "}
        {busy && (
          <button type="button" onClick={() => active.current?.abort()}>
            Cancel search
          </button>
        )}
      </div>
      <p role="status">
        {busy
          ? "Loading optional cloud transit evidence…"
          : (error ??
            (investigation
              ? `Inspected ${investigation.sources.length} isolated transit sensor(s); ${investigation.sources.reduce((sum, item) => sum + item.result.records.length, 0)} visible records.`
              : "Hybrid cloud transit stays off unless an administrator activates a schema-qualified source. Not live-validated."))}
      </p>
      {investigation && (
        <CloudTransitResultView investigation={investigation} />
      )}
    </section>
  );
}

/** Presentation of one isolated cloud transit result; performs no search. */
export function CloudTransitResultView({
  investigation,
}: {
  investigation: CloudTransitInvestigation;
}) {
  const providers = (["aws", "azure", "gcp"] as const).filter((provider) =>
    investigation.sources.some((item) => item.provider === provider),
  );

  return (
    <>
      <p>
        Providers and transit sensors are shown separately and never summed. BGP
        up does not prove packet delivery; blackhole drops are this
        sensor&apos;s verdict only; NAT Gateway port allocation is exhaustion
        evidence, not identity.
      </p>
      {providers.map((provider) => {
        const providerSources = investigation.sources.filter(
          (item) => item.provider === provider,
        );
        return (
          <div key={provider} data-provider-section={provider}>
            <h4>{PROVIDER_LABEL[provider]} transit sensors (isolated)</h4>
            {providerSources.map((summary) => (
              <TransitSourceSection
                key={summary.transitSource}
                summary={summary}
              />
            ))}
          </div>
        );
      })}
      <CoverageList items={investigation.coverage} />
    </>
  );
}

function TransitSourceSection({
  summary,
}: {
  summary: CloudTransitSourceSummary;
}) {
  const { result } = summary;
  return (
    <div data-transit-source={summary.transitSource}>
      <p>
        <strong>{summary.label}</strong> ·{" "}
        <span data-status-chip={summary.status}>
          {STATUS_CHIP[summary.status]}
        </span>{" "}
        · BGP up {summary.bgpUpCount} / down {summary.bgpDownCount} ·
        Blackhole/drop alerts {summary.blackholeDropEvents} · Port exhaustion
        alerts {summary.portExhaustionEvents}
        {summary.lowerBound ? " (lower bound; partial result)" : ""}
      </p>
      <ResultHeader
        result={result}
        rejectedHint="Rejected rows can mean an unqualified schema, missing CloudWatch/Monitor fields, time mismatch, or an unmapped observer host."
      />
      {result.error && <p role="alert">{result.error}</p>}
      {result.records.length > 0 ? (
        <div className="dns-table-scroll">
          <table>
            <caption>{summary.label} source records</caption>
            <thead>
              <tr>
                <th>Time</th>
                <th>Resource</th>
                <th>Signal / metric</th>
                <th>Status</th>
                <th>Observer / context</th>
              </tr>
            </thead>
            <tbody>
              {result.records.map((record, index) => (
                <tr key={record.eventFingerprint + ":" + index}>
                  <td>
                    {timestamp(record.eventTime)}
                    <small>{record.sourcetype}</small>
                  </td>
                  <td>
                    {record.resource.id}
                    {record.resource.subResourceId && (
                      <small>{record.resource.subResourceId}</small>
                    )}
                    <small>{record.namespace}</small>
                  </td>
                  <td>
                    {record.metricName}: {record.metricValue}{" "}
                    {record.metricUnit}
                    {record.utilizationPct !== undefined &&
                    record.allocatedPorts !== undefined
                      ? ` (${record.utilizationPct}% of ${record.allocatedPorts} allocated)`
                      : ""}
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
                    {record.bgpState && <small>BGP {record.bgpState}</small>}
                  </td>
                  <td>
                    {record.authority} · {record.scope}
                    {record.observerContext.map((item) => (
                      <small key={item.label}>
                        {item.label}: {item.value}
                      </small>
                    ))}
                    <small>
                      {record.index} · {record.recordShape}
                    </small>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p>
          {summary.status === "not_covered"
            ? "Not covered: source is unselected, staged, or adm_cloud_transit_schema_qualified=0."
            : summary.status === "none_observed"
              ? "None observed in this window. This does not prove traffic or peering health."
              : summary.lowerBound
                ? "Partial or incomplete result: transit issues may be hidden by caps, rejections, or oversized rows."
                : "No verified transit records returned."}
        </p>
      )}
    </div>
  );
}
