import { useEffect, useRef, useState } from "react";
import type { EvidenceSelection } from "../../data/evidence";
import {
  evidenceConfigClient,
  type EvidenceConfigClient,
} from "../../data/evidenceConfig";
import type { SearchClient } from "../../data/searchClient";
import {
  CoverageList,
  ResultHeader,
  socketText,
  timestamp,
} from "../EvidenceFrame";
import { MULTI_VENDOR_CONTRACTS, MULTI_VENDOR_SOURCES } from "./contracts";
import { investigateMultiVendorFlows } from "./normalize";
import type {
  MultiVendorFirewallSource,
  MultiVendorInvestigation,
  MultiVendorSourceSummary,
  MultiVendorStatus,
  MultiVendorTrafficObservation,
} from "./types";

const STATUS_CHIP: Record<MultiVendorStatus, string> = {
  ok: "OK",
  attention: "Attention",
  not_covered: "Not covered",
  none_observed: "None observed",
  unknown: "Unknown",
};

const DECISION_TEXT: Record<
  MultiVendorTrafficObservation["policyDecision"],
  string
> = {
  allow: "Allowed at this enforcer",
  deny: "Denied or dropped at this enforcer",
  not_reported: "No policy decision stated",
};

export function MultiVendorFlowEvidencePanel({
  source = "all",
  selection,
  client,
  configurationClient = evidenceConfigClient,
}: {
  source?: MultiVendorFirewallSource | "all";
  selection: EvidenceSelection;
  client: SearchClient;
  configurationClient?: EvidenceConfigClient;
}) {
  const [selectedSource, setSelectedSource] = useState<
    MultiVendorFirewallSource | "all"
  >(source);
  const [investigation, setInvestigation] =
    useState<MultiVendorInvestigation>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const generation = useRef(0);
  const active = useRef<AbortController>();

  useEffect(() => {
    setSelectedSource(source);
  }, [source]);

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
        selectedSource === "all" ? MULTI_VENDOR_SOURCES : [selectedSource];
      const next = await investigateMultiVendorFlows(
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
            : "Multi-vendor firewall evidence unavailable. Refresh the selection or check the source mapping and permissions.",
        );
    } finally {
      if (current === generation.current) setBusy(false);
    }
  };

  const label =
    selectedSource === "all"
      ? "Multi-vendor firewall & NSX DFW flows"
      : MULTI_VENDOR_CONTRACTS[selectedSource].label;

  return (
    <section
      className="dns-evidence inspector-body ecosystem-evidence"
      aria-label={`Optional ${label} evidence`}
    >
      <h3>{label}</h3>
      <div>
        {source === "all" && (
          <>
            <label htmlFor="multi-vendor-flow-source-select">
              Vendor source{" "}
            </label>
            <select
              id="multi-vendor-flow-source-select"
              value={selectedSource}
              disabled={busy}
              onChange={(event) =>
                setSelectedSource(
                  event.target.value as MultiVendorFirewallSource | "all",
                )
              }
            >
              <option value="all">
                All vendor firewall sources (isolated)
              </option>
              {MULTI_VENDOR_SOURCES.map((entry) => (
                <option key={entry} value={entry}>
                  {MULTI_VENDOR_CONTRACTS[entry].label}
                </option>
              ))}
            </select>{" "}
          </>
        )}
        <button type="button" onClick={() => void run()} disabled={busy}>
          {investigation
            ? "Refresh firewall evidence"
            : "Inspect firewall evidence"}
        </button>{" "}
        {busy && (
          <button type="button" onClick={() => active.current?.abort()}>
            Cancel search
          </button>
        )}
      </div>
      <p role="status">
        {busy
          ? "Loading optional firewall evidence…"
          : (error ??
            (investigation
              ? `Inspected ${investigation.sources.length} isolated vendor source(s); ${investigation.sources.reduce((sum, item) => sum + item.result.records.length, 0)} visible records.`
              : `${label} stays off unless an administrator activates a schema-qualified source. Not live-validated.`))}
      </p>
      {investigation && (
        <MultiVendorFlowResultView investigation={investigation} />
      )}
    </section>
  );
}

/** Presentation of isolated multi-vendor firewall/DFW results; performs no search. */
export function MultiVendorFlowResultView({
  investigation,
}: {
  investigation: MultiVendorInvestigation;
}) {
  return (
    <>
      <p>
        Each vendor is queried and displayed separately with no cross-sensor
        sums or dependency edges. Allow and deny reflect that single enforcer
        only; NAT is same-event translation evidence.
      </p>
      {investigation.sources.map((summary) => (
        <VendorFlowSection key={summary.source} summary={summary} />
      ))}
      <CoverageList items={investigation.coverage} />
    </>
  );
}

function VendorFlowSection({ summary }: { summary: MultiVendorSourceSummary }) {
  const { result, decisions } = summary;
  return (
    <div data-vendor-source={summary.source}>
      <p>
        <strong>{summary.label}</strong> (TA {summary.splunkbaseId}) ·{" "}
        <span data-status-chip={summary.status}>
          {STATUS_CHIP[summary.status]}
        </span>{" "}
        · Allowed {decisions.allow} · Denied {decisions.deny} · Not reported{" "}
        {decisions.notReported}
        {decisions.lowerBound ? " (lower bound)" : ""}
      </p>
      <ResultHeader
        result={result}
        rejectedHint="Rejected rows can mean missing CIM/TA extraction, an unsupported action, a time mismatch, or an unmapped observer host."
      />
      {result.error && <p role="alert">{result.error}</p>}
      {result.records.length > 0 ? (
        <div className="dns-table-scroll">
          <table>
            <caption>{summary.label} source records</caption>
            <thead>
              <tr>
                <th>Session / interval</th>
                <th>Reported tuple</th>
                <th>NAT translation (same event)</th>
                <th>Action / decision</th>
                <th>Session counters</th>
                <th>Observer / limits</th>
              </tr>
            </thead>
            <tbody>
              {result.records.map((record, index) => (
                <tr
                  key={
                    record.authority +
                    ":" +
                    record.eventFingerprint +
                    ":" +
                    index
                  }
                >
                  <td>
                    {record.protocol.toUpperCase()}
                    <small>
                      {timestamp(record.interval.start)} –{" "}
                      {timestamp(record.interval.end)}
                    </small>
                    <small>
                      {record.intervalBasis === "log_time_minus_duration"
                        ? "Log time minus reported duration"
                        : "Log time only"}
                    </small>
                  </td>
                  <td>
                    {socketText(record.original.source)} →{" "}
                    {socketText(record.original.destination)}
                    <small>
                      Matched{" "}
                      {record.matchedAddressFields
                        .map((field) => field.replace("_", " "))
                        .join(", ")}
                    </small>
                  </td>
                  <td>
                    {record.translated ? (
                      <>
                        {record.translated.source && (
                          <span>
                            Source → {socketText(record.translated.source)}
                            <br />
                          </span>
                        )}
                        {record.translated.destination && (
                          <span>
                            Destination →{" "}
                            {socketText(record.translated.destination)}
                            <br />
                          </span>
                        )}
                        <small>
                          Translation evidence, not endpoint identity or a
                          separate hop.
                        </small>
                      </>
                    ) : (
                      "No translation reported"
                    )}
                  </td>
                  <td>
                    {record.vendorAction} ·{" "}
                    {DECISION_TEXT[record.policyDecision]}
                    <small>{record.actionMeaning}</small>
                    {record.rule && <small>Rule {record.rule}</small>}
                  </td>
                  <td>
                    {record.counters.bytes ??
                      (record.counters.bytesSent !== undefined ||
                      record.counters.bytesReceived !== undefined
                        ? `${record.counters.bytesSent ?? "—"} sent / ${record.counters.bytesReceived ?? "—"} received`
                        : "—")}{" "}
                    bytes
                    <small>
                      {record.counters.packets ??
                        `${record.counters.packetsSent ?? "—"} / ${record.counters.packetsReceived ?? "—"}`}{" "}
                      packets (this record only)
                    </small>
                  </td>
                  <td>
                    {record.authority} · {record.scope}
                    <small>{record.device.name ?? "device not reported"}</small>
                    <small>
                      {record.sourcetype} · {record.index}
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
            ? "Not covered: source is unselected, staged, or its schema qualification flag is 0."
            : summary.status === "none_observed"
              ? "None observed in this window. This does not prove traffic was absent or allowed."
              : "No verified records returned."}
        </p>
      )}
    </div>
  );
}
