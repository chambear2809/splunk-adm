import { pageURL } from "./app/urlState";
import { useEffect, useRef, useState, type ReactNode } from "react";
import ToolkitTable from "./SimpleTable";
import { RefreshCw, X } from "lucide-react";
import {
  evaluatedAt,
  loadHealth,
  jobAssessment,
  sourceStatus,
  sourceAssessment,
  type HealthReport,
} from "./health";
import type { SearchClient } from "./data/searchClient";
import { formatUtc } from "./time";
import { useHealthStatus } from "./data/healthStatus";
import {
  checkStreamEstimateMode,
  type StreamReadinessEntry,
} from "./protocols/shared/streamReadiness";
import "./admin/healthOverview.css";

const PROTOCOL_STREAM_IDS = [
  "tcp",
  "dns",
  "dhcp",
  "arp",
  "icmp",
  "http",
  "smb",
  "nfs",
  "ldap",
  "radius",
  "sip",
  "rtp",
  "rtcp",
  "mysql",
  "postgres",
  "tds",
  "tns",
  "snmp",
  "ftp",
] as const;
const time = (value?: number) =>
  value
    ? `${formatUtc(new Date(value * 1000).toISOString())} UTC`
    : "Not observed";

type PillTone = "ok" | "warn" | "error" | "neutral";

function StatusPill({ tone, label }: { tone: PillTone; label: string }) {
  return <span className={`health-pill is-${tone}`}>{label}</span>;
}

function assessmentTone(
  state: "healthy" | "unknown" | "attention" | "not_required",
  reason?: "contract_conflict",
): PillTone {
  if (reason === "contract_conflict") return "error";
  if (state === "healthy") return "ok";
  if (state === "attention") return "warn";
  return "neutral";
}

function optionalStatusTone(status: string): PillTone {
  if (status === "configured") return "ok";
  if (status === "not_configured") return "warn";
  return "neutral";
}

function qualityTreatmentTone(status: string): PillTone {
  if (status === "Excluded" || status.startsWith("Disposition:")) return "warn";
  if (status === "Accepted with warning") return "warn";
  return "neutral";
}

function formatReceiptWindow(seconds: number): string {
  return seconds % 3600 === 0 ? `${seconds / 3600} h` : `${seconds} s`;
}

function HealthKpiStrip({
  report,
  at,
  otherSources,
  jobs,
  issues,
}: {
  report: HealthReport;
  at: number;
  otherSources: number;
  jobs: HealthReport["jobs"];
  issues: HealthReport["jobs"];
}) {
  const incomplete = report.warnings.length > 0;
  const activeSources = report.sources.filter(
    (s) => s.expectation === "active",
  );
  const healthySources = activeSources.filter(
    (s) => sourceAssessment(s, at).state === "healthy",
  );
  const attentionSources = activeSources.filter((s) => {
    const { state } = sourceAssessment(s, at);
    return state === "attention" || state === "unknown";
  });
  const qualityUnavailable =
    report.qualityRequired !== false &&
    (report.quality.evaluated === undefined || report.quality.incomplete);
  const qualityIssueCount = report.quality.issues.length;
  const healthyJobs = jobs.filter(
    (j) => jobAssessment(j, at).state === "healthy",
  );
  const hasJobConflict = issues.some(
    (j) => jobAssessment(j, at).reason === "contract_conflict",
  );
  const contractUnverified =
    report.deployment?.state === "configured" &&
    !report.deployment.activeContract;

  const qualityReviewCount =
    report.qualityRequired === false
      ? 0
      : qualityUnavailable
        ? 1
        : qualityIssueCount;
  const reviewCount =
    attentionSources.length + issues.length + qualityReviewCount;

  const overall: { tone: PillTone; value: string; sub: string } = incomplete
    ? {
        tone: "warn",
        value: "Incomplete",
        sub: `${report.warnings.length} ${report.warnings.length === 1 ? "warning" : "warnings"} reported`,
      }
    : hasJobConflict
      ? {
          tone: "error",
          value: "Needs review",
          sub: "Active data contract conflict detected",
        }
      : contractUnverified || reviewCount > 0
        ? {
            tone: "warn",
            value: "Needs review",
            sub: contractUnverified
              ? "Active data contract unverified"
              : `${reviewCount} ${reviewCount === 1 ? "item needs" : "items need"} review`,
          }
        : report.deployment?.state !== "configured"
          ? {
              tone: "neutral",
              value: "Needs review",
              sub: "Deployment expectations unknown",
            }
          : activeSources.length === 0
            ? {
                tone: "neutral",
                value: "No active sources",
                sub: "Select active sources in Setup",
              }
            : {
                tone: "ok",
                value: "Healthy",
                sub: "All active checks passing",
              };

  const sourcesKpi: { tone: PillTone; value: string; sub: string } =
    activeSources.length === 0
      ? {
          tone: "neutral",
          value: "None active",
          sub:
            otherSources > 0
              ? `${otherSources} staged or unselected`
              : "Configure sources in Setup",
        }
      : attentionSources.length === 0
        ? {
            tone: "ok",
            value: `${healthySources.length} / ${activeSources.length} healthy`,
            sub:
              otherSources > 0
                ? `${otherSources} staged or unselected`
                : "All active sources reporting",
          }
        : {
            tone: "warn",
            value: `${healthySources.length} / ${activeSources.length} healthy`,
            sub: `${attentionSources.length} ${attentionSources.length === 1 ? "needs" : "need"} attention`,
          };

  const qualityKpi: { tone: PillTone; value: string; sub: string } =
    report.qualityRequired === false
      ? {
          tone: "neutral",
          value: "Not required",
          sub: "No active flow quality checks",
        }
      : qualityUnavailable
        ? {
            tone: "warn",
            value: "Unavailable",
            sub: "Candidate quality check incomplete",
          }
        : qualityIssueCount > 0
          ? {
              tone: "warn",
              value: `${qualityIssueCount} ${qualityIssueCount === 1 ? "issue" : "issues"}`,
              sub: `${report.quality.evaluated!.toLocaleString()} evaluated · ${report.quality.excluded ?? "unknown"} excluded`,
            }
          : {
              tone: "ok",
              value: "Clean",
              sub:
                report.quality.evaluated === 0
                  ? "No candidate records in window"
                  : `${report.quality.evaluated!.toLocaleString()} evaluated · 0 issues`,
            };

  const jobsKpi: { tone: PillTone; value: string; sub: string } =
    jobs.length === 0
      ? {
          tone: "neutral",
          value: "None required",
          sub: `${report.jobs.length} total searches tracked`,
        }
      : issues.length === 0
        ? {
            tone: "ok",
            value: `${healthyJobs.length} / ${jobs.length} healthy`,
            sub: "All required searches on schedule",
          }
        : {
            tone: hasJobConflict ? "error" : "warn",
            value: `${healthyJobs.length} / ${jobs.length} healthy`,
            sub: `${issues.length} ${issues.length === 1 ? "needs" : "need"} review`,
          };

  const cards = [
    { key: "overall", label: "Overall", ...overall },
    { key: "sources", label: "Active sources", ...sourcesKpi },
    { key: "quality", label: "Data quality", ...qualityKpi },
    { key: "jobs", label: "Scheduled searches", ...jobsKpi },
  ];

  return (
    <div className="health-kpi-strip" aria-label="Health summary">
      {cards.map((card) => (
        <div key={card.key} className={`health-kpi-card is-${card.tone}`}>
          <span className="health-kpi-label">{card.label}</span>
          <strong className="health-kpi-value">{card.value}</strong>
          <span className="health-kpi-sub">{card.sub}</span>
        </div>
      ))}
    </div>
  );
}

type HealthTableProps = {
  headers: string[];
  rows: { key: string; cells: ReactNode[] }[];
  numericColumns?: number[];
};
function HealthTable({ headers, rows, numericColumns = [] }: HealthTableProps) {
  return (
    <div className="health-table" style={{ overflowX: "auto" }}>
      <ToolkitTable>
        <ToolkitTable.Head>
          {headers.map((header, index) => (
            <ToolkitTable.HeadCell
              key={header}
              scope="col"
              style={{
                minWidth: 140,
                textAlign: numericColumns.includes(index) ? "right" : undefined,
              }}
            >
              {header}
            </ToolkitTable.HeadCell>
          ))}
        </ToolkitTable.Head>
        <ToolkitTable.Body>
          {rows.map((row) => (
            <ToolkitTable.Row key={row.key}>
              {row.cells.map((cell, index) => (
                <ToolkitTable.Cell
                  key={`${row.key}-${index}`}
                  style={{
                    whiteSpace:
                      typeof cell === "string" ? "pre-line" : undefined,
                    textAlign: numericColumns.includes(index)
                      ? "right"
                      : undefined,
                  }}
                >
                  {cell}
                </ToolkitTable.Cell>
              ))}
            </ToolkitTable.Row>
          ))}
        </ToolkitTable.Body>
      </ToolkitTable>
    </div>
  );
}
export function HealthResults({
  report,
  client,
}: {
  report: HealthReport;
  client?: SearchClient;
}) {
  const [streamReadiness, setStreamReadiness] = useState<
    StreamReadinessEntry[] | undefined
  >();
  const [streamBusy, setStreamBusy] = useState(false);
  const streamAbort = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      streamAbort.current?.abort();
    };
  }, []);

  const checkStreamModes = async () => {
    if (!client || streamBusy) return;
    streamAbort.current?.abort();
    const controller = new AbortController();
    streamAbort.current = controller;
    setStreamBusy(true);
    try {
      const results = await checkStreamEstimateMode(
        client,
        PROTOCOL_STREAM_IDS,
        controller.signal,
      );
      if (!controller.signal.aborted) setStreamReadiness(results);
    } catch {
      /* Abort on unmount is expected. */
    } finally {
      if (streamAbort.current === controller) {
        streamAbort.current = null;
        setStreamBusy(false);
      }
    }
  };
  const [showInactive, setShowInactive] = useState(false);
  const at = evaluatedAt(report);
  const otherSources = report.sources.filter(
    (s) => s.expectation === "not_selected" || s.expectation === "staged",
  ).length;
  const jobs = report.jobs.filter(
    (j) => jobAssessment(j, at).state !== "not_required",
  );
  const issues = jobs.filter((j) => jobAssessment(j, at).state !== "healthy");
  const visibleSources = report.sources
    .filter(
      (s) =>
        showInactive ||
        (s.expectation !== "not_selected" && s.expectation !== "staged"),
    )
    .sort(
      (a, b) =>
        Number(b.expectation === "active") - Number(a.expectation === "active"),
    );
  return (
    <>
      <p className="muted small health-check-meta">
        {report.asOf !== undefined
          ? "As of " + time(report.asOf) + " · Current job settings"
          : "Checked " +
            time(report.checkedAt) +
            " · Refreshes every 5 minutes while visible"}{" "}
        · Quality 24h · Receipt and runs 7d
      </p>
      <HealthKpiStrip
        report={report}
        at={at}
        otherSources={otherSources}
        jobs={jobs}
        issues={issues}
      />
      <HealthAttentionSummary report={report} jobIssues={issues.length} />
      {report.deployment?.state !== "configured" && (
        <p role="status" className="health-notice">
          Deployment expectations are unknown. An administrator can select
          active and staged sources in Setup.
        </p>
      )}
      {report.deployment?.error && (
        <p role="alert">{report.deployment.error}</p>
      )}
      {report.deployment?.state === "configured" &&
        !report.deployment.activeContract && (
          <p role="status" className="health-notice">
            The active data contract could not be verified. Health remains
            unknown.
          </p>
        )}
      <section className="health-card" aria-labelledby="health-sources-title">
        <div className="health-sources-title">
          <h3 id="health-sources-title">Data sources</h3>
          {otherSources > 0 && (
            <label className="health-toggle">
              <input
                type="checkbox"
                checked={showInactive}
                onChange={(e) => setShowInactive(e.target.checked)}
              />{" "}
              Show staged and unselected ({otherSources})
            </label>
          )}
        </div>
        <p className="muted small">
          Missing events may reflect quiet sources or limited index access.
          Verify collection before assuming an outage.
        </p>
        <HealthTable
          headers={[
            "Source",
            "Observation",
            "Latest event / received",
            "Events / max delay",
            "Scope and identity",
          ]}
          rows={visibleSources.map((s) => {
            const assess = sourceAssessment(s, at);
            return {
              key: s.name,
              cells: [
                s.name,
                <div className="health-cell-stack" key={`${s.name}-obs`}>
                  <StatusPill
                    tone={assessmentTone(assess.state, assess.reason)}
                    label={assess.label}
                  />
                  {s.staleAfterSeconds !== undefined && (
                    <span className="health-cell-meta">
                      Freshness {s.staleAfterSeconds}s
                    </span>
                  )}
                  {s.probeLookbackSeconds !== undefined && (
                    <span className="health-cell-meta">
                      Receipt window ·{" "}
                      {formatReceiptWindow(s.probeLookbackSeconds)}
                    </span>
                  )}
                </div>,
                <div className="health-kv-list" key={`${s.name}-time`}>
                  <div className="health-kv">
                    <span className="health-kv-label">Event</span>
                    <span
                      className={
                        s.latestEvent ? "health-kv-value" : "health-kv-muted"
                      }
                    >
                      {time(s.latestEvent)}
                    </span>
                  </div>
                  <div className="health-kv">
                    <span className="health-kv-label">Indexed</span>
                    <span
                      className={
                        s.latestIndexed ? "health-kv-value" : "health-kv-muted"
                      }
                    >
                      {time(s.latestIndexed)}
                    </span>
                  </div>
                </div>,
                s.records === undefined && s.maxIngestLag === undefined ? (
                  <span className="health-kv-muted" key={`${s.name}-metrics`}>
                    Unknown / Unknown
                  </span>
                ) : (
                  <div className="health-cell-stack" key={`${s.name}-metrics`}>
                    <span
                      className={
                        s.records === undefined
                          ? "health-kv-muted"
                          : "health-metric-value"
                      }
                    >
                      {s.records === undefined
                        ? "Unknown"
                        : `${s.records.toLocaleString()} ${s.records === 1 ? "event" : "events"}`}
                    </span>
                    <span className="health-cell-meta">
                      {s.maxIngestLag === undefined
                        ? "Max delay: Unknown"
                        : `${Math.round(s.maxIngestLag)}s max delay`}
                    </span>
                  </div>
                ),
                [
                  s.unmapped === undefined
                    ? undefined
                    : `${s.unmapped} unmapped`,
                  s.unresolved === undefined
                    ? undefined
                    : `${s.unresolved} unresolved`,
                  s.warning,
                ]
                  .filter(Boolean)
                  .join(" · ") || "—",
              ],
            };
          })}
        />
        {report.optionalEvidence.length > 0 && (
          <details className="admin-resources">
            <summary>
              Optional evidence and Stream diagnostics (
              {report.optionalEvidence.length})
            </summary>
            <section aria-labelledby="optional-source-health">
              <h4 id="optional-source-health">Optional evidence sources</h4>
              <p className="muted small">
                This view checks source selection and index configuration. It
                does not run source searches or treat a quiet optional feed as a
                core readiness failure.
              </p>
              <p>
                <a href={pageURL("endpoints")}>
                  Open endpoint investigations to inspect scoped evidence
                </a>
              </p>
              <HealthTable
                headers={["Source", "Status", "Receipt", "Diagnostic"]}
                rows={report.optionalEvidence.map((item) => {
                  const statusLabel =
                    item.status === "configured"
                      ? "Selected; runtime diagnostics not run"
                      : item.status === "not_configured"
                        ? "Selected; index selector not configured"
                        : item.status === "unavailable"
                          ? "Selected; index configuration unavailable"
                          : item.status === "staged"
                            ? "Staged; not expected to collect"
                            : item.status === "not_selected"
                              ? "Not selected"
                              : "Configuration unknown";
                  return {
                    key: item.id,
                    cells: [
                      item.name,
                      <StatusPill
                        key={`${item.id}-status`}
                        tone={optionalStatusTone(item.status)}
                        label={statusLabel}
                      />,
                      "Not checked; requires an explicit scoped investigation",
                      `${item.diagnostic} Receipt health stays unknown until a scoped diagnostic is requested.`,
                    ],
                  };
                })}
              />
              {client ? (
                <div className="health-stream-actions">
                  <button
                    type="button"
                    className="atlas-btn-secondary"
                    disabled={streamBusy}
                    onClick={() => void checkStreamModes()}
                  >
                    {streamBusy
                      ? "Checking Stream modes…"
                      : "Check Stream Estimate mode"}
                  </button>
                  {streamReadiness ? (
                    <HealthTable
                      headers={["Stream", "Mode", "Detail"]}
                      rows={streamReadiness.map((entry) => ({
                        key: entry.streamId,
                        cells: [
                          `stream:${entry.streamId}`,
                          <StatusPill
                            key={`${entry.streamId}-mode`}
                            tone={
                              entry.state === "enabled"
                                ? "ok"
                                : entry.state === "estimate_only"
                                  ? "warn"
                                  : "neutral"
                            }
                            label={
                              entry.state === "enabled"
                                ? "Enabled"
                                : entry.state === "estimate_only"
                                  ? "Estimate mode (statsOnly=true)"
                                  : "Unknown"
                            }
                          />,
                          entry.detail,
                        ],
                      }))}
                    />
                  ) : null}
                </div>
              ) : null}
            </section>
          </details>
        )}
        <details className="admin-resources">
          <summary>How to interpret receipt and delay</summary>
          <p className="muted small">
            Delay is the largest nonnegative difference between event time and
            index time in this window. It includes exporter delay and clock
            differences.
          </p>
          <p className="muted small">
            Source receipt does not verify API permissions, collector process
            health, or ingestion checkpoints. Those checks remain unknown until
            an operator verifies them.
          </p>
        </details>
      </section>
      <section className="health-card" aria-labelledby="health-quality-title">
        <h3 id="health-quality-title">Data quality</h3>
        <p className="muted small">
          {report.qualityRequired === false
            ? "No active source requires candidate quality checks."
            : report.quality.evaluated === undefined ||
                report.quality.incomplete
              ? "Quality information is unavailable."
              : report.quality.evaluated === 0
                ? "No candidate records are visible in this check."
                : `${report.quality.evaluated} candidate records evaluated; ${report.quality.excluded ?? "unknown"} excluded.`}{" "}
          This checks visible source candidates received in 24 hours, after
          source-specific eligibility filters. Missing index access can hide
          data.
        </p>
        {report.quality.issues.length > 0 && (
          <HealthTable
            headers={["Source", "Reason", "Treatment", "Records"]}
            numericColumns={[3]}
            rows={report.quality.issues.map((q, i) => ({
              key: `${q.source}-${q.reason}-${i}`,
              cells: [
                q.source,
                q.reason,
                <StatusPill
                  key={`${q.source}-${i}-treatment`}
                  tone={qualityTreatmentTone(q.status)}
                  label={q.status}
                />,
                q.records.toLocaleString(),
              ],
            }))}
          />
        )}
        {report.quality.issues.length > 0 && (
          <p className="muted small">
            Reasons may overlap. Missing measurements do not prove zero traffic.
          </p>
        )}
      </section>
      <section className="health-card" aria-labelledby="job-checks">
        <div className="health-sources-title">
          <h3 id="job-checks">Scheduled searches</h3>
          <a href={pageURL("setup") + "#schedules"}>
            Review schedules in Setup
          </a>
        </div>
        <p className="muted small">
          {issues.length
            ? issues.length +
              " of " +
              jobs.length +
              " required searches need review."
            : jobs.length
              ? "No issues reported for required searches."
              : "No required searches identified."}{" "}
          Missing run history can indicate restricted scheduler access.
        </p>
        {issues.length > 0 && (
          <div className="health-job-issues">
            {issues.map((job) => {
              const assess = jobAssessment(job, at);
              return (
                <div key={job.name} className="health-job-issue-row">
                  <strong className="health-job-issue-name">
                    {job.name.replace(/^ADM - /, "")}
                  </strong>
                  <StatusPill
                    tone={assessmentTone(assess.state, assess.reason)}
                    label={assess.label}
                  />
                </div>
              );
            })}
          </div>
        )}
        <details className="admin-resources">
          <summary>Run history and job status ({report.jobs.length})</summary>
          <HealthTable
            headers={[
              "Search",
              "Observation",
              "Last run / success",
              "Failures / skips",
            ]}
            rows={[
              ...issues,
              ...report.jobs.filter((j) => !issues.includes(j)),
            ].map((j) => {
              const assess = jobAssessment(j, at);
              return {
                key: j.name,
                cells: [
                  j.name.replace(/^ADM - /, ""),
                  <StatusPill
                    key={`${j.name}-obs`}
                    tone={assessmentTone(assess.state, assess.reason)}
                    label={assess.label}
                  />,
                  <div className="health-kv-list" key={`${j.name}-run`}>
                    <div className="health-kv">
                      <span className="health-kv-label">Run</span>
                      <span
                        className={
                          j.lastRun ? "health-kv-value" : "health-kv-muted"
                        }
                      >
                        {time(j.lastRun)}
                      </span>
                    </div>
                    <div className="health-kv">
                      <span className="health-kv-label">Success</span>
                      <span
                        className={
                          j.lastSuccess ? "health-kv-value" : "health-kv-muted"
                        }
                      >
                        {time(j.lastSuccess)}
                      </span>
                    </div>
                  </div>,
                  j.failures === undefined && j.skips === undefined ? (
                    <span className="health-kv-muted" key={`${j.name}-counts`}>
                      Unknown / Unknown
                    </span>
                  ) : (
                    <div className="health-cell-stack" key={`${j.name}-counts`}>
                      <span
                        className={
                          j.failures
                            ? "health-metric-warn"
                            : "health-metric-value"
                        }
                      >
                        {j.failures === undefined
                          ? "Failures: Unknown"
                          : `${j.failures} ${j.failures === 1 ? "failure" : "failures"}`}
                      </span>
                      <span className="health-cell-meta">
                        {j.skips === undefined
                          ? "Skips: Unknown"
                          : `${j.skips} ${j.skips === 1 ? "skip" : "skips"}`}
                      </span>
                    </div>
                  ),
                ],
              };
            })}
          />
        </details>
      </section>
    </>
  );
}

function HealthAttentionSummary({
  report,
  jobIssues,
}: {
  report: HealthReport;
  jobIssues: number;
}) {
  const attention = report.sources.filter((source) => {
    if (source.expectation !== "active") return false;
    const { state } = sourceAssessment(source, evaluatedAt(report));
    return state === "attention" || state === "unknown";
  });
  const incomplete = report.warnings.length > 0;
  if (!incomplete && !attention.length && !jobIssues) return null;
  return (
    <section
      className="health-attention-summary"
      aria-labelledby="health-attention-title"
    >
      <h3 id="health-attention-title">
        {incomplete ? "Health check is incomplete" : "Needs review"}
      </h3>
      {incomplete && (
        <div role="alert">
          {report.warnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </div>
      )}
      {attention.length > 0 && (
        <p>
          <strong>
            {attention.length} source
            {attention.length === 1 ? " needs" : "s need"} attention
          </strong>{" "}
          ·{" "}
          {attention
            .slice(0, 5)
            .map(
              (source) =>
                source.name +
                " (" +
                sourceStatus(source, evaluatedAt(report)) +
                ")",
            )
            .join(", ")}
          {attention.length > 5
            ? " and " + (attention.length - 5) + " more"
            : ""}
        </p>
      )}
      {jobIssues > 0 && (
        <p>
          {jobIssues} scheduled{" "}
          {jobIssues === 1 ? "search needs" : "searches need"} review.{" "}
          <a href="#job-checks">View affected searches</a>
        </p>
      )}
      {(!!attention.length || !report.deployment?.activeContract) && (
        <a href={pageURL("setup") + "#expectations"}>
          Review source expectations in Setup
        </a>
      )}
    </section>
  );
}
/** `asOf`: evaluate a past window's end instead of the shared current report. */
export function useHealthData(
  client?: SearchClient,
  live = false,
  asOf?: number,
) {
  const sharedState = useHealthStatus();
  const shared = asOf === undefined ? sharedState : undefined;
  const deployment = sharedState?.deployment;
  const waiting = asOf !== undefined && !!sharedState && !deployment;
  const [report, setReport] = useState<HealthReport>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);
  useEffect(() => {
    if (shared) return;
    if (!live || !client || waiting) {
      setReport(undefined);
      setBusy(false);
      return;
    }
    const controller = new AbortController();
    setBusy(true);
    setError("");
    setReport(undefined);
    loadHealth(client, controller.signal, deployment, "full", asOf)
      .then((result) => {
        if (!controller.signal.aborted) setReport(result);
      })
      .catch((e: unknown) => {
        if (!controller.signal.aborted)
          setError(e instanceof Error ? e.message : "Health check failed.");
      })
      .finally(() => {
        if (!controller.signal.aborted) setBusy(false);
      });
    return () => controller.abort();
  }, [client, live, revision, shared, asOf, deployment, waiting]);
  return {
    report: shared?.report ?? report,
    error: shared?.error ?? error,
    busy: shared?.busy ?? busy,
    checkAgain: () =>
      shared ? shared.refresh() : setRevision((value) => value + 1),
  };
}

export function HealthPanel({
  client,
  live,
  close,
  onReport,
}: {
  client?: SearchClient;
  live: boolean;
  close: () => void;
  onReport?: (report: HealthReport | undefined) => void;
}) {
  const { report, error, busy, checkAgain } = useHealthData(client, live);
  useEffect(() => onReport?.(report), [onReport, report]);
  return (
    <section className="popover health" aria-label="Pipeline health">
      <div className="popover-head">
        <h2>Pipeline health</h2>
        <button
          className="icon-button"
          aria-label="Close pipeline health"
          onClick={close}
        >
          <X size={16} />
        </button>
      </div>
      {!live ? (
        <p>
          Synthetic demo data cannot establish pipeline health. Switch to Splunk
          to check live data and scheduled searches.
        </p>
      ) : (
        <>
          <button
            className="secondary-button"
            onClick={checkAgain}
            disabled={busy || !client}
          >
            <RefreshCw size={15} /> {busy ? "Checking…" : "Check again"}
          </button>
          {busy && (
            <p role="status">
              Checking data sources, flow quality and scheduled searches…
            </p>
          )}
          {error && <p role="alert">{error}</p>}
          {report && <HealthResults report={report} client={client} />}
        </>
      )}
    </section>
  );
}
