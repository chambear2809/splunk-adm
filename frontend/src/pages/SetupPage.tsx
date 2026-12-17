import {
  SetupSection,
  setupTitles,
  taskForRequirement,
  type SetupSectionStatus,
  type SetupTask,
} from "../setup/SetupSection";
import { pageURL } from "../app/urlState";
import { DeploymentWriteError } from "../data/deploymentClient";
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type RefObject,
} from "react";
import ButtonExport from "@splunk/react-ui/Button";
import Table from "../SimpleTable";
import { toolkitDefault } from "../app/interop";
import { useHealthStatus } from "../data/healthStatus";
import {
  SOURCE_DEFINITIONS,
  defaultExpectations,
  validateExpectations,
  type DeploymentExpectations,
  type DeploymentSnapshot,
} from "../data/deploymentHealth";
import type { DeploymentClient } from "../data/deploymentHealth";
import {
  indexName,
  setupReadiness,
  type IndexList,
  type SetupClient,
  type SetupSnapshot,
} from "../data/setupClient";
import { ModifiedVendorTaCallout } from "../components/ModifiedVendorTaCallout";
import { CloudRbacBanner } from "../app/CloudRbacBanner";
import { QuickStart } from "../setup/QuickStart";
import { InventoryPreview } from "../setup/InventoryPreview";
import { TenantScoping } from "../setup/TenantScoping";
import { ObserverDiscovery } from "../setup/ObserverDiscovery";
import { SetupMacroEditor } from "../setup/SetupMacroEditor";
import { ObserverMappingForm } from "../setup/ObserverMappingForm";
import { BuilderSchedules } from "../setup/BuilderSchedules";
import { SuggestionList } from "../setup/setupLists";
import type { SearchClient } from "../data/searchClient";
import {
  detectedSourceIdsFromProbe,
  sourceProbeSearch,
  sourcetypesFromProbe,
  type SourceProbeRow,
} from "../setup/sourceProbe";

const Button = toolkitDefault(ButtonExport);
const recoveryURL =
  "https://github.com/chambear2809/splunk-adm/blob/main/docs/RECOVERY.md";
const acsURL =
  "https://help.splunk.com/en/splunk-cloud-platform/administer/admin-config-service-manual/10.2.2510/administer-splunk-cloud-platform-using-the-admin-config-service-acs-api/manage-indexes-in-splunk-cloud-platform";
const DRAFT_CONFLICT =
  "Deployment settings changed since this draft began. Discard the draft and reload before saving.";
export const MAX_MAPPING_SUGGESTIONS = 100;
const distinct = (values: Iterable<string | undefined>, limit: number) => {
  const out = new Set<string>();
  for (const value of values) {
    const next = value?.trim();
    if (next) out.add(next);
  }
  return [...out].sort().slice(0, limit);
};
/**
 * Observer kind and scope suggestions: registry observer kinds plus values in
 * stored mappings. Scopes exclude reserved placeholders.
 */
export function mappingSuggestions(
  rows: readonly { observer_kind?: string; scope?: string }[],
  limit = MAX_MAPPING_SUGGESTIONS,
): { kinds: string[]; scopes: string[] } {
  const registry = SOURCE_DEFINITIONS.flatMap((source) => [
    ...source.observerKinds,
    ...Object.values(source.observerKindsByJob ?? {}).flat(),
  ]);
  return {
    kinds: distinct(
      [...registry, ...rows.map((row) => row.observer_kind?.toLowerCase())],
      limit,
    ),
    scopes: distinct(
      rows
        .map((row) => row.scope)
        .filter(
          (scope) =>
            !!scope &&
            !/^unmapped:/i.test(scope.trim()) &&
            !/^(unknown|reserved)$/i.test(scope.trim()),
        ),
      limit,
    ),
  };
}
const editableExpectations = (
  saved?: DeploymentExpectations,
): DeploymentExpectations => {
  const defaults = defaultExpectations();
  return {
    ...defaults,
    ...saved,
    sources: { ...defaults.sources, ...saved?.sources },
  };
};
export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "";
  if (seconds >= 86400 && seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds >= 3600 && seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds >= 60 && seconds % 60 === 0) return `${seconds / 60}m`;
  if (seconds >= 86400)
    return `${(seconds / 86400).toFixed(1).replace(/\.0$/, "")}d`;
  if (seconds >= 3600)
    return `${(seconds / 3600).toFixed(1).replace(/\.0$/, "")}h`;
  if (seconds >= 60) return `${(seconds / 60).toFixed(1).replace(/\.0$/, "")}m`;
  return `${seconds}s`;
}
export function SetupPage({
  client,
  live,
  deploymentClient,
  search,
}: {
  client?: SetupClient;
  live: boolean;
  deploymentClient?: DeploymentClient;
  search?: SearchClient;
}) {
  const [snapshot, setSnapshot] = useState<SetupSnapshot>();
  const [indexes, setIndexes] = useState<IndexList>();
  const [listing, setListing] = useState(false);
  const [probeSourcetypes, setProbeSourcetypes] = useState<string[]>([]);
  const [probeRows, setProbeRows] = useState<SourceProbeRow[]>([]);
  const [probeState, setProbeState] = useState<
    "idle" | "checking" | "complete" | "incomplete" | "failed"
  >("idle");
  const [expanded, setExpanded] = useState<Partial<Record<SetupTask, boolean>>>(
    {},
  );
  const [sourceFilter, setSourceFilter] = useState("");
  const [detectedOnly, setDetectedOnly] = useState(false);
  const indexListId = `${useId()}-indexes`;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const [revision, setRevision] = useState(0);
  const mutation = useRef(false);
  const controller = useRef<AbortController>();
  const health = useHealthStatus();
  const [deployment, setDeployment] = useState<DeploymentSnapshot>();
  const [settings, setSettings] = useState<DeploymentExpectations>();
  const dirtyDraft = useRef(false);
  const draftRevision = useRef<string>();
  const [draftDirty, setDraftDirty] = useState(false);
  const [draftConflict, setDraftConflict] = useState<string>();
  // An uncertain save may have advanced the revision itself; retrying the
  // unchanged draft reuses its request ID and lets the server arbitrate.
  const uncertainSave = useRef(false);
  const observedRevision = useRef<string>();
  const noticeRef = useRef<HTMLParagraphElement>(null);
  const errorRef = useRef<HTMLParagraphElement>(null);
  const restoreFocus = useCallback(
    (target: RefObject<HTMLElement>) =>
      requestAnimationFrame(() => {
        const active = document.activeElement;
        if (
          !active ||
          active === document.body ||
          (active as HTMLButtonElement).disabled ||
          active.getAttribute("aria-disabled") === "true"
        )
          target.current?.focus();
      }),
    [],
  );
  const receiveDeployment = (
    next: DeploymentSnapshot,
    discardDraft = false,
  ) => {
    setDeployment(next);
    if (next.state === "configured" || next.state === "absent")
      observedRevision.current = next.settings?.revision;
    if (dirtyDraft.current && !discardDraft) {
      if (next.state === "configured" || next.state === "absent")
        setDraftConflict(
          !uncertainSave.current &&
            next.settings?.revision !== draftRevision.current
            ? DRAFT_CONFLICT
            : undefined,
        );
      return;
    }
    uncertainSave.current = false;
    dirtyDraft.current = false;
    setDraftDirty(false);
    draftRevision.current = next.settings?.revision;
    setDraftConflict(undefined);
    setSettings(editableExpectations(next.settings));
  };
  useEffect(() => {
    if (health?.deployment) receiveDeployment(health.deployment);
  }, [health?.deployment]);
  const healthMissing = health === undefined;
  useEffect(() => {
    setSnapshot(undefined);
    setError(undefined);
    if (!client || !live) {
      setBusy(false);
      setDeployment(undefined);
      if (!dirtyDraft.current) setSettings(undefined);
      return;
    }
    const request = new AbortController();
    controller.current = request;
    setBusy(true);
    if (deploymentClient && healthMissing)
      void deploymentClient
        .read(request.signal)
        .then((result) => {
          if (!request.signal.aborted) {
            receiveDeployment(result);
          }
        })
        .catch(() => {
          if (!request.signal.aborted)
            setDeployment({ state: "unavailable", canWrite: false });
        });
    client
      .read(request.signal)
      .then((result) => {
        if (!request.signal.aborted) setSnapshot(result);
      })
      .catch(() => {
        if (!request.signal.aborted)
          setError(
            "Setup information could not be read. Check your administrator access and try again.",
          );
      })
      .finally(() => {
        if (!request.signal.aborted) setBusy(false);
      });
    return () => request.abort();
  }, [client, live, revision, deploymentClient, healthMissing]);
  const canListIndexes = !!snapshot?.authorized;
  useEffect(() => {
    setIndexes(undefined);
    setListing(false);
    if (!client?.listIndexes || !live || !canListIndexes) return;
    const request = new AbortController();
    setListing(true);
    client
      .listIndexes(request.signal)
      .then((result) => {
        if (!request.signal.aborted) setIndexes(result);
      })
      .catch(() => {
        // Suggestions are optional; the field stays free text.
      })
      .finally(() => {
        if (!request.signal.aborted) setListing(false);
      });
    return () => request.abort();
  }, [client, live, canListIndexes]);
  useEffect(() => {
    setProbeSourcetypes([]);
    setProbeRows([]);
    setProbeState("idle");
    const grant = deployment?.preparationGrant;
    const probe = sourceProbeSearch(grant?.indexes ?? []);
    if (!search || !live || !canListIndexes || !grant?.enabled || !probe)
      return;
    setProbeState("checking");
    const request = new AbortController();
    void search
      .search({
        search: probe,
        earliest: "-24h",
        latest: "now",
        maxRows: 201,
        allowEmpty: true,
        signal: request.signal,
        budget: {
          serverSeconds: grant.serverSeconds,
          clientMilliseconds: 20000,
        },
        overflow: "truncate",
      })
      .then((result) => {
        if (request.signal.aborted) return;
        if (
          result.errors.length ||
          result.warnings.length ||
          result.truncated ||
          result.rows.length > 200
        ) {
          setProbeState("incomplete");
          return;
        }
        const probe = sourcetypesFromProbe(result.rows as SourceProbeRow[]);
        setProbeRows(result.rows as SourceProbeRow[]);
        setProbeSourcetypes(probe.sourcetypes);
        setProbeState("complete");
      })
      .catch(() => {
        if (!request.signal.aborted) setProbeState("failed");
      });
    return () => request.abort();
  }, [search, live, canListIndexes, deployment?.preparationGrant]);
  const perform = useCallback(
    async (
      action: () => Promise<void>,
      verified: (state: SetupSnapshot) => boolean,
    ) => {
      if (!client || !live || !snapshot?.authorized || mutation.current) return;
      const signal = controller.current?.signal;
      mutation.current = true;
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      try {
        await action();
        if (signal?.aborted) return;
        setNotice("Change saved. Checking the current configuration…");
        const refreshed = await client.read(signal);
        if (signal?.aborted) return;
        if (!verified(refreshed))
          throw new Error("Change could not be verified.");
        setSnapshot(refreshed);
        setNotice("Change saved and configuration refreshed.");
        restoreFocus(noticeRef);
        health?.refresh();
      } catch {
        if (signal?.aborted) return;
        setNotice(undefined);
        setError(
          "The change or its verification failed. Refresh the checklist before trying again.",
        );
        setSnapshot(undefined);
        restoreFocus(errorRef);
      } finally {
        mutation.current = false;
        if (!signal?.aborted) setBusy(false);
      }
    },
    [client, live, snapshot, health, restoreFocus],
  );
  const enableAllReady = useCallback(
    async (names: readonly string[]) => {
      if (
        !client ||
        !live ||
        !snapshot?.authorized ||
        mutation.current ||
        !names.length
      )
        return;
      const signal = controller.current?.signal;
      mutation.current = true;
      setBusy(true);
      setError(undefined);
      setNotice(undefined);
      const succeeded: string[] = [];
      let failedName: string | undefined;
      try {
        for (const name of names) {
          if (signal?.aborted) return;
          try {
            await client.setBuilderEnabled(name, true, signal);
            succeeded.push(name);
          } catch {
            if (signal?.aborted) return;
            failedName = name;
            break;
          }
        }
        if (signal?.aborted) return;
        if (succeeded.length > 0) {
          setNotice("Change saved. Checking the current configuration…");
          try {
            const refreshed = await client.read(signal);
            if (signal?.aborted) return;
            setSnapshot(refreshed);
            health?.refresh();
            if (failedName) {
              setNotice(undefined);
              setError(
                `Enabled ${succeeded.length} of ${names.length} jobs; failed on ${failedName}.`,
              );
              restoreFocus(errorRef);
              return;
            }
            const verified = succeeded.every((name) =>
              refreshed.savedSearches.some(
                (row) =>
                  row.name === name &&
                  !row.error &&
                  row.disabled === false &&
                  row.scheduled === true,
              ),
            );
            if (!verified) {
              setNotice(undefined);
              setError(
                "One or more enabled schedules could not be verified. Review the refreshed checklist.",
              );
              restoreFocus(errorRef);
              return;
            }
            setNotice("Change saved and configuration refreshed.");
            restoreFocus(noticeRef);
          } catch {
            if (signal?.aborted) return;
            setNotice(undefined);
            setError(
              failedName
                ? `Enabled ${succeeded.length} of ${names.length} jobs before failing on ${failedName}, and verification failed. Refresh the checklist.`
                : "Changes were saved, but verification failed. Refresh the checklist before trying again.",
            );
            setSnapshot(undefined);
            restoreFocus(errorRef);
          }
        } else {
          setError(
            `Failed to enable ${failedName ?? "scheduled jobs"}. Refresh the checklist before trying again.`,
          );
          restoreFocus(errorRef);
        }
      } finally {
        mutation.current = false;
        if (!signal?.aborted) setBusy(false);
      }
    },
    [client, live, snapshot, health, restoreFocus],
  );
  const applyDraftSources = useCallback(
    (
      nextSources: DeploymentExpectations["sources"],
      current: DeploymentExpectations,
    ) => {
      dirtyDraft.current = true;
      setDraftDirty(true);
      // An edited draft is a new operation and needs a current base.
      if (uncertainSave.current) {
        uncertainSave.current = false;
        if (observedRevision.current !== draftRevision.current)
          setDraftConflict(DRAFT_CONFLICT);
      }
      setSettings({ ...current, sources: nextSources });
    },
    [],
  );
  const scopes = snapshot?.observerScopes;
  const reader = snapshot?.macros.find(
    (macro) => macro.name === "adm_index_summary",
  );
  const writer = snapshot?.macros.find(
    (macro) => macro.name === "adm_summary_index_name",
  );
  const summaryMatches =
    !!reader &&
    !!writer &&
    !!indexName(reader) &&
    indexName(reader) === indexName(writer);
  const uppercase =
    scopes?.rows.filter(
      (row) =>
        row.observer !== row.observer.toLowerCase() ||
        row.observer_kind !== row.observer_kind.toLowerCase(),
    ) ?? [];
  const invalidScopes = scopes?.rows.some(
    (row) =>
      !row.observer.trim() || !row.observer_kind.trim() || !row.scope.trim(),
  );
  const readiness = snapshot
    ? setupReadiness(
        snapshot,
        deployment ?? { state: "unavailable", canWrite: false },
      )
    : undefined;
  const prerequisites = readiness?.ready === true;
  let settingsError: string | undefined;
  if (settings)
    try {
      validateExpectations(settings);
    } catch (reason) {
      settingsError =
        reason instanceof Error
          ? reason.message
          : "Invalid deployment expectations.";
    }
  const retryingUncertainFinalSlot =
    uncertainSave.current && deployment?.canRetry === true;
  const issue = readiness?.missingRequired[0];

  const signedIn = snapshot?.authorized === true;
  const grant = deployment?.preparationGrant;
  const detected = new Set(
    probeState === "complete" && grant?.enabled
      ? detectedSourceIdsFromProbe(
          probeRows.filter(
            (r) =>
              r.index &&
              grant.indexes.includes(r.index) &&
              indexes?.names.includes(r.index),
          ),
        )
      : [],
  );
  const candidates = SOURCE_DEFINITIONS.filter(
    (source) => source.selectable && settings?.sources[source.id],
  );
  const active = candidates.filter(
    (source) => settings?.sources[source.id].state === "active",
  ).length;
  const suggestions = candidates.filter(
    (source) =>
      detected.has(source.id) &&
      settings?.sources[source.id].state === "not_selected",
  );
  const visibleSources = candidates.filter(
    (source) =>
      (!detectedOnly || !detected.size || detected.has(source.id)) &&
      source.label.toLowerCase().includes(sourceFilter.trim().toLowerCase()),
  );
  const jobs = snapshot?.savedSearches ?? [];
  const enabled = jobs.filter(
    (job) => !job.error && job.disabled === false && job.scheduled === true,
  ).length;
  const nextTask = issue
    ? taskForRequirement(issue)
    : jobs.length && enabled === 0
      ? "schedules"
      : undefined;
  const reveal = useCallback((task: SetupTask) => {
    setExpanded((prev) => ({ ...prev, [task]: true }));
    requestAnimationFrame(() => {
      const target = document.getElementById(task)?.querySelector("button");
      target?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: "start" });
    });
  }, []);
  const loaded = !!snapshot;
  useEffect(() => {
    if (!loaded) return;
    const navigate = () => {
      const key = window.location.hash.slice(1);
      if (Object.prototype.hasOwnProperty.call(setupTitles, key))
        reveal(key as SetupTask);
    };
    navigate();
    window.addEventListener("hashchange", navigate);
    return () => window.removeEventListener("hashchange", navigate);
  }, [loaded, reveal]);
  const section = (
    task: SetupTask,
    description: string,
    status: SetupSectionStatus,
  ) => {
    const open = expanded[task] ?? false;
    return {
      task,
      description,
      status,
      expanded: open,
      onToggle: () => setExpanded((prev) => ({ ...prev, [task]: !open })),
    };
  };
  const observerSuggestions = mappingSuggestions(scopes?.rows ?? []);
  const statusTone =
    busy || !deployment
      ? "info"
      : !snapshot || !signedIn || !prerequisites || nextTask === "schedules"
        ? "attention"
        : "ready";
  const discoveryText = !signedIn
    ? undefined
    : !deployment
      ? "Checking discovery permissions…"
      : deployment.state === "unavailable"
        ? "Source discovery requires readable deployment settings."
        : !grant?.enabled
          ? "Automatic discovery is off. An installation grant is required to scan indexes."
          : !sourceProbeSearch(grant.indexes)
            ? "No indexes are approved for discovery."
            : !search
              ? "Source discovery is unavailable."
              : probeState === "failed"
                ? "Source discovery failed. Refresh to retry."
                : probeState === "incomplete"
                  ? "Discovery was incomplete. No recommendations were applied."
                  : listing || probeState !== "complete"
                    ? "Checking approved indexes…"
                    : !indexes
                      ? "Index visibility is unverified. Check index permissions."
                      : indexes.truncated
                        ? "Only visible indexes were checked. The index list was truncated."
                        : undefined;
  return (
    <section
      className="atlas-admin-panel admin-setup"
      aria-labelledby="setup-title"
    >
      <div className="admin-setup-title">
        <h2 id="setup-title">Setup</h2>
        {live && client && (
          <Button
            disabled={busy}
            onClick={() => {
              setRevision((v) => v + 1);
              health?.refresh();
            }}
          >
            Refresh checklist
          </Button>
        )}
      </div>
      {!live || !client ? (
        <div className="setup-next-step" data-tone="info">
          <p role="status">
            Setup unavailable in Demo. Open Atlas in Splunk with administrator
            access to configure sources and schedules.
          </p>
          <a
            href={pageURL("data_health", new URLSearchParams({ mode: "demo" }))}
          >
            Open Data health
          </a>
        </div>
      ) : (
        <>
          <section
            className="setup-next-step"
            data-tone={statusTone}
            aria-label="Setup status"
          >
            <div role="status" aria-live="polite">
              <h3>
                {busy
                  ? "Checking configuration…"
                  : !snapshot
                    ? "Setup unavailable"
                    : !signedIn
                      ? "Administrator access required"
                      : !deployment
                        ? "Checking deployment settings…"
                        : prerequisites
                          ? "Required checks passed"
                          : "Setup needs attention"}
              </h3>
              {signedIn && !busy && deployment && (
                <p>
                  {issue
                    ? "Check " + issue + " before enabling scheduled jobs."
                    : nextTask === "schedules"
                      ? "No jobs are scheduled. Review the schedules required for this deployment."
                      : "Review source receipt and scheduled runs in Data health."}
                </p>
              )}
              {snapshot && !signedIn && (
                <p role="alert">
                  Administrator access could not be established. All setup
                  actions are disabled.
                </p>
              )}
            </div>
            {!busy &&
              snapshot &&
              (signedIn && nextTask && deployment ? (
                <button
                  className="atlas-btn-primary"
                  type="button"
                  onClick={() => reveal(nextTask)}
                >
                  Review {setupTitles[nextTask].toLowerCase()}
                </button>
              ) : (
                <a href={pageURL("data_health")}>Open Data health</a>
              ))}
          </section>
          {error &&
            (error.includes("HTTP 403") ? (
              <div ref={errorRef} tabIndex={-1}>
                <CloudRbacBanner capability="adm_investigate" message={error} />
              </div>
            ) : (
              <p role="alert" ref={errorRef} tabIndex={-1}>
                {error}
              </p>
            ))}
          {notice && (
            <p role="status" ref={noticeRef} tabIndex={-1}>
              {notice}
            </p>
          )}
          {snapshot && (
            <>
              {snapshot.warnings.map((warning, i) => (
                <p role="alert" key={i}>
                  {warning}
                </p>
              ))}
              <ModifiedVendorTaCallout
                live={live && snapshot.authorized}
                refresh={revision}
              />
              {discoveryText && (
                <div className="admin-discovery" role="status">
                  <span className="admin-pill" data-tone="neutral">
                    Discovery
                  </span>
                  <span>{discoveryText}</span>
                </div>
              )}
              {signedIn &&
                grant?.enabled &&
                !listing &&
                probeState === "complete" &&
                indexes && (
                  <div className="admin-discovery-card">
                    <div className="admin-discovery">
                      <span
                        className="admin-pill"
                        data-tone={detected.size > 0 ? "ready" : "neutral"}
                      >
                        Discovery
                      </span>
                      <span className="admin-discovery-summary">
                        <strong>
                          {detected.size}{" "}
                          {detected.size === 1 ? "source type" : "source types"}{" "}
                          detected
                        </strong>{" "}
                        · Approved indexes over the last 24 hours
                      </span>
                      {detected.size > 0 && settings && (
                        <button
                          type="button"
                          className="atlas-btn-secondary"
                          onClick={() => {
                            setSourceFilter("");
                            setDetectedOnly(true);
                            reveal("expectations");
                          }}
                        >
                          Review detected sources
                        </button>
                      )}
                    </div>
                    <details className="admin-resources admin-discovery-details">
                      <summary>Discovery details</summary>{" "}
                      <QuickStart
                        indexes={indexes}
                        sourcetypes={probeSourcetypes}
                        probeComplete={probeState === "complete"}
                        probeRows={probeRows}
                        activeJobs={snapshot.savedSearches
                          .filter(
                            (job) =>
                              job.disabled === false && job.scheduled === true,
                          )
                          .map((job) => job.name)}
                        authorizedIndexes={
                          deployment?.preparationGrant?.indexes
                        }
                        grantedJobs={deployment?.preparationGrant?.jobs}
                        grantEnabled={
                          deployment?.preparationGrant?.enabled ?? false
                        }
                      />
                    </details>
                  </div>
                )}
              <div className="admin-tasks">
                <SetupSection
                  {...section(
                    "expectations",
                    draftDirty
                      ? "Unsaved changes"
                      : deployment?.state === "configured"
                        ? active +
                          " active · " +
                          candidates.length +
                          " supported"
                        : deployment?.state === "absent"
                          ? "No settings saved"
                          : "Settings unavailable",
                    draftDirty
                      ? "attention"
                      : deployment?.state === "configured"
                        ? "ready"
                        : "attention",
                  )}
                >
                  <p className="muted">
                    Choose which sources to monitor. Cadence is the expected
                    interval between events. Freshness is the maximum age of the
                    latest receipt.
                  </p>
                  <p className="muted admin-meta-line">
                    {deployment?.state === "configured"
                      ? `Saved expectations; active data contract: ${deployment.activeContract ?? "unknown"}.`
                      : deployment?.state === "absent"
                        ? "No deployment expectations have been saved."
                        : "Deployment expectations are unavailable."}
                  </p>
                  {deployment?.error && <p role="alert">{deployment.error}</p>}
                  {deployment?.writeUnavailableReason &&
                    (deployment.writeUnavailableReason.includes("HTTP 403") ? (
                      <CloudRbacBanner
                        capability="adm_investigate"
                        message={deployment.writeUnavailableReason}
                      />
                    ) : (
                      <p role="status">{deployment.writeUnavailableReason}</p>
                    ))}
                  {deployment?.capacityWarning && (
                    <p role="status">{deployment.capacityWarning}</p>
                  )}
                  {deployment?.recordCount !== undefined &&
                    deployment.maxRecords !== undefined &&
                    deployment.remainingRecords !== undefined &&
                    (deployment.capacityWarning ||
                      deployment.remainingRecords <= 5) && (
                      <p role="status">
                        Settings history capacity: {deployment.recordCount}/
                        {deployment.maxRecords} records used;{" "}
                        {deployment.remainingRecords} remaining.
                      </p>
                    )}
                  {settings && (
                    <>
                      <div className="admin-source-tools">
                        <input
                          type="search"
                          placeholder="Find a source"
                          aria-label="Filter deployment sources"
                          value={sourceFilter}
                          onChange={(e) => setSourceFilter(e.target.value)}
                        />
                        {detected.size > 0 && settings && (
                          <label className="admin-checkbox-label">
                            <input
                              type="checkbox"
                              checked={detectedOnly}
                              onChange={(e) =>
                                setDetectedOnly(e.target.checked)
                              }
                            />{" "}
                            Detected only
                          </label>
                        )}
                        {detectedOnly &&
                          suggestions.length > 0 &&
                          !sourceFilter &&
                          snapshot.authorized &&
                          deployment?.canWrite &&
                          !draftDirty &&
                          !indexes?.truncated && (
                            <>
                              <button
                                type="button"
                                disabled={busy}
                                className="atlas-btn-secondary"
                                onClick={() => {
                                  const sources = { ...settings.sources };
                                  for (const { id } of suggestions)
                                    sources[id] = {
                                      ...sources[id],
                                      state: "staged",
                                    };
                                  applyDraftSources(sources, settings);
                                }}
                              >
                                Stage {suggestions.length} unselected{" "}
                                {suggestions.length === 1
                                  ? "source"
                                  : "sources"}{" "}
                                in draft
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                className="atlas-btn-primary"
                                onClick={() => {
                                  const sources = { ...settings.sources };
                                  for (const { id } of suggestions)
                                    sources[id] = {
                                      ...sources[id],
                                      state: "active",
                                    };
                                  applyDraftSources(sources, settings);
                                }}
                              >
                                Activate {suggestions.length} unselected{" "}
                                {suggestions.length === 1
                                  ? "source"
                                  : "sources"}{" "}
                                in draft
                              </button>
                            </>
                          )}
                        <span role="status" className="admin-source-count">
                          {visibleSources.length} of {candidates.length} sources
                        </span>
                        {(sourceFilter || detectedOnly) && (
                          <button
                            className="atlas-btn-secondary"
                            type="button"
                            onClick={() => {
                              setSourceFilter("");
                              setDetectedOnly(false);
                            }}
                          >
                            Show all sources
                          </button>
                        )}
                      </div>
                      {detectedOnly && detected.size > 0 && (
                        <p className="muted">
                          Staged sources stay out of active monitoring. Review
                          the draft before saving.
                        </p>
                      )}
                      <div className="admin-table-scroll">
                        <Table
                          horizontalOverflow="scroll"
                          aria-label="Deployment sources"
                        >
                          <Table.Head>
                            <Table.HeadCell>Source</Table.HeadCell>
                            <Table.HeadCell>Expectation</Table.HeadCell>
                            <Table.HeadCell>Cadence (seconds)</Table.HeadCell>
                            <Table.HeadCell>Freshness (seconds)</Table.HeadCell>
                          </Table.Head>
                          <Table.Body>
                            {visibleSources.map((source) => {
                              const expectation = settings.sources[source.id];
                              if (!expectation) return null;
                              const disabled =
                                busy ||
                                !snapshot.authorized ||
                                !deployment?.canWrite;
                              const update = (
                                change: Partial<typeof expectation>,
                              ) => {
                                applyDraftSources(
                                  {
                                    ...settings.sources,
                                    [source.id]: { ...expectation, ...change },
                                  },
                                  settings,
                                );
                              };
                              const cadenceHint = formatDuration(
                                expectation.cadenceSeconds,
                              );
                              const freshnessHint = formatDuration(
                                expectation.staleAfterSeconds,
                              );
                              return (
                                <Table.Row key={source.id}>
                                  <Table.Cell>
                                    {source.label}
                                    {detected.has(source.id) && (
                                      <span className="admin-detected">
                                        Detected
                                      </span>
                                    )}
                                  </Table.Cell>
                                  <Table.Cell>
                                    <select
                                      aria-label={`Expectation for ${source.label}`}
                                      value={expectation.state}
                                      disabled={disabled}
                                      onChange={(event) =>
                                        update({
                                          state: event.target
                                            .value as typeof expectation.state,
                                        })
                                      }
                                    >
                                      <option value="not_selected">
                                        Not selected
                                      </option>
                                      <option value="staged">Staged</option>
                                      <option value="active">Active</option>
                                    </select>
                                  </Table.Cell>
                                  <Table.Cell>
                                    <span className="admin-number-field">
                                      <input
                                        aria-description="Interval in seconds"
                                        aria-label={`Cadence for ${source.label}`}
                                        type="number"
                                        min={60}
                                        max={604800}
                                        value={expectation.cadenceSeconds}
                                        disabled={disabled}
                                        onChange={(event) =>
                                          update({
                                            cadenceSeconds: Number(
                                              event.target.value,
                                            ),
                                          })
                                        }
                                      />
                                      {cadenceHint && (
                                        <span
                                          className="admin-duration-hint"
                                          aria-hidden="true"
                                        >
                                          {cadenceHint}
                                        </span>
                                      )}
                                    </span>
                                  </Table.Cell>
                                  <Table.Cell>
                                    <span className="admin-number-field">
                                      <input
                                        aria-description="Maximum receipt age in seconds"
                                        aria-label={`Freshness for ${source.label}`}
                                        type="number"
                                        min={expectation.cadenceSeconds}
                                        max={604800}
                                        value={expectation.staleAfterSeconds}
                                        disabled={disabled}
                                        onChange={(event) =>
                                          update({
                                            staleAfterSeconds: Number(
                                              event.target.value,
                                            ),
                                          })
                                        }
                                      />
                                      {freshnessHint && (
                                        <span
                                          className="admin-duration-hint"
                                          aria-hidden="true"
                                        >
                                          {freshnessHint}
                                        </span>
                                      )}
                                    </span>
                                  </Table.Cell>
                                </Table.Row>
                              );
                            })}
                          </Table.Body>
                        </Table>
                      </div>
                      {draftDirty && (
                        <p role="status">
                          Unsaved deployment changes are preserved across
                          background checks.
                        </p>
                      )}
                      {draftConflict && <p role="alert">{draftConflict}</p>}
                      {settingsError && <p role="alert">{settingsError}</p>}
                      <div className="admin-action-bar">
                        <Button
                          disabled={busy || !draftDirty || !deploymentClient}
                          onClick={() => {
                            if (!deploymentClient || mutation.current) return;
                            const signal = controller.current?.signal;
                            mutation.current = true;
                            setBusy(true);
                            setError(undefined);
                            void deploymentClient
                              .read(signal)
                              .then((result) => {
                                if (!signal?.aborted)
                                  receiveDeployment(result, true);
                              })
                              .catch(() => {
                                if (!signal?.aborted)
                                  setError(
                                    "Deployment settings could not be reloaded. The draft was preserved.",
                                  );
                              })
                              .finally(() => {
                                mutation.current = false;
                                if (!signal?.aborted) setBusy(false);
                              });
                          }}
                        >
                          Discard draft and reload
                        </Button>
                        <Button
                          appearance="primary"
                          disabled={
                            busy ||
                            // Each save consumes one slot of the bounded immutable history.
                            (!draftDirty && deployment?.state !== "absent") ||
                            !!settingsError ||
                            !!draftConflict ||
                            !snapshot.authorized ||
                            (!deployment?.canWrite &&
                              !retryingUncertainFinalSlot) ||
                            !deploymentClient
                          }
                          onClick={() => {
                            if (!deploymentClient || mutation.current) return;
                            const signal = controller.current?.signal;
                            mutation.current = true;
                            setBusy(true);
                            setError(undefined);
                            setNotice(undefined);
                            void deploymentClient
                              .write(settings, draftRevision.current, signal)
                              .then((result) => {
                                if (signal?.aborted) return;
                                receiveDeployment(result, true);
                                setNotice(
                                  "Deployment expectations saved and verified.",
                                );
                                health?.refresh();
                              })
                              .catch((reason: unknown) => {
                                if (
                                  reason instanceof DeploymentWriteError &&
                                  reason.code === "uncertain"
                                )
                                  uncertainSave.current = true;
                                if (
                                  reason instanceof DeploymentWriteError &&
                                  reason.code === "conflict"
                                ) {
                                  uncertainSave.current = false;
                                  setDraftConflict(reason.message);
                                  void deploymentClient
                                    .read(signal)
                                    .then((next) => {
                                      if (!signal?.aborted)
                                        receiveDeployment(next);
                                    })
                                    .catch(() => {
                                      /* The draft and conflict remain visible. */
                                    });
                                }
                                if (!signal?.aborted)
                                  setError(
                                    reason instanceof Error
                                      ? reason.message
                                      : "Deployment expectations could not be saved.",
                                  );
                              })
                              .finally(() => {
                                mutation.current = false;
                                if (!signal?.aborted) setBusy(false);
                              });
                          }}
                        >
                          Save deployment expectations
                        </Button>
                      </div>
                    </>
                  )}
                </SetupSection>
                <SetupSection
                  {...section(
                    "indexes",
                    snapshot.macros.length +
                      " mappings · " +
                      (summaryMatches && snapshot.summaryIndex.exists === true
                        ? "Summary index ready"
                        : "Check summary index"),
                    summaryMatches && snapshot.summaryIndex.exists === true
                      ? "ready"
                      : "attention",
                  )}
                >
                  {readiness?.optionalWarnings.map((warning) => (
                    <p role="status" key={warning}>
                      {warning}
                    </p>
                  ))}

                  <p className="muted">
                    One lowercase index per macro · summary reader = writer
                    {indexes?.names.length
                      ? ` · suggestions list ${indexes.names.length}${indexes.truncated ? "+" : ""} indexes visible to you`
                      : ""}
                  </p>
                  {!!indexes?.names.length && (
                    <SuggestionList id={indexListId} values={indexes.names} />
                  )}
                  <Table horizontalOverflow="scroll" aria-label="Index macros">
                    <Table.Head>
                      <Table.HeadCell>Macro</Table.HeadCell>
                      <Table.HeadCell>Current definition</Table.HeadCell>
                      <Table.HeadCell>Index name</Table.HeadCell>
                      <Table.HeadCell>Action</Table.HeadCell>
                    </Table.Head>
                    <Table.Body>
                      {snapshot.macros.map((macro) => (
                        <SetupMacroEditor
                          key={macro.name}
                          macro={macro}
                          listId={
                            indexes?.names.length ? indexListId : undefined
                          }
                          disabled={busy || !snapshot.authorized}
                          save={(name, value) =>
                            void perform(
                              () =>
                                client.setIndexMacro(
                                  name,
                                  value,
                                  controller.current?.signal,
                                ),
                              (result) =>
                                result.macros.some(
                                  (row) =>
                                    row.name === name &&
                                    !row.error &&
                                    indexName(row) === value,
                                ),
                            )
                          }
                        />
                      ))}
                    </Table.Body>
                  </Table>
                  <div className="admin-summary-readiness">
                    <div className="admin-summary-readiness-head">
                      <h4>Summary index</h4>
                      <span
                        className="admin-pill"
                        data-tone={
                          snapshot.summaryIndex.exists === true &&
                          summaryMatches
                            ? "ready"
                            : "attention"
                        }
                      >
                        {snapshot.summaryIndex.exists === true && summaryMatches
                          ? "Ready"
                          : !summaryMatches
                            ? "Mismatch"
                            : "Missing"}
                      </span>
                    </div>
                    <p className="admin-summary-readiness-meta">
                      <span>
                        {snapshot.summaryIndex.exists === true
                          ? `Available: ${snapshot.summaryIndex.name}`
                          : (snapshot.summaryIndex.error ??
                            "Summary index availability is unknown.")}
                      </span>
                      <span aria-hidden="true"> · </span>
                      <span>
                        {summaryMatches
                          ? "Summary reader and writer match."
                          : "Summary reader and writer do not match or could not be verified. Fix both macros before enabling builders."}
                      </span>
                    </p>
                  </div>
                </SetupSection>
                <SetupSection
                  {...section(
                    "observers",
                    !scopes?.complete
                      ? "Mappings unavailable"
                      : uppercase.length || invalidScopes
                        ? "Review mapping keys"
                        : scopes.rows.length +
                          (scopes.rows.length === 1
                            ? " stored mapping"
                            : " stored mappings"),
                    !scopes?.complete ||
                      uppercase.length > 0 ||
                      invalidScopes ||
                      scopes.rows.length === 0
                      ? "attention"
                      : "ready",
                  )}
                >
                  {invalidScopes && (
                    <p role="alert">
                      Observer mappings have empty matching or scope keys.
                      Correct them before enabling builders.
                    </p>
                  )}
                  <p>
                    {!scopes?.complete
                      ? (scopes?.error ??
                        "Observer mappings could not be fully read.")
                      : scopes.rows.length === 0
                        ? "No observer mappings are configured."
                        : `${scopes.rows.length} stored mappings checked; ${uppercase.length} contain uppercase observer or observer_kind keys.`}
                  </p>
                  <p className="muted">
                    Use lowercase observer names and kinds. See the{" "}
                    <a
                      href="https://github.com/chambear2809/splunk-adm/blob/main/docs/operators/splunk-platform.md#application-atlas-configuration"
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      operator guide
                    </a>
                    .
                  </p>
                  <ObserverDiscovery
                    search={search}
                    existing={scopes?.rows ?? []}
                    scopeSuggestions={observerSuggestions.scopes}
                    disabled={busy || !snapshot.authorized}
                    onMapped={() => {
                      if (!mutation.current) setRevision((value) => value + 1);
                    }}
                    onError={setError}
                    onNotice={setNotice}
                  />
                  <ObserverMappingForm
                    suggestions={observerSuggestions}
                    disabled={busy || !snapshot.authorized}
                    onMapped={() => {
                      if (!mutation.current) setRevision((value) => value + 1);
                    }}
                    onError={setError}
                    onNotice={setNotice}
                  />
                  <details className="admin-resources">
                    <summary>Preview inventory assignments</summary>
                    <InventoryPreview enabled={live && snapshot.authorized} />
                  </details>
                  <details className="admin-resources">
                    <summary>Check tenant scoping</summary>
                    <TenantScoping rows={scopes?.rows ?? []} />
                  </details>
                  {uppercase.length > 0 && (
                    <ul>
                      {uppercase.slice(0, 10).map((row) => (
                        <li key={row._key}>
                          {row.observer_kind} / {row.observer}
                        </li>
                      ))}
                    </ul>
                  )}
                  {!!scopes?.rows.length && (
                    <>
                      <p className="muted">
                        Showing {Math.min(20, scopes.rows.length)} of{" "}
                        {scopes.rows.length} mappings read.
                      </p>
                      <Table
                        aria-label="Observer mappings"
                        horizontalOverflow="scroll"
                      >
                        <Table.Head>
                          <Table.HeadCell>Observer kind</Table.HeadCell>
                          <Table.HeadCell>Observer</Table.HeadCell>
                          <Table.HeadCell>Scope</Table.HeadCell>
                          <Table.HeadCell>Cluster</Table.HeadCell>
                        </Table.Head>
                        <Table.Body>
                          {scopes.rows.slice(0, 20).map((row) => (
                            <Table.Row key={row._key}>
                              <Table.Cell>{row.observer_kind}</Table.Cell>
                              <Table.Cell>{row.observer}</Table.Cell>
                              <Table.Cell>{row.scope}</Table.Cell>
                              <Table.Cell>
                                {row.cluster || "Not set"}
                              </Table.Cell>
                            </Table.Row>
                          ))}
                        </Table.Body>
                      </Table>
                    </>
                  )}
                </SetupSection>
                <SetupSection
                  {...section(
                    "schedules",
                    enabled +
                      " of " +
                      jobs.length +
                      " jobs scheduled" +
                      (jobs.some((j) => j.error) ? " · Check access" : ""),
                    jobs.some((j) => j.error) ||
                      (jobs.length > 0 && enabled === 0)
                      ? "attention"
                      : jobs.length > 0 && enabled === jobs.length
                        ? "ready"
                        : "info",
                  )}
                >
                  <BuilderSchedules
                    snapshot={snapshot}
                    deployment={deployment}
                    health={health}
                    busy={busy}
                    prerequisites={prerequisites}
                    onEnable={(name) =>
                      void perform(
                        () =>
                          client.setBuilderEnabled(
                            name,
                            true,
                            controller.current?.signal,
                          ),
                        (result) =>
                          result.savedSearches.some(
                            (row) =>
                              row.name === name &&
                              !row.error &&
                              row.disabled === false &&
                              row.scheduled === true,
                          ),
                      )
                    }
                    onEnableAll={(names) => void enableAllReady(names)}
                  />
                </SetupSection>
              </div>
            </>
          )}
        </>
      )}
      <div className="admin-advanced-group">
        <h3 className="admin-group-heading">Advanced &amp; resources</h3>
        {live && client && snapshot && (
          <div className="admin-tasks">
            <SetupSection
              {...section(
                "integration",
                "Version 2 · " + snapshot.ciscoIntegration.state,
                snapshot.ciscoIntegration.state === "active"
                  ? "ready"
                  : snapshot.ciscoIntegration.state === "incomplete" ||
                      snapshot.ciscoIntegration.state === "unavailable"
                    ? "attention"
                    : "neutral",
              )}
            >
              <p>
                {snapshot.ciscoIntegration.state === "active"
                  ? "Cisco v2 active · see Data health for receipt"
                  : snapshot.ciscoIntegration.state === "staged"
                    ? "Cisco v2 remains staged · v1 reader and writer unchanged"
                    : snapshot.ciscoIntegration.state === "incomplete"
                      ? "Cisco v2 incomplete · operator review needed"
                      : "Cisco v2 state unavailable · check admin permissions"}
              </p>
              {!!snapshot.ciscoIntegration.reasons.length && (
                <ul>
                  {snapshot.ciscoIntegration.reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              )}
              <p className="muted">
                Read-only · cutover needs the{" "}
                <a
                  href="https://github.com/chambear2809/splunk-adm/blob/main/docs/operators/cisco-enterprise-networking.md"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  Cisco networking handout
                </a>
              </p>
              <details className="admin-subdetails">
                <summary>
                  Contract and reader/writer macros (
                  {snapshot.ciscoIntegration.macros.length + 1})
                </summary>
                <Table
                  horizontalOverflow="scroll"
                  aria-label="Cisco integration macros"
                >
                  <Table.Head>
                    <Table.HeadCell>Setting</Table.HeadCell>
                    <Table.HeadCell>Current value</Table.HeadCell>
                    <Table.HeadCell>Access</Table.HeadCell>
                  </Table.Head>
                  <Table.Body>
                    {snapshot.ciscoIntegration.macros.map((macro) => (
                      <Table.Row key={macro.name}>
                        <Table.Cell>{macro.name}</Table.Cell>
                        <Table.Cell>
                          {macro.error ?? macro.definition ?? "Unknown"}
                        </Table.Cell>
                        <Table.Cell>
                          {macro.error
                            ? "Unavailable"
                            : macro.canWrite
                              ? "Readable; writable by this role"
                              : "Readable; read-only for this role"}
                        </Table.Cell>
                      </Table.Row>
                    ))}
                    <Table.Row>
                      <Table.Cell>
                        adm_index_summary_v2 / adm_summary_index_v2_name
                      </Table.Cell>
                      <Table.Cell>
                        {snapshot.ciscoIntegration.summaryIndex.error ??
                          snapshot.ciscoIntegration.summaryIndex.name ??
                          "Unknown"}
                      </Table.Cell>
                      <Table.Cell>
                        {snapshot.ciscoIntegration.summaryIndex.exists === true
                          ? "Index available"
                          : "Unavailable"}
                      </Table.Cell>
                    </Table.Row>
                  </Table.Body>
                </Table>
              </details>
              <details
                className="admin-subdetails"
                open={snapshot.ciscoIntegration.sourceProfiles.rows.length > 0}
              >
                <summary>
                  Source scope profiles (
                  {snapshot.ciscoIntegration.sourceProfiles.rows.length})
                </summary>
                {!snapshot.ciscoIntegration.sourceProfiles.complete && (
                  <p role="alert">
                    {snapshot.ciscoIntegration.sourceProfiles.error ??
                      "The complete source-profile collection could not be read."}
                  </p>
                )}
                {snapshot.ciscoIntegration.sourceProfiles.complete && (
                  <p className="muted">
                    {snapshot.ciscoIntegration.sourceProfiles.rows.length}{" "}
                    source scope profile
                    {snapshot.ciscoIntegration.sourceProfiles.rows.length === 1
                      ? ""
                      : "s"}{" "}
                    read across the full collection.
                  </p>
                )}
                {snapshot.ciscoIntegration.sourceProfiles.complete &&
                snapshot.ciscoIntegration.sourceProfiles.rows.length === 0 ? (
                  <p>No source scope profiles are configured.</p>
                ) : (
                  !!snapshot.ciscoIntegration.sourceProfiles.rows.length && (
                    <Table
                      horizontalOverflow="scroll"
                      aria-label="Cisco source scope profiles"
                    >
                      <Table.Head>
                        <Table.HeadCell>Source / authority</Table.HeadCell>
                        <Table.HeadCell>
                          Domain / observation domain
                        </Table.HeadCell>
                        <Table.HeadCell>VPN / routing domain</Table.HeadCell>
                        <Table.HeadCell>Scope / cluster</Table.HeadCell>
                        <Table.HeadCell>
                          Profile / mapping candidates
                        </Table.HeadCell>
                      </Table.Head>
                      <Table.Body>
                        {snapshot.ciscoIntegration.sourceProfiles.rows.map(
                          (row) => (
                            <Table.Row key={row._key}>
                              <Table.Cell>
                                {row.source} / {row.source_authority}
                              </Table.Cell>
                              <Table.Cell>
                                {row.domain_kind} /{" "}
                                {row.observation_domain_present === "1"
                                  ? row.observation_domain_id
                                  : "absent"}
                              </Table.Cell>
                              <Table.Cell>
                                {row.vpn_id || "Not set"} / {row.routing_domain}
                              </Table.Cell>
                              <Table.Cell>
                                {row.scope} / {row.cluster}
                              </Table.Cell>
                              <Table.Cell>
                                {row.profile} / {row.mapping_status} /{" "}
                                {row.duplicate_count} candidate
                                {row.duplicate_count === 1 ? "" : "s"}
                              </Table.Cell>
                            </Table.Row>
                          ),
                        )}
                      </Table.Body>
                    </Table>
                  )
                )}
              </details>
              <details className="admin-subdetails">
                <summary>
                  Cilium cluster settings (
                  {snapshot.ciscoIntegration.clusterSettings.rows.length})
                </summary>
                {!snapshot.ciscoIntegration.clusterSettings.complete && (
                  <p role="alert">
                    {snapshot.ciscoIntegration.clusterSettings.error ??
                      "The complete cluster-settings collection could not be read."}
                  </p>
                )}
                {snapshot.ciscoIntegration.clusterSettings.complete && (
                  <p className="muted">
                    {snapshot.ciscoIntegration.clusterSettings.rows.length}{" "}
                    cluster setting
                    {snapshot.ciscoIntegration.clusterSettings.rows.length === 1
                      ? ""
                      : "s"}{" "}
                    read across the full collection.
                  </p>
                )}
                {snapshot.ciscoIntegration.clusterSettings.complete &&
                snapshot.ciscoIntegration.clusterSettings.rows.length === 0 ? (
                  <p>No cluster settings are configured.</p>
                ) : (
                  !!snapshot.ciscoIntegration.clusterSettings.rows.length && (
                    <Table
                      horizontalOverflow="scroll"
                      aria-label="Cilium cluster settings"
                    >
                      <Table.Head>
                        <Table.HeadCell>Cluster</Table.HeadCell>
                        <Table.HeadCell>LB mode</Table.HeadCell>
                        <Table.HeadCell>Ingress mode</Table.HeadCell>
                        <Table.HeadCell>L2 announcements</Table.HeadCell>
                        <Table.HeadCell>Mapping</Table.HeadCell>
                      </Table.Head>
                      <Table.Body>
                        {snapshot.ciscoIntegration.clusterSettings.rows.map(
                          (row) => (
                            <Table.Row key={row._key}>
                              <Table.Cell>{row.cluster}</Table.Cell>
                              <Table.Cell>{row.lb_mode}</Table.Cell>
                              <Table.Cell>{row.ingress_mode}</Table.Cell>
                              <Table.Cell>
                                {row.l2announcements_enabled}
                              </Table.Cell>
                              <Table.Cell>{row.mapping_status}</Table.Cell>
                            </Table.Row>
                          ),
                        )}
                      </Table.Body>
                    </Table>
                  )
                )}
              </details>
              <details className="admin-subdetails">
                <summary>
                  Client history and staged schedules (
                  {snapshot.ciscoIntegration.searches.length})
                </summary>
                <Table
                  horizontalOverflow="scroll"
                  aria-label="Cisco staged builder schedules"
                >
                  <Table.Head>
                    <Table.HeadCell>Saved search</Table.HeadCell>
                    <Table.HeadCell>State</Table.HeadCell>
                    <Table.HeadCell>Access</Table.HeadCell>
                  </Table.Head>
                  <Table.Body>
                    {snapshot.ciscoIntegration.searches.map((job) => (
                      <Table.Row key={job.name}>
                        <Table.Cell>{job.name}</Table.Cell>
                        <Table.Cell>
                          {job.error ??
                            (job.disabled === true && job.scheduled === false
                              ? "Disabled; no schedule configured"
                              : job.disabled === true && job.scheduled === true
                                ? "Disabled; schedule configured (staged)"
                                : job.disabled === false &&
                                    job.scheduled === true
                                  ? snapshot.ciscoIntegration.state === "active"
                                    ? "Enabled and scheduled"
                                    : "Enabled and scheduled; operator review required"
                                  : "Unknown")}
                        </Table.Cell>
                        <Table.Cell>
                          {job.error
                            ? "Unavailable"
                            : job.canWrite
                              ? "Readable; writable by this role"
                              : "Readable; read-only for this role"}
                        </Table.Cell>
                      </Table.Row>
                    ))}
                  </Table.Body>
                </Table>
              </details>
            </SetupSection>
          </div>
        )}
        <details className="admin-resources">
          <summary>Recovery and Splunk Cloud indexes</summary>
          <p className="muted">
            Prune searches: keep disabled ·{" "}
            <a href={recoveryURL} target="_blank" rel="noopener noreferrer">
              Recovery policy
            </a>
          </p>
          <p className="muted">
            Splunk Cloud indexes:{" "}
            <a href={acsURL} target="_blank" rel="noopener noreferrer">
              ACS
            </a>
          </p>
        </details>
      </div>
    </section>
  );
}
