import { JOB_DEFINITIONS, SOURCE_DEFINITIONS } from "../data/deploymentHealth";

/** Index names that commonly hold Atlas sources. */
export const SOURCE_INDEX_HINTS: Record<string, readonly string[]> = {
  netflow: ["netflow"],
  dcn: ["cisco_dc"],
  aci: ["cisco_dc"],
  nd: ["cisco_dc"],
  nxos: ["cisco_dc"],
  ftd: ["cisco_secure_fw"],
  isovalent: ["cisco_isovalent"],
  k8s: ["k8s"],
  traces: ["otel_traces"],
  hubble: ["cilium_hubble"],
  catalyst: ["cisco_catalyst"],
  meraki: ["cisco_meraki"],
};

export const SOURCE_SOURCETYPE_HINTS: Record<string, readonly string[]> = {
  netflow: ["stream:netflow"],
  dcn: ["cisco:dc:aci:class", "cisco:dc:nd:flows"],
  aci: ["cisco:dc:aci:class", "cisco:dc:aci:stats"],
  hubble: ["cilium:hubble:flow"],
  k8s: ["kube:object:pods"],
  traces: ["otel:traces"],
  isovalent: ["cisco:isovalent:processConnect"],
  ftd: ["cisco:sfw:estreamer"],
};

export interface SourceProbeRow {
  index?: string;
  sourcetype?: string;
  count?: string | number;
}
export interface SourceProbeResult {
  index: string;
  sourcetype: string;
  count?: string | number;
}

export type SourcePreparationState =
  "unavailable" | "no_data" | "preparing" | "ready";

export interface SourcePreparation {
  state: SourcePreparationState;
  sourceIds: string[];
  jobs: string[];
  message: string;
}

export function detectedSourceIds(
  indexes: readonly string[],
  sourcetypes: readonly string[] = [],
): string[] {
  const indexSet = new Set(indexes.map((name) => name.toLowerCase()));
  const typeSet = new Set(sourcetypes.map((name) => name.toLowerCase()));
  return SOURCE_DEFINITIONS.filter((source) => {
    const hints = SOURCE_INDEX_HINTS[source.id] ?? [];
    const types = SOURCE_SOURCETYPE_HINTS[source.id] ?? [];
    return (
      hints.some((name) => indexSet.has(name)) ||
      types.some((name) => typeSet.has(name.toLowerCase()))
    );
  }).map((source) => source.id);
}

/** Match a source only when the bounded probe observed its index/type pair. */
export function detectedSourceIdsFromProbe(
  rows: readonly SourceProbeRow[],
): string[] {
  const matches = new Set<string>();
  for (const row of rows) {
    const { index, sourcetype, count } = row;
    if (
      typeof index !== "string" ||
      !/^[a-z][a-z0-9_-]{0,79}$/.test(index) ||
      typeof sourcetype !== "string" ||
      (typeof count !== "number" && typeof count !== "string") ||
      !/^[1-9]\d*$/.test(String(count)) ||
      !Number.isSafeInteger(Number(count))
    )
      continue;
    for (const source of SOURCE_DEFINITIONS) {
      const sourcetypes = SOURCE_SOURCETYPE_HINTS[source.id] ?? [];
      if (
        sourcetypes.some(
          (type) => type.toLowerCase() === sourcetype.toLowerCase(),
        )
      )
        matches.add(source.id);
    }
  }
  return SOURCE_DEFINITIONS.filter((source) => matches.has(source.id)).map(
    (source) => source.id,
  );
}

export function jobsForSources(sourceIds: readonly string[]): string[] {
  const selected = new Set(sourceIds);
  return JOB_DEFINITIONS.filter(
    (job) =>
      job.required &&
      job.stage === "active" &&
      job.sourceIds.some((id) => selected.has(id)),
  ).map((job) => job.name);
}

/**
 * Describes what first-use setup can do from the caller-visible index list.
 * This is deliberately read-only. The setup writer decides whether a job may
 * be enabled after its installation grant and deployment expectations pass.
 */
export function preparationForIndexes(
  indexes: readonly string[] | undefined,
  sourcetypes: readonly string[] = [],
  activeJobs: readonly string[] = [],
  coveredJobs: readonly string[] = [],
  probeRows?: readonly SourceProbeRow[],
  grantedJobs?: readonly string[],
): SourcePreparation {
  if (!indexes) {
    return {
      state: "unavailable",
      sourceIds: [],
      jobs: [],
      message:
        "Source readiness is unavailable until Atlas can inspect indexes.",
    };
  }
  void sourcetypes;
  // Index names and an unpaired sourcetype list are hints only. Readiness
  // requires rows from the bounded probe so a source cannot be activated by a
  // coincidental index name.
  const sourceIds = probeRows
    ? detectedSourceIdsFromProbe(
        probeRows.filter((row) => row.index && indexes.includes(row.index)),
      )
    : [];
  if (sourceIds.length === 0) {
    return {
      state: "no_data",
      sourceIds,
      jobs: [],
      message: "No supported Atlas telemetry is visible yet.",
    };
  }
  const jobs = grantedJobs ? [...grantedJobs] : jobsForSources(sourceIds);
  const active = new Set(activeJobs);
  const covered = new Set(coveredJobs);
  const ready =
    jobs.length > 0 && jobs.every((job) => active.has(job) && covered.has(job));
  return {
    state: ready ? "ready" : "preparing",
    sourceIds,
    jobs,
    message: ready
      ? "Atlas found supported telemetry and the required summaries have current coverage."
      : jobs.length && jobs.every((job) => active.has(job))
        ? "Granted jobs are scheduled. Summary coverage is unverified."
        : "Atlas found supported telemetry. The required summaries are awaiting activation or coverage.",
  };
}

export function unlocksWith(sourceIds: readonly string[]): string[] {
  const selected = new Set(sourceIds);
  return SOURCE_DEFINITIONS.filter(
    (source) => source.selectable && !selected.has(source.id),
  )
    .map((source) => source.label)
    .slice(0, 8);
}

export function sourcetypesFromProbe(rows: readonly SourceProbeRow[]): {
  indexes: string[];
  sourcetypes: string[];
} {
  const indexes = new Set<string>();
  const sourcetypes = new Set<string>();
  for (const row of rows) {
    if (typeof row.index === "string" && row.index) indexes.add(row.index);
    if (typeof row.sourcetype === "string" && row.sourcetype)
      sourcetypes.add(row.sourcetype);
  }
  return { indexes: [...indexes], sourcetypes: [...sourcetypes] };
}

export const SOURCE_PROBE_SEARCH =
  "| tstats count where index=* earliest=-24h by index, sourcetype | sort 0 - count | head 201";

export function sourceProbeSearch(
  indexes: readonly string[],
): string | undefined {
  const allowed = indexes.filter((index) =>
    /^[a-z][a-z0-9_-]{0,79}$/.test(index),
  );
  if (!allowed.length) return undefined;
  const selector = allowed.map((index) => `index=${index}`).join(" OR ");
  return `| tstats count where (${selector}) earliest=-24h by index, sourcetype | sort 0 - count | head 201`;
}
