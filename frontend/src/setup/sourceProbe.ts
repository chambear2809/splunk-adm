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

export function jobsForSources(sourceIds: readonly string[]): string[] {
  const selected = new Set(sourceIds);
  return JOB_DEFINITIONS.filter(
    (job) =>
      job.required &&
      job.stage === "active" &&
      job.sourceIds.some((id) => selected.has(id)),
  ).map((job) => job.name);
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
  "| tstats count where index=* earliest=-24h by index, sourcetype | sort 0 - count | head 200";
