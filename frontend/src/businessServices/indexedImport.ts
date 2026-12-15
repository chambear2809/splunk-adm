import { literal, routingScope } from "../data/evidence";
import { requireNoSearchErrors, type SearchClient } from "../data/searchClient";
import { previewBusinessServiceImport, type ImportPreview } from "./import";

export type IndexedImport =
  | { status: "ready"; preview: ImportPreview }
  | { status: "unconfigured" | "unavailable" };

export async function readIndexedImport(
  client: SearchClient,
  scope: string,
  signal: AbortSignal,
  now: number,
): Promise<IndexedImport> {
  routingScope(scope);
  const run = async (search: string, earliest: string) => {
    const result = await client.search({
      search,
      earliest,
      latest: "now",
      maxRows: 2,
      allowEmpty: true,
      signal,
      budget: { serverSeconds: 15, clientMilliseconds: 20000 },
    });
    requireNoSearchErrors(result, "Business-service inventory");
    if (result.truncated || result.warnings.length)
      throw new Error("Incomplete inventory search.");
    return result.rows;
  };
  try {
    // Only the app-owned grant can choose a source. An indexed snapshot cannot
    // nominate itself, another authority, or another index.
    const grants = await run(`| \`adm_business_service_grant(${scope})\``, "0");
    if (grants.length !== 1) return { status: "unavailable" };
    const grant = grants[0];
    if (grant.feed_state === "unconfigured") return { status: "unconfigured" };
    const age = Number(grant.max_age_seconds);
    if (
      grant.feed_state !== "enabled" ||
      grant.scope !== scope ||
      typeof grant.index_name !== "string" ||
      !/^[a-z][a-z0-9_-]{0,79}$/.test(grant.index_name) ||
      typeof grant.source_name !== "string" ||
      typeof grant.authority !== "string" ||
      !Number.isSafeInteger(age) ||
      age < 1 ||
      age > 31 * 86400
    )
      return { status: "unavailable" };
    const rows = await run(
      `search index="${grant.index_name}" source="${literal(grant.source_name)}" scope="${scope}" authority="${literal(grant.authority)}" adm_record="business_service_snapshot" | eval sequence=tonumber(snapshot_revision) | eventstats max(sequence) AS newest | where sequence=newest | dedup snapshot_json | head 2 | fields scope authority snapshot_json`,
      String(Math.floor(now - age)),
    );
    if (
      rows.length !== 1 ||
      rows[0].scope !== scope ||
      rows[0].authority !== grant.authority ||
      typeof rows[0].snapshot_json !== "string"
    )
      return { status: "unavailable" };
    const preview = previewBusinessServiceImport(rows[0].snapshot_json);
    if (
      preview.errors.length ||
      !preview.claims.length ||
      preview.claims.some(
        (claim) =>
          claim.scope !== scope ||
          claim.authority !== grant.authority ||
          claim.snapshotAt > now ||
          claim.snapshotAt < now - age,
      ) ||
      preview.bindings.some(
        (binding) =>
          binding.claim.scope !== scope ||
          binding.target.scope !== scope ||
          binding.authority !== grant.authority,
      )
    )
      return { status: "unavailable" };
    return { status: "ready", preview };
  } catch (error) {
    if (signal.aborted) throw error;
    return { status: "unavailable" };
  }
}
