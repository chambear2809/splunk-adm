import { expect, it, vi } from "vitest";
import { readIndexedImport } from "./indexedImport";
import type { SearchClient } from "../data/searchClient";

const now = 1800000000;
const grant = {
  feed_state: "enabled",
  scope: "east",
  index_name: "cmdb",
  source_name: "inventory",
  authority: "cmdb",
  max_age_seconds: "3600",
};
const payload = {
  schema_version: 1,
  authority: "cmdb",
  snapshot_id: "s1",
  snapshot_at: new Date(now * 1000).toISOString(),
  records: [
    {
      record_id: "a",
      revision: 1,
      service_id: "payments",
      service_name: "Payments",
      member_kind: "service",
      member_id: "checkout",
      scope: "east",
      team_id: "ops",
      team_name: "Ops",
      criticality: "high",
      validity_basis: "snapshot_current",
    },
  ],
};
function run(doc: typeof payload, config: Record<string, unknown> = grant) {
  const search = vi
    .fn<SearchClient["search"]>()
    .mockResolvedValueOnce({ rows: [config], warnings: [], errors: [] })
    .mockResolvedValueOnce({
      rows: [
        {
          scope: "east",
          authority: "cmdb",
          snapshot_json: JSON.stringify(doc),
        },
      ],
      warnings: [],
      errors: [],
    });
  return readIndexedImport(
    { search },
    "east",
    new AbortController().signal,
    now,
  );
}
it("reads only claims inside the delegated scope and authority", async () => {
  expect((await run(payload)).status).toBe("ready");
  expect(
    (
      await run({
        ...payload,
        records: [{ ...payload.records[0], scope: "west" }],
      })
    ).status,
  ).toBe("unavailable");
  expect((await run({ ...payload, authority: "untrusted" })).status).toBe(
    "unavailable",
  );
});
it("rejects stale payloads, disabled grants and nonliteral index selectors", async () => {
  expect(
    (
      await run({
        ...payload,
        snapshot_at: new Date((now - 3601) * 1000).toISOString(),
      })
    ).status,
  ).toBe("unavailable");
  expect(
    (await run(payload, { ...grant, feed_state: "disabled" })).status,
  ).toBe("unavailable");
  expect((await run(payload, { ...grant, index_name: "*" })).status).toBe(
    "unavailable",
  );
});
