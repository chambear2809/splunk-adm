import { describe, expect, it, vi } from "vitest";
import {
  clearRoutingScopeCache,
  completeScopeSnapshot,
  filterScopeOptions,
  isUnlistedScope,
  loadObserverMappings,
  observerMappingsFromSnapshotRows,
  routingScopeOptions,
  singleScope,
  type RoutingScopeOption,
  type RoutingScopeState,
} from "./routingScopes";
import {
  ObserverMappingClient,
  type ObserverMapping,
} from "./observerMappingClient";

const mappings: ObserverMapping[] = [
  {
    observer_kind: "apic",
    observer: "apic-1",
    scope: "fabric-a",
    mapping_status: "mapped",
  },
  {
    observer_kind: "cluster",
    observer: "k3s-lab",
    scope: "fabric-a",
    mapping_status: "verified",
  },
  {
    observer_kind: "firewall",
    observer: "192.0.2.10",
    scope: "dmz",
    mapping_status: "verified",
  },
  {
    observer_kind: "exporter",
    observer: "192.0.2.20",
    scope: "unmapped:192.0.2.20",
    mapping_status: "mapped",
  },
  {
    observer_kind: "exporter",
    observer: "192.0.2.21",
    scope: "branch",
    mapping_status: "unmapped",
  },
  { observer_kind: "exporter", observer: "192.0.2.22", scope: "legacy" },
  {
    observer_kind: "exporter",
    observer: "192.0.2.23",
    scope: "reserved:lab",
    mapping_status: "mapped",
  },
  {
    observer_kind: "exporter",
    observer: "192.0.2.24",
    scope: "bad scope",
    mapping_status: "mapped",
  },
];

const optionsFor = (...scopes: string[]): RoutingScopeOption[] =>
  scopes.map((scope) => ({ scope, observers: 1, verified: false }));
const ready = (...scopes: string[]): RoutingScopeState => ({
  status: "ready",
  options: optionsFor(...scopes),
});

describe("routing scope options", () => {
  it("offers distinct mapped and verified scopes only, sorted", () => {
    expect(routingScopeOptions(mappings)).toEqual([
      { scope: "dmz", observers: 1, verified: true },
      { scope: "fabric-a", observers: 2, verified: true },
    ]);
  });

  it("restricts endpoint investigation to verified attestations", () => {
    expect(
      routingScopeOptions(
        mappings.filter((row) => row.observer !== "k3s-lab"),
        "verified",
      ).map((option) => option.scope),
    ).toEqual(["dmz"]);
  });

  it("filters case-insensitively and keeps the current value", () => {
    const options = optionsFor("dc1-prod", "dc2-prod", "lab");
    expect(
      filterScopeOptions(options, "DC2", "lab").map((o) => o.scope),
    ).toEqual(["dc2-prod", "lab"]);
    expect(filterScopeOptions(options, "  ")).toHaveLength(3);
  });

  it("preselects only a single scope and only when nothing is chosen", () => {
    expect(singleScope(ready("fabric-a"), "")).toBe("fabric-a");
    expect(singleScope(ready("fabric-a"), "linked")).toBeUndefined();
    expect(singleScope(ready("a", "b"), "")).toBeUndefined();
    expect(singleScope({ status: "loading" }, "")).toBeUndefined();
  });

  it("marks a linked scope that is not in the loaded list", () => {
    expect(isUnlistedScope(ready("fabric-a"), "old-scope")).toBe(true);
    expect(isUnlistedScope(ready("fabric-a"), "fabric-a")).toBe(false);
    expect(isUnlistedScope({ status: "loading" }, "old-scope")).toBe(false);
  });
});

describe("observer mapping session cache", () => {
  it("issues one request for concurrent and later readers", async () => {
    const client = { list: vi.fn(async () => mappings) };
    const [first, second] = await Promise.all([
      loadObserverMappings(client),
      loadObserverMappings(client),
    ]);
    await loadObserverMappings(client);
    expect(first).toBe(second);
    expect(client.list).toHaveBeenCalledTimes(1);
    clearRoutingScopeCache(client);
    await loadObserverMappings(client);
    expect(client.list).toHaveBeenCalledTimes(2);
  });

  it("refreshes cached routing scopes after an admin write", async () => {
    const fetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ mappings: [] }))
      .mockResolvedValueOnce(Response.json({ mapping: mappings[0] }))
      .mockResolvedValueOnce(Response.json({ mappings }));
    const client = new ObserverMappingClient(fetcher);
    expect(await loadObserverMappings(client)).toEqual([]);
    await client.map(mappings[0]);
    expect(await loadObserverMappings(client)).toEqual(mappings);
  });

  it("never dispatches a previously cancelled mapping write", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ObserverMappingClient(fetcher);
    await expect(
      client.map(mappings[0], AbortSignal.abort()),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("does not cache a failure, so retry reaches the server again", async () => {
    const client = {
      list: vi
        .fn<() => Promise<ObserverMapping[]>>()
        .mockRejectedValueOnce(new Error("HTTP 503"))
        .mockResolvedValueOnce(mappings),
    };
    await expect(loadObserverMappings(client)).rejects.toThrow("HTTP 503");
    await expect(loadObserverMappings(client)).resolves.toBe(mappings);
    expect(client.list).toHaveBeenCalledTimes(2);
  });
});

describe("observerMappingsFromSnapshotRows", () => {
  it("keeps complete snapshot rows and defaults mapping_status to mapped", () => {
    expect(
      observerMappingsFromSnapshotRows([
        {
          observer_kind: "exporter",
          observer: "10.0.0.1",
          scope: "tenant_a",
        },
        { observer: "missing-kind", scope: "tenant_a" },
      ]),
    ).toEqual([
      {
        observer_kind: "exporter",
        observer: "10.0.0.1",
        scope: "tenant_a",
        mapping_status: "mapped",
      },
    ]);
  });
});

it("never preselects a scope from incomplete search results", () => {
  const row = { observer_kind: "cluster", observer: "demo", scope: "prod" };
  const result = { rows: [row], errors: [], warnings: [] };
  expect(completeScopeSnapshot(result)).toHaveLength(1);
  for (const partial of [
    { warnings: ["partial search"] },
    { errors: ["job failed"] },
    { truncated: { shown: 1, total: 2 } },
    { rows: Array(4001).fill(row) },
  ])
    expect(() => completeScopeSnapshot({ ...result, ...partial })).toThrow(
      /incomplete/,
    );
});
