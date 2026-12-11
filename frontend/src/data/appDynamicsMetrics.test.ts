import { describe, expect, it, vi } from "vitest";
import type {
  AppDynamicsInventoryConfigClient,
  AppDynamicsInventoryConfiguration,
} from "./evidenceConfig";
import type { SearchClient } from "./searchClient";
import { loadControllerApm } from "./appDynamicsMetrics";

const selection = {
  authority: "controller.example",
  scope: "cv-lab",
  applicationId: "42",
  tiers: [{ id: "182", name: "web" }],
  earliest: "1700000000",
  latest: "1700003600",
} as const;

const config = (): AppDynamicsInventoryConfigClient => ({
  readAppDynamicsInventory: vi.fn(
    async (): Promise<AppDynamicsInventoryConfiguration> => ({
      fingerprint: "same",
      source: {
        source: "appdynamics_inventory" as const,
        state: "active" as const,
        indexes: ["appd_idx"],
        authorities: ["controller.example"],
        schemaQualified: true,
        staleAfterSeconds: 3600,
        mappings: [
          {
            observer_kind: "appd_controller",
            observer: "controller.example",
            scope: "cv-lab",
            cluster: "K8-Fabrix-AI",
            mapping_status: "verified" as const,
            controller_origin: "https://controller.example",
          },
        ],
      },
    }),
  ),
});

const client = (rows: Record<string, unknown>[]): SearchClient => ({
  search: vi.fn(async () => ({
    rows: rows.map(({ index, ...record }) => ({
      index,
      _raw: JSON.stringify(record),
    })),
    warnings: [],
    errors: [],
  })),
});

describe("loadControllerApm", () => {
  it("keeps metrics distinct by tier and transaction and preserves zero", async () => {
    vi.setSystemTime(new Date("2023-11-14T23:00:00Z"));
    const result = await loadControllerApm(
      client([
        {
          index: "appd_idx",
          metricPath:
            "Business Transaction Performance|Business Transactions|web|GET /|Calls per Minute",
          metricName: "BTM|BTs|BT:212|Component:182|Calls per Minute",
          application_id: "42",
          controller_url: "https://controller.example",
          metricValues: [
            { startTimeInMillis: 1700000100000, value: 0, count: 1 },
          ],
        },
      ]),
      selection,
      new AbortController().signal,
      config(),
    );
    expect(result.samples).toEqual([
      {
        sampleAt: 1700000100,
        tier: "web",
        transaction: "GET /",
        transactionId: "212",
        callsPerMinute: 0,
      },
    ]);
  });

  it("rejects an unverified scope mapping", async () => {
    await expect(
      loadControllerApm(
        client([]),
        { ...selection, scope: "other" },
        new AbortController().signal,
        config(),
      ),
    ).rejects.toThrow("authority mapping");
  });

  it("omits conflicting duplicate buckets", async () => {
    vi.setSystemTime(new Date("2023-11-14T23:00:00Z"));
    const result = await loadControllerApm(
      client([
        {
          index: "appd_idx",
          metricPath:
            "Business Transaction Performance|Business Transactions|web|GET /|Errors per Minute",
          metricName: "BTM|BTs|BT:212|Component:182|Errors per Minute",
          application_id: "42",
          controller_url: "https://controller.example",
          metricValues: [
            { startTimeInMillis: 1700000100000, value: 1, count: 1 },
          ],
        },
        {
          index: "appd_idx",
          metricPath:
            "Business Transaction Performance|Business Transactions|web|GET /|Errors per Minute",
          metricName: "BTM|BTs|BT:212|Component:182|Errors per Minute",
          application_id: "42",
          controller_url: "https://controller.example",
          metricValues: [
            { startTimeInMillis: 1700000100000, value: 2, count: 1 },
          ],
        },
      ]),
      selection,
      new AbortController().signal,
      config(),
    );
    expect(result.samples).toEqual([]);
  });

  it("clips a window longer than 24 hours", async () => {
    vi.setSystemTime(new Date("2023-11-16T00:00:00Z"));
    const result = await loadControllerApm(
      client([]),
      { ...selection, earliest: "0", latest: "1700092800" },
      new AbortController().signal,
      config(),
    );
    expect(result.latest).toBe(1700092800);
    expect(result.earliest).toBe(1700006400);
  });

  it("uses native metric buckets, skips zero-count values, and rejects mismatched component IDs", async () => {
    vi.setSystemTime(new Date("2026-12-10T18:36:00Z"));
    const record = {
      index: "appd_idx",
      application_id: "42",
      controller_url: "https://controller.example",
    };
    const result = await loadControllerApm(
      client([
        {
          ...record,
          metricPath:
            "Business Transaction Performance|Business Transactions|web|Categories|Calls per Minute",
          metricName: "BTM|BTs|BT:212|Component:182|Calls per Minute",
          metricValues: [
            { startTimeInMillis: 1796927400000, value: 4, count: 1 },
          ],
        },
        {
          ...record,
          metricPath:
            "Business Transaction Performance|Business Transactions|web|Categories|Average Response Time (ms)",
          metricName: "BTM|BTs|BT:212|Component:182|Average Response Time (ms)",
          metricValues: [
            { startTimeInMillis: 1796927400000, value: 271, count: 4 },
            { startTimeInMillis: 1796927460000, value: 0, count: 0 },
          ],
        },
        {
          ...record,
          metricPath:
            "Business Transaction Performance|Business Transactions|web|Categories|Errors per Minute",
          metricName: "BTM|BTs|BT:212|Component:48|Errors per Minute",
          metricValues: [
            { startTimeInMillis: 1796927400000, value: 5, count: 1 },
          ],
        },
      ]),
      { ...selection, earliest: "-15m@m", latest: "now" },
      new AbortController().signal,
      config(),
    );
    expect(result.samples).toEqual([
      {
        sampleAt: 1796927400,
        tier: "web",
        transaction: "Categories",
        transactionId: "212",
        callsPerMinute: 4,
        averageResponseMs: 271,
      },
    ]);
  });
});
