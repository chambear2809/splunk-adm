import { describe, expect, it, vi } from "vitest";
import {
  SearchAccessDeniedError,
  type SearchClient,
} from "../../data/searchClient";
import { checkStreamEstimateMode } from "./streamReadiness";

describe("Stream Estimate-mode readiness check", () => {
  it("expands stream:stats nested JSON and detects enabled, estimate_only, mixed, and unknown", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [
        { host: "fwd-1", stream_id: "tcp", stats_only: "true" },
        { host: "fwd-1", stream_id: "dns", stats_only: "false" },
        { host: "fwd-2", stream_id: "dns", stats_only: "false" },
        { host: "fwd-1", stream_id: "http", stats_only: "false" },
        { host: "fwd-2", stream_id: "http", stats_only: "true" },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };
    const entries = await checkStreamEstimateMode(
      client,
      ["tcp", "dns", "http", "dhcp"],
      new AbortController().signal,
    );
    expect(search).toHaveBeenCalledWith(
      expect.objectContaining({
        allowEmpty: true,
        overflow: "truncate",
        search: expect.stringContaining(
          "spath output=stream_obj path=senders{}.streams{}",
        ),
        earliest: "-15m",
        latest: "now",
      }),
    );
    expect(search.mock.calls[0][0].search).toContain(
      "spath input=stream_obj path=stats_only output=stats_only",
    );
    expect(search.mock.calls[0][0].search).not.toContain("mvzip");
    expect(entries.map((e) => [e.streamId, e.state])).toEqual([
      ["tcp", "estimate_only"],
      ["dns", "enabled"],
      ["http", "estimate_only"],
      ["dhcp", "unknown"],
    ]);
    expect(entries[2].detail).toContain("Mixed");
  });

  it("checks the investigated window, at least 15 minutes back from latest", async () => {
    const search = vi
      .fn()
      .mockResolvedValue({ rows: [], warnings: [], errors: [] });
    await checkStreamEstimateMode(
      { search },
      ["tcp"],
      new AbortController().signal,
      { earliest: 1800000000, latest: 1800000300 },
    );
    expect(search.mock.calls[0][0]).toMatchObject({
      earliest: String(1800000300 - 900),
      latest: "1800000300",
    });
  });

  it("does not report Enabled when forwarder rows were truncated", async () => {
    const rows = Array.from({ length: 257 }, (_, i) => ({
      host: `fwd-${i}`,
      stream_id: "tcp",
      stats_only: "false",
    }));
    const [entry] = await checkStreamEstimateMode(
      {
        search: vi.fn().mockResolvedValue({ rows, warnings: [], errors: [] }),
      },
      ["tcp"],
      new AbortController().signal,
    );
    expect(entry.state).toBe("unknown");
    expect(entry.detail).toMatch(/others may be in Estimate mode/);
  });

  it("returns unknown when caller lacks _internal access", async () => {
    const client: SearchClient = {
      search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()),
    };
    const entries = await checkStreamEstimateMode(
      client,
      ["tcp", "dns"],
      new AbortController().signal,
    );
    expect(entries.every((e) => e.state === "unknown")).toBe(true);
  });

  it("returns unknown for every stream when the search has warnings", async () => {
    const entries = await checkStreamEstimateMode(
      {
        search: vi.fn().mockResolvedValue({
          rows: [{ host: "fwd-1", stream_id: "tcp", stats_only: "false" }],
          warnings: ["some forwarder rows were dropped"],
          errors: [],
        }),
      },
      ["tcp", "dns"],
      new AbortController().signal,
    );
    expect(entries.map((entry) => entry.state)).toEqual(["unknown", "unknown"]);
    expect(entries[0].detail).toContain("some forwarder rows were dropped");
  });
});
