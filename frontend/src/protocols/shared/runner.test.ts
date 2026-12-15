import { afterEach, describe, expect, it, vi } from "vitest";
import {
  SearchAccessDeniedError,
  type RunResult,
  type SearchClient,
} from "../../data/searchClient";
import {
  PROTOCOL_LENS_IDS,
  sourceForLens,
  type BaseProtocolProfile,
} from "./contract";
import {
  buildDmeDispatchBounds,
  buildDmeWindowPredicate,
  qualifyVerdictForDegradedSources,
  resetIndexVisibilityCache,
  runBoundedProtocolSearch,
  selectActiveProfiles,
} from "./runner";
import { queuedSearchSignal } from "./searchDeadline";

afterEach(() => {
  vi.useRealTimers();
});

async function drainFakeTimersUntil(
  done: () => boolean,
  stepMs = 10_000,
  maxTimerSteps = 100,
): Promise<void> {
  let timerSteps = 0;
  while (!done()) {
    if (vi.getTimerCount() > 0) {
      if (timerSteps >= maxTimerSteps) break;
      timerSteps += 1;
      await vi.advanceTimersByTimeAsync(stepMs);
    } else {
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }
}

describe("queuedSearchSignal", () => {
  it("aborts only while the job is still queued", () => {
    vi.useFakeTimers();
    try {
      const queued = queuedSearchSignal(new AbortController().signal, 1000);
      vi.advanceTimersByTime(1001);
      expect(queued.signal.aborted).toBe(true);
      expect(queued.queueTimedOut()).toBe(true);

      const started = queuedSearchSignal(new AbortController().signal, 1000);
      started.onLifecycle({ state: "creating" });
      vi.advanceTimersByTime(60000);
      expect(started.signal.aborted).toBe(false);
      expect(started.queueTimedOut()).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("restarts the stall timer on pool progress but still enforces the total ceiling", () => {
    vi.useFakeTimers();
    try {
      const listeners = new Set<() => void>();
      const progress = {
        subscribe: (fn: () => void) => {
          listeners.add(fn);
          return () => listeners.delete(fn);
        },
      };
      const tick = () => listeners.forEach((fn) => fn());
      const queued = queuedSearchSignal(
        new AbortController().signal,
        1000,
        progress,
        3500,
      );
      vi.advanceTimersByTime(900);
      tick();
      vi.advanceTimersByTime(900);
      tick();
      expect(queued.signal.aborted).toBe(false);
      vi.advanceTimersByTime(900);
      tick();
      vi.advanceTimersByTime(900);
      expect(queued.queueTimedOut()).toBe(true);
      expect(listeners.size).toBe(0);

      const disposed = queuedSearchSignal(
        new AbortController().signal,
        1000,
        progress,
      );
      disposed.dispose();
      expect(listeners.size).toBe(0);
      vi.advanceTimersByTime(5000);
      expect(disposed.signal.aborted).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("lets a parallel fan-out under one lens source finish without queue timeouts", async () => {
    vi.useFakeTimers({
      toFake: [
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "Date",
      ],
    });
    const controller = new AbortController();
    try {
      const search = vi.fn(
        (req: Parameters<SearchClient["search"]>[0]) =>
          new Promise<RunResult>((resolve, reject) => {
            req.onLifecycle?.({ state: "creating" });
            const timer = setTimeout(() => {
              req.onLifecycle?.({ state: "released" });
              resolve({ rows: [], warnings: [], errors: [] });
            }, 30_000);
            req.signal.addEventListener("abort", () => {
              clearTimeout(timer);
              req.onLifecycle?.({ state: "released" });
              reject(new Error("aborted"));
            });
          }),
      );
      let settled = false;
      const runs = Promise.all(
        [1, 2, 3, 4, 5].map((n) =>
          runBoundedProtocolSearch(
            { search },
            {
              lens: "tcp_tls",
              profile: PROFILE,
              spl: `search index=netflow sourcetype=stream:tcp job=${n} | fields _time src_ip`,
              earliest: NOW - 900,
              latest: NOW - 60,
              signal: controller.signal,
            },
          ),
        ),
      ).finally(() => {
        settled = true;
      });
      await drainFakeTimersUntil(() => settled, 10_000, 50);
      const results = await runs;
      expect(search).toHaveBeenCalledTimes(5);
      expect(results.map((r) => r.outcome.state)).toEqual(
        Array(5).fill("complete"),
      );
    } finally {
      controller.abort();
      vi.useRealTimers();
    }
  });
});

describe("qualifyVerdictForDegradedSources", () => {
  it("distinguishes no observations from incomplete evidence", () => {
    expect(
      qualifyVerdictForDegradedSources(
        "No observations.",
        "none_observed",
        true,
      ).verdictStatus,
    ).toBe("unknown");
    expect(
      qualifyVerdictForDegradedSources(
        "No observations.",
        "none_observed",
        false,
      ).verdictStatus,
    ).toBe("none_observed");
  });

  it("downgrades healthy verdicts when a source is degraded", () => {
    expect(
      qualifyVerdictForDegradedSources(
        "2 of 2 pairs within bounds.",
        "ok",
        true,
      ),
    ).toEqual({
      verdict:
        "2 of 2 pairs within bounds, but one or more sources were capped, blocked, or unavailable.",
      verdictStatus: "attention",
    });
    expect(
      qualifyVerdictForDegradedSources(
        "2 of 2 pairs within bounds.",
        "ok",
        false,
      ),
    ).toEqual({ verdict: "2 of 2 pairs within bounds.", verdictStatus: "ok" });
    expect(
      qualifyVerdictForDegradedSources("1 needs attention.", "attention", true)
        .verdict,
    ).toBe("1 needs attention.");
    expect(
      qualifyVerdictForDegradedSources("Not covered.", "not_covered", true)
        .verdictStatus,
    ).toBe("not_covered");
  });

  it("flags healthy verdicts drawn from an index shared with another scope", () => {
    expect(
      qualifyVerdictForDegradedSources(
        "4 of 4 sessions healthy.",
        "ok",
        false,
        [
          {
            source: "protocol_routing",
            profile: "rt-dc1",
            state: "complete",
            sharedIndexScopes: ["dc2"],
          },
        ],
      ),
    ).toEqual({
      verdict:
        "4 of 4 sessions healthy, but the index is shared with scope dc2, so results can include its events.",
      verdictStatus: "attention",
    });
  });
});

const NOW = 1800000000;

const PROFILE: BaseProtocolProfile = {
  id: "tcp-dc1",
  source: "protocol_tcp_tls",
  lens: "tcp_tls",
  scope: "lab:dc1",
  index: "netflow",
  observer: "streamfwd-01",
  validFrom: NOW - 3600,
  validUntil: NOW + 3600,
};

describe("protocol rotation bounds", () => {
  it.each(PROTOCOL_LENS_IDS)(
    "partitions %s without duplicate coverage",
    (lens) => {
      const base = { ...PROFILE, lens, source: sourceForLens(lens) };
      const before = { ...base, id: "old", validUntil: NOW + 60 };
      const after = { ...base, id: "new", validFrom: NOW };
      const slices = selectActiveProfiles(
        [after, before],
        lens,
        base.scope,
        NOW - 120,
        NOW + 120,
      );
      expect(slices.map((p) => p.selectionWindow)).toEqual([
        { earliest: NOW - 120, latest: NOW },
        { earliest: NOW, latest: NOW + 120 },
      ]);
    },
  );
  it("supports longer metrics rotations without extending event authority", async () => {
    const profiles = [
      { ...PROFILE, validUntil: NOW },
      { ...PROFILE, id: "next", validFrom: NOW },
    ];
    const select = (mode: "events" | "metrics") =>
      selectActiveProfiles(
        profiles,
        "tcp_tls",
        PROFILE.scope,
        NOW - 3600,
        NOW + 3600,
        mode,
      );
    expect(select("events").every((p) => !p.selectionWindow)).toBe(true);
    const slices = select("metrics");
    expect(slices.map((p) => p.selectionWindow)).toEqual([
      { earliest: NOW - 3600, latest: NOW },
      { earliest: NOW, latest: NOW + 3600 },
    ]);
    const search = vi.fn();
    await expect(
      runBoundedProtocolSearch(
        { search },
        {
          lens: "tcp_tls",
          profile: slices[0],
          spl: "search index=netflow sourcetype=stream:tcp | fields _time src_ip",
          ...slices[0].selectionWindow!,
          signal: new AbortController().signal,
        },
      ),
    ).rejects.toThrow(/metrics rotation/);
    expect(search).not.toHaveBeenCalled();
  });
});

describe("runBoundedProtocolSearch", () => {
  it("rejects a changed rotation policy only across the affected boundary", async () => {
    const old = { ...PROFILE, validUntil: NOW, extra: { latencyWarnMs: 1000 } };
    const next = {
      ...PROFILE,
      id: "next",
      validFrom: NOW,
      extra: { latencyWarnMs: 100 },
    };
    const select = (start: number) =>
      selectActiveProfiles(
        [old, next],
        "tcp_tls",
        PROFILE.scope,
        start,
        NOW + 60,
      );
    expect(select(NOW)).toEqual([next]);
    const slices = select(NOW - 60);
    expect(slices).toHaveLength(2);
    const search = vi.fn();
    for (const profile of slices) {
      const result = await runBoundedProtocolSearch(
        { search },
        {
          lens: "tcp_tls",
          profile,
          spl: "search index=netflow sourcetype=stream:tcp | fields _time src_ip",
          ...profile.selectionWindow!,
          signal: new AbortController().signal,
        },
      );
      expect(result.outcome.state).toBe("unavailable");
      expect(result.outcome.detail).toMatch(/settings changed/);
    }
    expect(search).not.toHaveBeenCalled();
  });
  it("passes allowEmpty and truncate overflow and handles zero rows as complete", async () => {
    const search = vi.fn().mockResolvedValue({
      rows: [],
      warnings: [],
      errors: [],
      truncated: false,
    });
    const client: SearchClient = { search };
    const result = await runBoundedProtocolSearch(client, {
      lens: "tcp_tls",
      profile: PROFILE,
      spl: "search index=netflow sourcetype=stream:tcp | fields _time src_ip dest_ip",
      earliest: NOW - 900,
      latest: NOW - 60,
      signal: new AbortController().signal,
    });
    expect(result.outcome.state).toBe("complete");
    expect(result.rows).toEqual([]);
    expect(result.capped).toBe(false);
    expect(search).toHaveBeenCalledWith(
      expect.objectContaining({
        allowEmpty: true,
        overflow: "truncate",
        maxRows: 256,
      }),
    );
  });

  it("reports zero rows from an index the role cannot search as blocked, not complete", async () => {
    resetIndexVisibilityCache();
    const search = vi.fn(async (request: { search: string }) => ({
      rows: request.search.startsWith("| eventcount") ? [] : [],
      warnings: [],
      errors: [],
    }));
    const client: SearchClient = { search, verifiesIndexVisibility: true };
    const result = await runBoundedProtocolSearch(client, {
      lens: "tcp_tls",
      profile: { ...PROFILE, index: "hidden_idx" },
      spl: "search index=hidden_idx sourcetype=stream:tcp | fields _time src_ip dest_ip",
      earliest: NOW - 900,
      latest: NOW - 60,
      signal: new AbortController().signal,
    });
    expect(search.mock.calls[1][0].search).toBe(
      "| eventcount summarize=false index=hidden_idx | head 1",
    );
    expect(result.outcome.state).toBe("blocked");
    expect(result.outcome.detail).toMatch(/not visible to your role/);
  });

  it("withholds warning-only observations and isolates visibility by search client", async () => {
    const run = (client: SearchClient) =>
      runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: PROFILE,
        spl: "search index=netflow | fields _time src_ip",
        earliest: NOW - 60,
        latest: NOW,
        signal: new AbortController().signal,
      });
    const warned = await run({
      search: async () => ({
        rows: [{ src_ip: "192.0.2.1" }],
        warnings: ["incomplete"],
        errors: [],
      }),
    });
    expect(warned.rows).toEqual([]);
    expect(warned.outcome.state).toBe("unavailable");
    for (const visible of [true, false]) {
      const result = await run({
        verifiesIndexVisibility: true,
        search: async (req) => ({
          rows:
            visible && req.search.startsWith("| eventcount")
              ? [{ index: "netflow" }]
              : [],
          warnings: [],
          errors: [],
        }),
      });
      expect(result.outcome.state).toBe(visible ? "complete" : "blocked");
    }
  });
  it("keeps zero rows complete for a visible empty index and probes it once", async () => {
    resetIndexVisibilityCache();
    const search = vi.fn(async (request: { search: string }) => ({
      rows: request.search.startsWith("| eventcount")
        ? [{ index: "empty_idx", count: "0" }]
        : [],
      warnings: [],
      errors: [],
    }));
    const client: SearchClient = { search, verifiesIndexVisibility: true };
    const run = () =>
      runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: { ...PROFILE, index: "empty_idx" },
        spl: "search index=empty_idx sourcetype=stream:tcp | fields _time src_ip dest_ip",
        earliest: NOW - 900,
        latest: NOW - 60,
        signal: new AbortController().signal,
      });
    expect((await run()).outcome.state).toBe("complete");
    expect((await run()).outcome.state).toBe("complete");
    expect(
      search.mock.calls.filter(([r]) => r.search.startsWith("| eventcount")),
    ).toHaveLength(1);
  });

  it("reports truncated/capped results as partial and projects rows strictly to lens allowlist", async () => {
    const client: SearchClient = {
      search: vi.fn().mockResolvedValue({
        rows: [
          {
            _time: "1800000000",
            src_ip: "10.0.0.1",
            dest_ip: "10.0.0.2",
            cookie: "secret-cookie",
            _raw: "raw payload",
          },
        ],
        warnings: [],
        errors: [],
        truncated: true,
      }),
    };
    const result = await runBoundedProtocolSearch(client, {
      lens: "tcp_tls",
      profile: PROFILE,
      spl: "search index=netflow sourcetype=stream:tcp | fields _time src_ip dest_ip",
      earliest: NOW - 900,
      latest: NOW - 60,
      maxRows: 10,
      signal: new AbortController().signal,
    });
    expect(result.outcome.state).toBe("partial");
    expect(result.capped).toBe(true);
    expect(result.rows).toEqual([
      { _time: "1800000000", src_ip: "10.0.0.1", dest_ip: "10.0.0.2" },
    ]);
  });

  it("maps SearchAccessDeniedError to blocked outcome", async () => {
    const client: SearchClient = {
      search: vi.fn().mockRejectedValue(new SearchAccessDeniedError()),
    };
    const result = await runBoundedProtocolSearch(client, {
      lens: "tcp_tls",
      profile: PROFILE,
      spl: "search index=netflow sourcetype=stream:tcp | fields _time src_ip",
      earliest: NOW - 900,
      latest: NOW - 60,
      signal: new AbortController().signal,
    });
    expect(result.outcome.state).toBe("blocked");
  });

  it("rejects forbidden SPL fields, wildcard projections, and invalid maxRows before dispatch", async () => {
    const search = vi.fn();
    const client: SearchClient = { search };
    await expect(
      runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: PROFILE,
        spl: "search index=netflow | fields *",
        earliest: NOW - 900,
        latest: NOW - 60,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/wildcard/i);
    await expect(
      runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: PROFILE,
        spl: "search index=netflow | fields _time",
        earliest: NOW - 900,
        latest: NOW - 60,
        maxRows: Number.NaN,
        signal: new AbortController().signal,
      }),
    ).rejects.toThrow(/maxRows/i);
    expect(search).not.toHaveBeenCalled();
  });

  it("builds dual _time/_index_earliest predicates and honors dispatchEarliest/dispatchLatest", async () => {
    expect(buildDmeWindowPredicate(1700000000, 1700003600)).toBe(
      "((earliest=1700000000 latest=1700003600) OR (_index_earliest=1700000000 _index_latest=1700003600))",
    );
    expect(buildDmeWindowPredicate(1700003600, 1700000000)).toBeUndefined();
    const recentProfile = { ...PROFILE, validFrom: NOW - 3600 };
    expect(buildDmeDispatchBounds(recentProfile, NOW - 900, NOW - 60)).toEqual({
      dispatchEarliest: String(NOW - 900 - 180 * 86400),
      dispatchLatest: String(NOW - 60),
    });
    expect(buildDmeDispatchBounds(PROFILE, NOW, NOW - 60)).toEqual({});
    const search = vi.fn().mockResolvedValue({
      rows: [
        {
          _time: String(NOW - 120),
          host: "198.18.131.1",
          _pre_dedup_count: "2056",
        },
      ],
      warnings: [],
      errors: [],
    });
    const client: SearchClient = { search };
    const bounded = await runBoundedProtocolSearch(client, {
      lens: "interface_health",
      profile: {
        ...PROFILE,
        source: "protocol_interface_health",
        lens: "interface_health",
      },
      spl: 'search index=cisco_dc sourcetype="cisco:dc:nexus9k:dme" | head 2056 | eventstats count AS _pre_dedup_count | head 257 | table _time host _pre_dedup_count',
      earliest: NOW - 900,
      latest: NOW - 60,
      preDedupLimit: 2056,
      dispatchEarliest: "0",
      dispatchLatest: "now",
      signal: new AbortController().signal,
    });
    expect(search).toHaveBeenCalledWith(
      expect.objectContaining({ earliest: "0", latest: "now" }),
    );
    expect(bounded.capped).toBe(true);
    expect(bounded.outcome.state).toBe("partial");
    expect(bounded.rows[0]).not.toHaveProperty("_pre_dedup_count");

    // selectActiveProfiles drops expired rotated profiles when a covering one exists
    const expired: BaseProtocolProfile = {
      ...PROFILE,
      id: "tcp-old",
      validFrom: NOW - 7200,
      validUntil: NOW - 3600,
    };
    const active: BaseProtocolProfile = {
      ...PROFILE,
      id: "tcp-new",
      validFrom: NOW - 3600,
      validUntil: NOW + 3600,
    };
    expect(
      selectActiveProfiles(
        [expired, active],
        "tcp_tls",
        "lab:dc1",
        NOW - 900,
        NOW - 60,
      ).map((p) => p.id),
    ).toEqual(["tcp-new"]);

    // Overlapping rotation on the same events: only the newest one is searched.
    const outgoing = { ...expired, validUntil: NOW + 600 };
    expect(
      selectActiveProfiles(
        [outgoing, active],
        "tcp_tls",
        "lab:dc1",
        NOW - 900,
        NOW - 60,
      ).map((p) => p.id),
    ).toEqual(["tcp-new"]);
    const otherIndex = { ...outgoing, id: "tcp-other", index: "netflow_b" };
    expect(
      selectActiveProfiles(
        [otherIndex, active],
        "tcp_tls",
        "lab:dc1",
        NOW - 900,
        NOW - 60,
      )
        .map((p) => p.id)
        .sort(),
    ).toEqual(["tcp-new", "tcp-other"]);

    expect(
      buildDmeDispatchBounds(
        { ...recentProfile, dmeLookbackDays: 14 },
        NOW - 900,
        NOW - 60,
      ).dispatchEarliest,
    ).toBe(String(NOW - 900 - 14 * 86400));
  });

  it("rejects event searches wider than MAX_WINDOW_SECONDS so metrics windows cannot leak", async () => {
    const search = vi.fn();
    await expect(
      runBoundedProtocolSearch(
        { search },
        {
          lens: "tcp_tls",
          profile: PROFILE,
          spl: "search index=netflow | head 10 | table _time src_ip",
          earliest: NOW - 86400 * 7,
          latest: NOW,
          signal: new AbortController().signal,
        },
      ),
    ).rejects.toThrow(/between 1 and 3600 seconds/i);
    expect(search).not.toHaveBeenCalled();
  });

  it("gives the index visibility probe its own queuedSearchSignal instead of reusing the search signal", async () => {
    vi.useFakeTimers({
      toFake: [
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "Date",
      ],
    });
    resetIndexVisibilityCache();
    const controller = new AbortController();
    try {
      let probeSignal: AbortSignal | undefined;
      let probeOnLifecycle: ((e: { state: string }) => void) | undefined;
      let markProbeStarted!: () => void;
      const probeStarted = new Promise<void>((resolve) => {
        markProbeStarted = resolve;
      });
      const client: SearchClient = {
        verifiesIndexVisibility: true,
        search: vi.fn((req) => {
          if (req.search.startsWith("| eventcount")) {
            probeSignal = req.signal;
            probeOnLifecycle = req.onLifecycle;
            markProbeStarted();
            return new Promise<RunResult>((_resolve, reject) => {
              req.signal.addEventListener(
                "abort",
                () => {
                  req.onLifecycle?.({ state: "released" });
                  reject(new Error("probe queue timed out"));
                },
                { once: true },
              );
            });
          }
          req.onLifecycle?.({ state: "creating" });
          return Promise.resolve({ rows: [], warnings: [], errors: [] });
        }),
      };

      const pending = runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: PROFILE,
        spl: "search index=netflow | head 10 | table _time src_ip",
        earliest: NOW - 300,
        latest: NOW,
        signal: controller.signal,
      });

      // Wait deterministically for the async fingerprint + main search + visibility probe enqueue.
      await probeStarted;
      expect(probeSignal).toBeDefined();
      expect(probeOnLifecycle).toBeDefined();
      expect(probeSignal?.aborted).toBe(false);

      // Probe never emits `creating`, so its own 60s queue timer aborts it
      // rather than hanging forever on the main search's cleared signal.
      await vi.advanceTimersByTimeAsync(60_005);
      expect(probeSignal?.aborted).toBe(true);
      const res = await pending;
      expect(res.outcome.state).toBe("unavailable");
    } finally {
      controller.abort();
      resetIndexVisibilityCache();
      vi.useRealTimers();
    }
  });

  it("does not fail open for a live caller when an earlier visibility-probe caller aborts", async () => {
    resetIndexVisibilityCache();
    let resolveProbe: ((res: RunResult) => void) | undefined;
    let markProbeStarted: (() => void) | undefined;
    const probeStarted = new Promise<void>((resolve) => {
      markProbeStarted = resolve;
    });
    let probeSignal: AbortSignal | undefined;
    const client: SearchClient = {
      verifiesIndexVisibility: true,
      search: vi.fn((req) => {
        req.onLifecycle?.({ state: "creating" });
        if (req.search.startsWith("| eventcount")) {
          probeSignal = req.signal;
          markProbeStarted?.();
          return new Promise<RunResult>((resolve, reject) => {
            resolveProbe = resolve;
            req.signal.addEventListener("abort", () =>
              reject(new Error("probe aborted")),
            );
          });
        }
        return Promise.resolve({ rows: [], warnings: [], errors: [] });
      }),
    };

    try {
      const firstController = new AbortController();
      const secondController = new AbortController();

      const firstRun = runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: { ...PROFILE, index: "hidden_shared_probe_idx" },
        spl: "search index=hidden_shared_probe_idx | head 10 | table _time src_ip",
        earliest: NOW - 300,
        latest: NOW,
        signal: firstController.signal,
      });

      // Wait for first run to start the shared visibility probe.
      await probeStarted;
      expect(resolveProbe).toBeDefined();

      // Second caller joins the same in-flight visibility probe.
      const secondRun = runBoundedProtocolSearch(client, {
        lens: "tcp_tls",
        profile: { ...PROFILE, index: "hidden_shared_probe_idx" },
        spl: "search index=hidden_shared_probe_idx | head 10 | table _time src_ip",
        earliest: NOW - 300,
        latest: NOW,
        signal: secondController.signal,
      });
      // Let secondRun finish its main search and await the shared probe.
      await new Promise((r) => setTimeout(r, 10));

      // First caller aborts (e.g. scope switch); shared probe must stay alive.
      firstController.abort();
      await expect(firstRun).rejects.toThrow();
      expect(probeSignal?.aborted).toBe(false);

      // Probe finishes with 0 rows (hidden index); second caller must see blocked.
      resolveProbe!({ rows: [], warnings: [], errors: [] });
      const secondRes = await secondRun;
      expect(secondRes.outcome.state).toBe("blocked");
    } finally {
      resetIndexVisibilityCache();
    }
  });
});
