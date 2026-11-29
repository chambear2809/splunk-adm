import { describe, expect, it, vi } from "vitest";
import { OptionalJobBudget } from "./optionalJobs";
import type { SearchClient, SearchRequest } from "./searchClient";
import {
  SEARCH_QUEUE_LIMIT_MS,
  queuedSearchSignal,
} from "../protocols/shared/searchDeadline";

const result = { rows: [], warnings: [], errors: [] };
const request = (signal = new AbortController().signal): SearchRequest => ({
  search: "safe",
  earliest: "1",
  latest: "2",
  maxRows: 65,
  signal,
});
const tick = async () => {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
};
describe("optional DNS native execution admission", () => {
  it("keeps a cancelled lease until native acknowledgement and queues superseding work", async () => {
    const budget = new OptionalJobBudget(),
      control = new AbortController();
    const dispatched: SearchRequest[] = [];
    const client: SearchClient = {
      search: vi.fn((req) => {
        dispatched.push(req);
        req.onLifecycle?.({ state: "creating" });
        return new Promise<typeof result>((_resolve, reject) =>
          req.signal.addEventListener("abort", () =>
            reject(Error("cancelled")),
          ),
        );
      }),
    };
    const first = budget
      .run("dns_stream", "one", client, request(control.signal))
      .catch(() => {});
    await tick();
    control.abort();
    await first;
    await tick();
    const secondController = new AbortController();
    const second = budget
      .run("dns_stream", "two", client, request(secondController.signal))
      .catch(() => {});
    await tick();
    expect(dispatched).toHaveLength(1);
    expect(budget.cleanupPending).toBe(1);
    dispatched[0].onLifecycle?.({ state: "released", sid: "native-1" });
    await tick();
    expect(dispatched).toHaveLength(2);
    // A duplicate late callback from the old lease must not free its replacement.
    dispatched[0].onLifecycle?.({ state: "released" });
    expect(budget.cleanupPending).toBe(1);
    secondController.abort();
    await second;
    dispatched[1].onLifecycle?.({ state: "released" });
  });
  it("retains unverified leases until a late native release and still admits the other source", async () => {
    const budget = new OptionalJobBudget(),
      control = new AbortController();
    const dispatched: SearchRequest[] = [];
    const client: SearchClient = {
      search: vi.fn((req) => {
        dispatched.push(req);
        req.onLifecycle?.({ state: "creating" });
        return new Promise<typeof result>((_resolve, reject) =>
          req.signal.addEventListener("abort", () =>
            reject(Error("cancelled")),
          ),
        );
      }),
    };
    const first = budget
      .run("dns_stream", "one", client, request(control.signal))
      .catch(() => {});
    await tick();
    control.abort();
    await first;
    const secondControl = new AbortController();
    const second = budget
      .run("dns_stream", "two", client, request(secondControl.signal))
      .catch(() => {});
    await tick();
    expect(dispatched).toHaveLength(1);
    expect(budget.cleanupPending).toBe(1);
    dispatched[0].onLifecycle?.({ state: "cleanup_unverified" });
    await tick();
    expect(budget.cleanupUnverified).toBe(1);
    expect(dispatched).toHaveLength(1);
    expect(budget.cleanupPending).toBe(1);
    // Repeated uncertainty cannot release or double count this lease.
    dispatched[0].onLifecycle?.({ state: "cleanup_unverified" });
    expect(budget.cleanupUnverified).toBe(1);
    expect(budget.cleanupPending).toBe(1);
    const otherControl = new AbortController();
    const other = budget
      .run("dns_hubble", "other", client, request(otherControl.signal))
      .catch(() => {});
    await tick();
    expect(dispatched).toHaveLength(2);
    expect(dispatched[1].optionalSource).toBe("dns_hubble");
    expect(budget.cleanupPending).toBe(2);
    dispatched[0].onLifecycle?.({ state: "released", sid: "late-native-id" });
    await tick();
    expect(dispatched).toHaveLength(3);
    expect(budget.cleanupUnverified).toBe(0);
    expect(budget.cleanupPending).toBe(2);
    dispatched[0].onLifecycle?.({ state: "cleanup_unverified" });
    dispatched[0].onLifecycle?.({ state: "released" });
    expect(budget.cleanupUnverified).toBe(0);
    expect(budget.cleanupPending).toBe(2);
    secondControl.abort();
    otherControl.abort();
    await Promise.all([second, other]);
    dispatched[1].onLifecycle?.({ state: "released" });
    dispatched[2].onLifecycle?.({ state: "released" });
    expect(budget.cleanupPending).toBe(0);
  });
  it("coalesces identical inflight consumers and prioritizes core searches", async () => {
    const budget = new OptionalJobBudget();
    let resolve!: (value: typeof result) => void;
    const client: SearchClient = {
      search: vi.fn(
        () =>
          new Promise<typeof result>((yes) => {
            resolve = yes;
          }),
      ),
    };
    budget.coreStarted();
    const first = budget.run("dns_hubble", "same", client, request());
    const second = budget.run("dns_hubble", "same", client, request());
    await tick();
    expect(client.search).not.toHaveBeenCalled();
    budget.coreFinished();
    await tick();
    expect(client.search).toHaveBeenCalledTimes(1);
    resolve(result);
    await Promise.all([first, second]);
    expect(budget.cleanupPending).toBe(0);
  });
  it("allows two adapters but never more than one job per adapter", async () => {
    const budget = new OptionalJobBudget();
    const requests: SearchRequest[] = [];
    const client: SearchClient = {
      search: (req) => {
        requests.push(req);
        return new Promise(() => {});
      },
    };
    void budget.run("dns_stream", "s1", client, request());
    void budget.run("dns_stream", "s2", client, request());
    void budget.run("dns_hubble", "h1", client, request());
    await tick();
    expect(requests).toHaveLength(2);
    expect(budget.cleanupPending).toBe(2);
  });

  it("fans out lifecycle events to queued coalesced consumers so neither trips the 60s queue timer", async () => {
    vi.useFakeTimers();
    try {
      const budget = new OptionalJobBudget();
      let resolve!: (value: typeof result) => void;
      const events1: string[] = [];
      const events2: string[] = [];
      let searchReq!: SearchRequest;
      const client: SearchClient = {
        search: vi.fn((req) => {
          searchReq = req;
          req.onLifecycle?.({ state: "creating" });
          return new Promise<typeof result>((yes) => {
            resolve = yes;
          });
        }),
      };
      const q1 = queuedSearchSignal(new AbortController().signal);
      const q2 = queuedSearchSignal(new AbortController().signal);
      budget.coreStarted();
      const first = budget.run("dns_stream", "same-queued", client, {
        ...request(q1.signal),
        onLifecycle: (e) => {
          events1.push(e.state);
          q1.onLifecycle(e);
        },
      });
      const second = budget.run("dns_stream", "same-queued", client, {
        ...request(q2.signal),
        onLifecycle: (e) => {
          events2.push(e.state);
          q2.onLifecycle(e);
        },
      });
      budget.coreFinished();
      await tick();
      await vi.advanceTimersByTimeAsync(70_000);
      expect(q1.queueTimedOut()).toBe(false);
      expect(q2.queueTimedOut()).toBe(false);
      expect(q1.signal.aborted).toBe(false);
      expect(q2.signal.aborted).toBe(false);
      expect(events1).toEqual(["creating"]);
      expect(events2).toEqual(["creating"]);
      searchReq.onLifecycle?.({ state: "released", sid: "sid-1" });
      resolve(result);
      await expect(Promise.all([first, second])).resolves.toEqual([
        result,
        result,
      ]);
      expect(events2).toEqual(["creating", "released"]);
      q1.dispose();
      q2.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it("immediately emits creating to a second consumer joining after creating already fired", async () => {
    vi.useFakeTimers();
    try {
      const budget = new OptionalJobBudget();
      let resolve!: (value: typeof result) => void;
      const events2: string[] = [];
      const client: SearchClient = {
        search: vi.fn((req) => {
          req.onLifecycle?.({ state: "creating" });
          return new Promise<typeof result>((yes) => {
            resolve = yes;
          });
        }),
      };
      const q1 = queuedSearchSignal(new AbortController().signal);
      const first = budget.run("dns_stream", "in-flight", client, {
        ...request(q1.signal),
        onLifecycle: q1.onLifecycle,
      });
      await tick();

      const c2 = new AbortController();
      const q2 = queuedSearchSignal(c2.signal);
      const second = budget.run("dns_stream", "in-flight", client, {
        ...request(q2.signal),
        onLifecycle: (e) => {
          events2.push(e.state);
          q2.onLifecycle(e);
        },
      });
      expect(events2).toEqual(["creating"]);
      await vi.advanceTimersByTimeAsync(70_000);
      expect(q2.queueTimedOut()).toBe(false);
      expect(q2.signal.aborted).toBe(false);
      resolve(result);
      await expect(Promise.all([first, second])).resolves.toEqual([
        result,
        result,
      ]);
      q1.dispose();
      q2.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it("notifies queued optional consumers on coreStarted/coreFinished transitions so queue timers reset", async () => {
    vi.useFakeTimers();
    try {
      const budget = new OptionalJobBudget();
      let resolve!: (value: typeof result) => void;
      const client: SearchClient = {
        search: vi.fn((req) => {
          req.onLifecycle?.({ state: "creating" });
          return new Promise<typeof result>((yes) => {
            resolve = yes;
          });
        }),
      };
      const q = queuedSearchSignal(
        new AbortController().signal,
        SEARCH_QUEUE_LIMIT_MS,
        budget,
      );
      budget.coreStarted();
      const pending = budget.run("dns_stream", "core-transition", client, {
        ...request(q.signal),
        onLifecycle: q.onLifecycle,
      });
      await vi.advanceTimersByTimeAsync(40_000);
      budget.coreFinished();
      // Without coreStarted/coreFinished calling notify(), the 60s stall timer would trip at 60s.
      await vi.advanceTimersByTimeAsync(35_000);
      expect(q.queueTimedOut()).toBe(false);
      expect(q.signal.aborted).toBe(false);
      resolve(result);
      await expect(pending).resolves.toEqual(result);
      q.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it("does not coalesce a late joiner onto an inflight task whose signal is already aborted", async () => {
    const budget = new OptionalJobBudget();
    const controllers: AbortController[] = [];
    const client: SearchClient = {
      search: vi.fn((req) => {
        req.onLifecycle?.({ state: "creating" });
        if (controllers.length === 0) {
          controllers.push(new AbortController());
          return new Promise<typeof result>((_resolve, reject) => {
            req.signal.addEventListener("abort", () => {
              reject(Error("cancelled"));
            });
          });
        }
        return Promise.resolve(result);
      }),
    };
    const firstCtrl = new AbortController();
    const first = budget
      .run("dns_stream", "rejoin-key", client, request(firstCtrl.signal))
      .catch(() => "aborted");
    await tick();
    // Abort the first consumer so the inflight task's controller is aborted before releasing.
    firstCtrl.abort();
    await expect(first).resolves.toBe("aborted");

    const second = budget.run("dns_stream", "rejoin-key", client, request());
    await tick();
    // Simulate native release of the first cancelled job so the new task dispatches cleanly.
    const firstSearchReq = (client.search as ReturnType<typeof vi.fn>).mock
      .calls[0][0] as SearchRequest;
    firstSearchReq.onLifecycle?.({ state: "released", sid: "old-sid" });
    await expect(second).resolves.toEqual(result);
    expect(client.search).toHaveBeenCalledTimes(2);
  });
});
