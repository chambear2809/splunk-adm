import type { RunResult, SearchClient, SearchRequest } from "./searchClient";
import type { OptionalSource } from "./evidence";

type SearchLifecycleEvent = Parameters<
  NonNullable<SearchRequest["onLifecycle"]>
>[0];

interface PendingConsumer {
  signal: AbortSignal;
  onLifecycle?: SearchRequest["onLifecycle"];
}

interface Pending {
  key: string;
  source: OptionalSource;
  controller: AbortController;
  consumers: Set<PendingConsumer>;
  hasReachedCreating: boolean;
  promise: Promise<RunResult>;
  start(): void;
}
/** Browser-local admission control; server/role quotas remain authoritative. */
export class OptionalJobBudget {
  private leases = new Map<OptionalSource, Pending>();
  private queue: Pending[] = [];
  private inflight = new Map<string, Pending>();
  private core = 0;
  private unverified = new Set<Pending>();
  private listeners = new Set<() => void>();
  get cleanupPending() {
    return this.leases.size;
  }
  /** Occupied leases whose server-side cleanup could not be confirmed. */
  get cleanupUnverified() {
    return this.unverified.size;
  }
  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }
  private notify() {
    this.listeners.forEach((fn) => fn());
  }
  coreStarted() {
    this.core++;
    this.notify();
  }
  coreFinished() {
    this.core = Math.max(0, this.core - 1);
    this.notify();
    this.drain();
  }
  private drain() {
    if (this.core) return;
    for (const task of [...this.queue]) {
      if (this.leases.size >= 2) return;
      if (this.leases.has(task.source)) continue;
      this.queue.splice(this.queue.indexOf(task), 1);
      task.start();
    }
  }
  run(
    source: OptionalSource,
    key: string,
    client: SearchClient,
    request: SearchRequest,
  ): Promise<RunResult> {
    if (request.signal.aborted)
      return Promise.reject(new Error("Investigation cancelled."));
    let task = this.inflight.get(key);
    if (task?.controller.signal.aborted) {
      task = undefined;
    }
    if (!task) {
      let resolve!: (result: RunResult) => void,
        reject!: (error: unknown) => void;
      const promise = new Promise<RunResult>((yes, no) => {
        resolve = yes;
        reject = no;
      });
      const controller = new AbortController();
      task = {
        key,
        source,
        controller,
        consumers: new Set(),
        hasReachedCreating: false,
        promise,
        start: () => {},
      };
      const current = task;
      task.start = () => {
        if (controller.signal.aborted) {
          reject(new Error("Investigation cancelled."));
          return;
        }
        this.leases.set(source, current);
        this.notify();
        let creating = false;
        const release = () => {
          if (this.leases.get(source) !== current) return;
          this.leases.delete(source);
          this.unverified.delete(current);
          this.notify();
          this.drain();
        };
        Promise.resolve()
          .then(() =>
            client.search({
              ...request,
              optionalSource: source,
              signal: controller.signal,
              budget:
                source === "protocol_discovery"
                  ? { serverSeconds: 10, clientMilliseconds: 15000 }
                  : { serverSeconds: 30, clientMilliseconds: 35000 },
              onLifecycle: (event: SearchLifecycleEvent) => {
                if (event.state === "creating") {
                  creating = true;
                  current.hasReachedCreating = true;
                }
                if (event.state === "released") release();
                if (
                  event.state === "cleanup_unverified" &&
                  this.leases.get(source) === current
                ) {
                  this.unverified.add(current);
                  this.notify();
                }
                for (const consumer of [...current.consumers]) {
                  consumer.onLifecycle?.(event);
                }
              },
            }),
          )
          .then(
            (result) => {
              release();
              resolve(result);
            },
            (error) => {
              // Once creation may have reached the server, wait for SearchClient
              // lifecycle release (native acknowledgement or budgeted server expiry
              // bound via cleanup_unverified).
              if (!creating) release();
              reject(error);
            },
          );
      };
      this.inflight.set(key, task);
      this.queue.push(task);
      promise
        .finally(() => {
          if (this.inflight.get(key) === current) this.inflight.delete(key);
        })
        .catch(() => {});
    }
    const current = task;
    const consumer: PendingConsumer = {
      signal: request.signal,
      onLifecycle: request.onLifecycle,
    };
    current.consumers.add(consumer);
    if (current.hasReachedCreating) {
      request.onLifecycle?.({ state: "creating" });
    }
    return new Promise((resolve, reject) => {
      const abort = () => {
        current.consumers.delete(consumer);
        if (!current.consumers.size) {
          if (this.inflight.get(key) === current) this.inflight.delete(key);
          current.controller.abort();
          const index = this.queue.indexOf(current);
          if (index >= 0) {
            this.queue.splice(index, 1);
            current.start();
          }
        }
        reject(
          new Error(
            "Investigation cancelled; native cleanup may still be pending.",
          ),
        );
      };
      request.signal.addEventListener("abort", abort, { once: true });
      current.promise
        .then(resolve, reject)
        .finally(() => {
          request.signal.removeEventListener("abort", abort);
          current.consumers.delete(consumer);
        })
        .catch(() => {});
      this.drain();
    });
  }
}
export const optionalJobs = new OptionalJobBudget();
