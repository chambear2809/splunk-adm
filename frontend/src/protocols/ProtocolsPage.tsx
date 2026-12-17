import { scopeCoverageNotices } from "../multicast/flags";
import { investigateScope } from "../multicast/scopeOverview";
import { fingerprint } from "../data/evidence";
import { readMulticastConfiguration } from "../multicast/investigation";
import { scopeLink } from "../multicast/inputs";
import type { MulticastProfile } from "../multicast/contract";
import { discoverProtocols, type Discovery } from "./shared/discovery";
import type { DiscoveryCard } from "./shared/discoveryCatalog";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentType,
} from "react";
import { pageURL, URL_STATE_CHANGED } from "../app/urlState";
import type { SearchClient } from "../data/searchClient";
import {
  parseProtocolLink,
  protocolItemId,
  protocolLink,
  protocolScopeName,
  validateProtocolFilter,
  validateProtocolWindow,
  type ParsedProtocolLink,
} from "./inputs";
import { validateExtraMetricIds } from "./shared/metricCatalog";
import {
  lensById,
  PROTOCOL_LENSES,
  registeredProfileValidators,
} from "./registry";
import {
  MAX_WINDOW_SECONDS,
  sourceForLens,
  type ProtocolConfiguration,
  type ProtocolLensComponentProps,
  type ProtocolLensId,
  type ProtocolLensSummary,
  type ProtocolStatus,
} from "./shared/contract";
import { readProtocolConfiguration } from "./shared/runner";
import {
  loadProtocolTrafficMix,
  selectTrafficMixIndex,
  type TrafficMixResult,
} from "./shared/trafficMix";
import { ProtocolStateBanner, StatusChip } from "./shared/ui";
import "./protocols.css";

const HUB_STATUS_RANK: Record<ProtocolStatus, number> = {
  attention: 0,
  unknown: 1,
  ok: 2,
  none_observed: 3,
  not_covered: 4,
};

type HubSummary =
  | ProtocolLensSummary
  | { lens: "multicast"; status: ProtocolStatus; verdict: string };
function hubCardStatus(
  profiles: number,
  summary: HubSummary | undefined,
): ProtocolStatus {
  if (summary) return summary.status;
  return profiles > 0 ? "unknown" : "not_covered";
}

/** Registry order as tie-breaker; attention first, then unknown, ok, none_observed, not_covered. */
export function sortHubLenses<T extends { id: DiscoveryCard }>(
  lenses: readonly T[],
  configuredByLens: ReadonlyMap<DiscoveryCard, number>,
  summaries: Partial<Record<DiscoveryCard, HubSummary>>,
): T[] {
  return [...lenses].sort((a, b) => {
    const rankA =
      HUB_STATUS_RANK[
        hubCardStatus(configuredByLens.get(a.id) ?? 0, summaries[a.id])
      ];
    const rankB =
      HUB_STATUS_RANK[
        hubCardStatus(configuredByLens.get(b.id) ?? 0, summaries[b.id])
      ];
    if (rankA !== rankB) return rankA - rankB;
    return (
      lenses.findIndex((l) => l.id === a.id) -
      lenses.findIndex((l) => l.id === b.id)
    );
  });
}

export function hubLensVisible(opts: {
  title: string;
  summary: string;
  query: string;
  configured: boolean;
  coverage: "all" | "configured" | "suggested";
  suggested?: boolean;
  shortTitle?: string;
}): boolean {
  if (opts.coverage === "suggested" && !opts.suggested) return false;
  if (opts.coverage === "configured" && !opts.configured) return false;
  const needle = opts.query.trim().toLowerCase();
  if (!needle) return true;
  const haystack =
    `${opts.title} ${opts.summary} ${opts.shortTitle ?? ""}`.toLowerCase();
  return haystack.includes(needle);
}

export function namedAttentionVerdict(
  titles: readonly string[],
  checkedCount: number,
): string {
  const named =
    titles.length <= 3
      ? titles.join(", ")
      : `${titles.slice(0, 3).join(", ")}, and ${titles.length - 3} more`;
  return `${titles.length} of ${checkedCount} checked lenses need attention: ${named}.`;
}

export function hubSummaryVerdict(
  summaries: readonly HubSummary[],
  attentionTitles: readonly string[],
  configuredCount: number,
): string {
  if (attentionTitles.length)
    return namedAttentionVerdict(attentionTitles, summaries.length);
  const allHealthy =
    summaries.length > 0 &&
    summaries.every(
      (item) => item.status === "ok" || item.status === "none_observed",
    );
  if (allHealthy)
    return summaries.some((item) => item.status === "ok")
      ? summaries.length + " checked lenses reported no active exceptions."
      : summaries.length + " checked lenses observed no matching activity.";
  if (summaries.length > 0)
    return (
      summaries.length + " checked lenses have incomplete or unknown coverage."
    );
  return configuredCount > 0
    ? "Choose a lens below or run Check all."
    : "No protocol profiles configured yet.";
}

function defaultWindow() {
  const latest = Math.floor(Date.now() / 1000);
  return { earliest: latest - 900, latest };
}

export function hubSearchWindow(earliest?: number, latest?: number) {
  if (earliest === undefined || latest === undefined) return defaultWindow();
  return { earliest: Math.max(earliest, latest - MAX_WINDOW_SECONDS), latest };
}

function writeProtocolParams(parsed: ParsedProtocolLink) {
  if (typeof window === "undefined") return;
  try {
    const current = new URLSearchParams(location.search);
    const next = new URLSearchParams();
    if (current.has("mode")) next.set("mode", current.get("mode")!);
    if (parsed.lens || parsed.scope || parsed.earliest !== undefined) {
      protocolLink(parsed).forEach((value, key) => next.set(key, value));
    }
    const qs = next.toString();
    history.replaceState(
      null,
      "",
      `${location.pathname}${qs ? `?${qs}` : ""}${location.hash}`,
    );
    window.dispatchEvent(new Event(URL_STATE_CHANGED));
  } catch {
    /* Invalid parameters stay local until fixed. */
  }
}

/**
 * Applies a partial parameter update from an active protocol lens, validating
 * any incoming filter (e.g., from a Focus flow pivot) and clearing filter
 * fields cleanly when `{ filter: undefined }` is passed.
 */
export function applyProtocolParamPatch(
  current: ParsedProtocolLink,
  activeLensId: ProtocolLensId,
  activeScope: string,
  win: { earliest: number; latest: number },
  patch: Parameters<ProtocolLensComponentProps["onChangeParams"]>[0],
  now = Date.now() / 1000,
): ParsedProtocolLink {
  let nextFilter = current.filter;
  if ("filter" in patch) {
    if (!patch.filter) {
      nextFilter = undefined;
    } else {
      const sanitized: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(patch.filter)) {
        if (v === undefined || v === "" || v === false) continue;
        try {
          const single = validateProtocolFilter({ [k]: v });
          if (single && k in single) {
            sanitized[k] = single[k as keyof typeof single];
          }
        } catch {
          // Drop malformed pivot field rather than failing or injecting raw values
        }
      }
      nextFilter = Object.keys(sanitized).length
        ? validateProtocolFilter(sanitized)
        : undefined;
    }
  }
  const scope =
    patch.scope === undefined
      ? activeScope
      : (protocolScopeName(patch.scope) ?? activeScope);
  const nextWindowMode =
    "windowMode" in patch
      ? patch.windowMode === "metrics"
        ? "metrics"
        : undefined
      : current.windowMode;
  let nextWin = win;
  if (
    patch.earliest !== undefined ||
    patch.latest !== undefined ||
    "windowMode" in patch
  ) {
    const candidateLatest = patch.latest ?? win.latest;
    const rawEarliest = patch.earliest ?? win.earliest;
    // Only clamp down to MAX_WINDOW_SECONDS when transitioning OUT of metrics
    // mode; invalid window patches while already in events mode stay rejected.
    const leavingMetrics =
      current.windowMode === "metrics" && nextWindowMode !== "metrics";
    const candidateEarliest = leavingMetrics
      ? Math.max(rawEarliest, candidateLatest - MAX_WINDOW_SECONDS)
      : rawEarliest;
    try {
      nextWin = validateProtocolWindow(
        candidateEarliest,
        candidateLatest,
        now,
        nextWindowMode ?? "events",
      );
    } catch {
      // Keep the last valid window rather than dispatching an unbounded search
    }
  }
  let nextExtraMetrics = current.extraMetrics;
  if ("extraMetrics" in patch) {
    try {
      const ids = validateExtraMetricIds(activeLensId, patch.extraMetrics);
      nextExtraMetrics = ids.length ? ids : undefined;
    } catch {
      // Keep the last valid extra-metric selection
    }
  }
  return {
    lens: activeLensId,
    scope,
    earliest: nextWin.earliest,
    latest: nextWin.latest,
    ...(nextWindowMode ? { windowMode: nextWindowMode } : {}),
    view:
      patch.view === "overview" || patch.view === "matrix"
        ? patch.view
        : current.view,
    filter: nextFilter,
    ...(nextExtraMetrics?.length ? { extraMetrics: nextExtraMetrics } : {}),
    item:
      "item" in patch
        ? protocolItemId(patch.item)
          ? patch.item
          : undefined
        : current.item,
  };
}

export function ProtocolsPage({
  client,
  live,
  timezone,
  theme = "light",
}: {
  client?: SearchClient;
  live: boolean;
  timezone?: string;
  theme?: "light" | "dark";
}) {
  const [initialLink] = useState<{
    params: ParsedProtocolLink;
    error?: string;
  }>(() => {
    if (typeof location === "undefined")
      return { params: { view: "overview" } };
    try {
      return {
        params: parseProtocolLink(new URLSearchParams(location.search)),
      };
    } catch (error) {
      return {
        params: { view: "overview" },
        error:
          error instanceof Error ? error.message : "Invalid protocols link.",
      };
    }
  });
  const [linkError, setLinkError] = useState(initialLink.error);
  const [params, setParams] = useState<ParsedProtocolLink>(initialLink.params);
  const [fallbackWin] = useState(() => defaultWindow());
  const [config, setConfig] = useState<ProtocolConfiguration>({
    profiles: [],
    fingerprint: "",
  });
  const [configLoadedOnce, setConfigLoadedOnce] = useState(!live);
  const [configState, setConfigState] = useState<"loading" | "ready" | "error">(
    live ? "loading" : "ready",
  );
  const [configError, setConfigError] = useState<string>();
  const [configRevision, setConfigRevision] = useState(0);

  const [summaries, setSummaries] = useState<
    Partial<Record<DiscoveryCard, HubSummary>>
  >({});
  const [trafficMix, setTrafficMix] = useState<TrafficMixResult>();
  const [loadingMix, setLoadingMix] = useState(false);
  const [checkingAll, setCheckingAll] = useState(false);
  const checkAbort = useRef<AbortController | null>(null);
  const mixAbort = useRef<AbortController | null>(null);

  const [lensComponent, setLensComponent] =
    useState<ComponentType<ProtocolLensComponentProps>>();
  const [lensLoadError, setLensLoadError] = useState<string>();
  const [multicast, setMulticast] = useState<MulticastProfile[] | null>([]);
  const [hubQuery, setHubQuery] = useState("");
  const [hubFilter, setHubFilter] = useState<
    "all" | "configured" | "suggested"
  >("all");

  useEffect(() => {
    setSummaries({});
    setTrafficMix(undefined);
    setCheckingAll(false);
    setLoadingMix(false);
    return () => {
      checkAbort.current?.abort();
      mixAbort.current?.abort();
    };
  }, [
    client,
    live,
    config.fingerprint,
    params.scope,
    params.earliest,
    params.latest,
  ]);

  useEffect(() => {
    if (!live) {
      setConfig({ profiles: [], fingerprint: "" });
      setConfigState("ready");
      return;
    }
    const controller = new AbortController();
    setConfigState("loading");
    setConfigError(undefined);
    Promise.all([
      readProtocolConfiguration(
        registeredProfileValidators(),
        controller.signal,
      ),
      readMulticastConfiguration(controller.signal)
        .then((config) => config.profiles)
        .catch(() => null),
    ])
      .then(([loaded, mc]) => {
        if (!controller.signal.aborted) {
          setConfig(loaded);
          setMulticast(mc);
          setConfigLoadedOnce(true);
          setConfigState("ready");
          setSummaries({});
          setTrafficMix(undefined);
        }
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setConfigError(
            error instanceof Error
              ? error.message
              : "Protocol source configuration could not be read.",
          );
          setConfigState("error");
        }
      });
    return () => controller.abort();
  }, [live, configRevision]);

  const activeLens = params.lens ? lensById(params.lens) : undefined;

  useEffect(() => {
    setLensComponent(undefined);
    setLensLoadError(undefined);
    if (!activeLens) return;
    if (!activeLens.loadComponent) {
      setLensLoadError(
        `${activeLens.title} lens module is staged and not wired yet.`,
      );
      return;
    }
    let cancelled = false;
    activeLens
      .loadComponent()
      .then((comp) => {
        if (!cancelled) setLensComponent(() => comp);
      })
      .catch((error: unknown) => {
        if (!cancelled)
          setLensLoadError(
            error instanceof Error ? error.message : "Lens failed to load.",
          );
      });
    return () => {
      cancelled = true;
    };
  }, [activeLens]);

  const scopes = useMemo(
    () =>
      [
        ...new Set(
          [...config.profiles, ...(multicast ?? [])].map(
            (profile) => profile.scope,
          ),
        ),
      ].sort((a, b) => a.localeCompare(b)),
    [config.profiles, multicast],
  );

  const selectedScope =
    params.scope ?? (scopes.length === 1 ? scopes[0] : undefined);
  const needsScope =
    scopes.length > 0 && (!selectedScope || !scopes.includes(selectedScope));
  const configuredByLens = useMemo(() => {
    const counts = new Map<DiscoveryCard, number>();
    if (multicast?.some((p) => p.scope === selectedScope))
      counts.set("multicast", 1);
    for (const profile of config.profiles) {
      if (profile.scope !== selectedScope) continue;
      counts.set(profile.lens, (counts.get(profile.lens) ?? 0) + 1);
    }
    return counts;
  }, [config.profiles, multicast, selectedScope]);

  const [refresh, setRefresh] = useState(0);
  const scan = useMemo(
    () => ({
      ...hubSearchWindow(params.earliest, params.latest),
      scope: selectedScope,
      profiles: [...config.profiles, ...(multicast ?? [])],
      client,
      refresh,
      enabled: live && configState === "ready" && !activeLens && !needsScope,
    }),
    [
      params.earliest,
      params.latest,
      selectedScope,
      config.profiles,
      multicast,
      client,
      refresh,
      live,
      configState,
      activeLens,
      needsScope,
    ],
  );
  const [lastScan, setLastScan] = useState<{
    request: typeof scan;
    result: Discovery;
  }>();
  const discovery = lastScan?.request === scan ? lastScan.result : undefined;
  useEffect(() => {
    if (!scan.enabled || !scan.client) return;
    const controller = new AbortController();
    const finish = (result: Discovery) => {
      if (!controller.signal.aborted) setLastScan({ request: scan, result });
    };
    discoverProtocols(scan.client, scan, controller.signal)
      .then(finish)
      .catch(() => finish({ matches: new Map(), incomplete: true }));
    return () => controller.abort();
  }, [scan]);

  const openLens = useCallback(
    (lensId: ProtocolLensId) => {
      checkAbort.current?.abort();
      mixAbort.current?.abort();
      setLinkError(undefined);
      const win = hubSearchWindow(params.earliest, params.latest);
      const next: ParsedProtocolLink = {
        lens: lensId,
        scope: selectedScope,
        ...win,
        view: "overview",
      };
      setParams(next);
      writeProtocolParams(next);
    },
    [params.earliest, params.latest, selectedScope],
  );

  const backToHub = useCallback(() => {
    const next: ParsedProtocolLink = {
      view: "overview",
      scope: selectedScope,
      ...(params.earliest !== undefined && params.latest !== undefined
        ? hubSearchWindow(params.earliest, params.latest)
        : {}),
    };
    setParams(next);
    writeProtocolParams(next);
  }, [selectedScope, params.earliest, params.latest]);

  const handleLoadTrafficMix = useCallback(async () => {
    if (!client || !live || loadingMix) return;
    const scope = selectedScope;
    if (!scope) return;
    const win = hubSearchWindow(params.earliest, params.latest);
    mixAbort.current?.abort();
    const controller = new AbortController();
    mixAbort.current = controller;
    setLoadingMix(true);
    try {
      const mix = await loadProtocolTrafficMix(client, {
        configuration: config,
        scope,
        earliest: win.earliest,
        latest: win.latest,
        signal: controller.signal,
      });
      if (!controller.signal.aborted) setTrafficMix(mix);
    } catch {
      /* Aborted or handled by loadProtocolTrafficMix. */
    } finally {
      if (mixAbort.current === controller) {
        mixAbort.current = null;
        setLoadingMix(false);
      }
    }
  }, [
    client,
    config,
    live,
    loadingMix,
    selectedScope,
    params.earliest,
    params.latest,
  ]);

  /** Explicit operator action: runs configured lens summaries one at a time. */
  const handleCheckAll = useCallback(async () => {
    if (!client || !live || checkingAll) return;
    const scope = selectedScope;
    if (!scope) return;
    const win = hubSearchWindow(params.earliest, params.latest);
    const controller = new AbortController();
    checkAbort.current = controller;
    setSummaries({});
    setTrafficMix(undefined);
    setCheckingAll(true);
    try {
      if (selectTrafficMixIndex(config, scope, win)) {
        try {
          const mix = await loadProtocolTrafficMix(client, {
            configuration: config,
            scope,
            earliest: win.earliest,
            latest: win.latest,
            signal: controller.signal,
          });
          if (!controller.signal.aborted) setTrafficMix(mix);
        } catch {
          if (controller.signal.aborted) return;
        }
      }
      for (const lens of PROTOCOL_LENSES) {
        if (controller.signal.aborted) break;
        if (!lens.summarize || !configuredByLens.get(lens.id)) continue;
        try {
          const rawSummary = await lens.summarize(
            client,
            {
              version: 1,
              lens: lens.id,
              scope,
              earliest: win.earliest,
              latest: win.latest,
            },
            config,
            controller.signal,
          );
          const hasDegraded =
            rawSummary.capped ||
            rawSummary.outcomes.some(
              (o) =>
                o.state === "blocked" ||
                o.state === "unavailable" ||
                o.state === "partial",
            );
          const summary =
            hasDegraded && rawSummary.status === "ok"
              ? { ...rawSummary, status: "attention" as const }
              : hasDegraded && rawSummary.status === "none_observed"
                ? { ...rawSummary, status: "unknown" as const }
                : rawSummary;
          if (!controller.signal.aborted) {
            setSummaries((prev) => ({ ...prev, [lens.id]: summary }));
          }
        } catch {
          if (controller.signal.aborted) break;
          setSummaries((prev) => ({
            ...prev,
            [lens.id]: {
              lens: lens.id,
              status: "unknown",
              verdict: "Summary check failed.",
              checkedAt: Math.floor(Date.now() / 1000),
              capped: false,
              outcomes: [],
            },
          }));
        }
      }
      if (
        !controller.signal.aborted &&
        multicast &&
        configuredByLens.has("multicast")
      ) {
        let status: ProtocolStatus = "unknown";
        let verdict =
          "Multicast group check unavailable. Review the scope and Stream profiles.";
        try {
          const result = await investigateScope(
            client,
            { version: 1, scope, ...win },
            {
              profiles: multicast,
              fingerprint: await fingerprint([1, multicast]),
            },
            controller.signal,
          );
          const count = result.rows.length;
          const partial = result.profiles.some(
            (p) => p.outcome.state !== "complete" || p.droppedGroups > 0,
          );
          const flagged = result.rows.filter(
            (row) => row.flags.length > 0,
          ).length;
          const notices = scopeCoverageNotices(result.profiles);
          status =
            partial || notices.length > 0
              ? "unknown"
              : flagged
                ? "attention"
                : count
                  ? "ok"
                  : "none_observed";
          verdict = partial
            ? "Incomplete multicast evidence."
            : count + " groups observed · " + flagged + " flagged";
          if (notices.length) verdict += ". " + notices.join(" ");
        } catch {
          /* Do not infer inactivity when the overview is unavailable. */
        }
        if (!controller.signal.aborted)
          setSummaries((prev) => ({
            ...prev,
            multicast: { lens: "multicast", status, verdict },
          }));
      }
    } finally {
      if (checkAbort.current === controller) {
        checkAbort.current = null;
        setCheckingAll(false);
      }
    }
  }, [
    checkingAll,
    client,
    config,
    configuredByLens,
    multicast,
    live,
    selectedScope,
    params.earliest,
    params.latest,
  ]);

  const cancelCheckAll = useCallback(() => {
    checkAbort.current?.abort();
  }, []);

  const scopePicker = (
    <label className="pl-scope-field">
      <select
        aria-label="Routing scope"
        value={needsScope ? "" : selectedScope}
        onChange={(event) => {
          const next = { ...params, scope: event.target.value };
          setParams(next);
          writeProtocolParams(next);
        }}
      >
        {needsScope && (
          <option disabled value="">
            Choose routing scope
          </option>
        )}
        {scopes.map((scope) => (
          <option key={scope} value={scope}>
            {scope}
          </option>
        ))}
      </select>
    </label>
  );
  if (needsScope && configState === "ready") {
    return (
      <main className="pl-page" data-testid="protocols-scope">
        <header className="pl-header">
          <h1 className="pl-title">Protocols</h1>
          {scopePicker}
        </header>
        <p role="status">
          {params.scope
            ? "The requested scope has no configured profiles. Choose another routing scope."
            : "Choose a routing scope to view its protocol profiles."}
        </p>
      </main>
    );
  }
  if (activeLens) {
    const win =
      params.earliest && params.latest
        ? { earliest: params.earliest, latest: params.latest }
        : fallbackWin;
    const activeScope = selectedScope ?? "";
    if (configState === "error") {
      return (
        <main className="pl-page" data-testid="protocol-lens-config-error">
          <header className="pl-header">
            <div className="pl-header-left">
              <button type="button" className="pl-back-btn" onClick={backToHub}>
                ← Protocols
              </button>
              <h1 className="pl-title">{activeLens.title}</h1>
            </div>
          </header>
          <ProtocolStateBanner
            state="unavailable"
            reason={
              configError ?? "Protocol source configuration could not be read."
            }
            onAction={() => setConfigRevision((v) => v + 1)}
            actionLabel="Retry"
          />
        </main>
      );
    }
    if (lensComponent && (configState !== "loading" || configLoadedOnce)) {
      const Lens = lensComponent;
      const lensRenderKey = JSON.stringify([
        live,
        configRevision,
        config.fingerprint,
        activeLens.id,
        activeScope,
        win.earliest,
        win.latest,
        params.windowMode ?? "",
        params.filter ?? null,
        params.extraMetrics ?? [],
      ]);
      return (
        <Lens
          key={lensRenderKey}
          client={client}
          live={live}
          timezone={timezone}
          theme={theme}
          scope={activeScope}
          scopes={scopes}
          earliest={win.earliest}
          latest={win.latest}
          windowMode={params.windowMode}
          view={params.view}
          filter={params.filter}
          extraMetrics={params.extraMetrics}
          selectedItem={params.item}
          configuration={config}
          profileValidators={registeredProfileValidators()}
          onBackToHub={backToHub}
          onRefreshConfig={() => setConfigRevision((v) => v + 1)}
          onChangeParams={(patch) => {
            const next = applyProtocolParamPatch(
              params,
              activeLens.id,
              activeScope,
              win,
              patch,
            );
            setParams(next);
            writeProtocolParams(next);
          }}
        />
      );
    }
    return (
      <main className="pl-page" data-testid="protocol-lens-loading">
        <header className="pl-header">
          <div className="pl-header-left">
            <button type="button" className="pl-back-btn" onClick={backToHub}>
              ← Protocols
            </button>
            <h1 className="pl-title">{activeLens.title}</h1>
          </div>
        </header>
        <ProtocolStateBanner
          state={lensLoadError ? "unavailable" : "loading"}
          reason={lensLoadError ?? `Loading ${activeLens.title}…`}
          onAction={backToHub}
          actionLabel="Back to hub"
        />
      </main>
    );
  }

  const configuredCount = PROTOCOL_LENSES.filter(
    (lens) => (configuredByLens.get(lens.id) ?? 0) > 0,
  ).length;
  const checkedSummaries = Object.values(summaries).filter(
    (item): item is HubSummary => Boolean(item),
  );
  const attentionCount = checkedSummaries.filter(
    (item) => item.status === "attention",
  ).length;

  const mcConfigured = configuredByLens.has("multicast");
  const totalConfigured = configuredCount + Number(mcConfigured);
  const configured = (id: DiscoveryCard) => configuredByLens.has(id);
  const suggested = (id: DiscoveryCard) =>
    !configured(id) &&
    (id !== "multicast" || multicast !== null) &&
    !!discovery?.matches.get(id)?.length;
  const suggestions = [...(discovery?.matches.keys() ?? [])].filter(
    suggested,
  ).length;
  const hubStatus: ProtocolStatus =
    attentionCount > 0
      ? "attention"
      : checkedSummaries.length > 0 &&
          checkedSummaries.every(
            (item) => item.status === "ok" || item.status === "none_observed",
          )
        ? checkedSummaries.some((item) => item.status === "ok")
          ? "ok"
          : "none_observed"
        : totalConfigured > 0
          ? "unknown"
          : "not_covered";

  const cards = [
    ...PROTOCOL_LENSES,
    {
      id: "multicast" as const,
      title: "Multicast / IGMP",
      shortTitle: "IGMP",
      summary: "IGMP membership, forwarding tree, and multicast flow evidence.",
    },
  ];
  const attentionTitles = cards
    .filter((lens) => summaries[lens.id]?.status === "attention")
    .map((lens) => lens.title);
  const sortedLenses = checkingAll
    ? cards
    : sortHubLenses(cards, configuredByLens, summaries);
  const hubVerdict =
    totalConfigured === 0 ? (
      <>
        No protocol profiles configured for this scope. Review detected sources
        or open <a href={pageURL("setup")}>Admin → Setup</a>.
      </>
    ) : (
      hubSummaryVerdict(checkedSummaries, attentionTitles, totalConfigured)
    );
  const visibleLenses = sortedLenses.filter((lens) =>
    hubLensVisible({
      title: lens.title,
      summary: lens.summary,
      shortTitle: lens.shortTitle,
      query: hubQuery,
      configured: configured(lens.id),
      suggested: suggested(lens.id),
      coverage: hubFilter,
    }),
  );
  const mcParams = new URLSearchParams({ mode: live ? "live" : "demo" });
  if (mcConfigured && selectedScope) {
    try {
      scopeLink(
        {
          version: 1,
          scope: selectedScope,
          earliest: scan.earliest,
          latest: scan.latest,
        },
        "overview",
      ).forEach((v, k) => mcParams.set(k, v));
    } catch {
      /* A stale window must be reselected in the group view. */
    }
  }
  return (
    <main className="pl-page" data-testid="protocols-hub">
      <header className="pl-header" data-testid="protocol-header">
        <div className="pl-header-left">
          <h1 className="pl-title">Protocols</h1>
        </div>
        <div className="pl-header-controls">
          {scopes.length > 1 ? scopePicker : null}
          {checkingAll ? (
            <button
              type="button"
              className="pl-btn-secondary"
              onClick={cancelCheckAll}
            >
              Cancel
            </button>
          ) : totalConfigured > 0 ? (
            <button
              type="button"
              className="pl-btn-primary"
              disabled={!live || !client || loadingMix}
              title={
                !live
                  ? "Connect to Splunk to run live checks."
                  : "Run configured lens summary checks sequentially."
              }
              onClick={() => void handleCheckAll()}
            >
              Check all
            </button>
          ) : null}
          <input
            type="search"
            className="pl-hub-filter"
            aria-label="Filter protocol lenses"
            placeholder="Filter lenses…"
            value={hubQuery}
            onChange={(event) => setHubQuery(event.target.value)}
          />
          <div
            className="pl-hub-coverage"
            role="group"
            aria-label="Lens coverage"
          >
            <button
              type="button"
              className="pl-btn-secondary"
              aria-pressed={hubFilter === "all"}
              onClick={() => setHubFilter("all")}
            >
              All
            </button>
            <button
              type="button"
              className="pl-btn-secondary"
              aria-pressed={hubFilter === "configured"}
              onClick={() => setHubFilter("configured")}
            >
              Configured
            </button>
            {live && (
              <button
                type="button"
                className="pl-btn-secondary"
                aria-pressed={hubFilter === "suggested"}
                onClick={() => setHubFilter("suggested")}
              >
                Suggested{discovery ? " (" + suggestions + ")" : ""}
              </button>
            )}
          </div>
          <span className="pl-neutral-tag" data-pl-data="true">
            {totalConfigured}/{cards.length} configured
          </span>
        </div>
      </header>

      <section
        className={`pl-verdict pl-verdict-${hubStatus}`}
        data-testid="protocol-verdict"
      >
        <StatusChip
          status={hubStatus}
          label={
            hubStatus === "unknown" &&
            totalConfigured > 0 &&
            checkedSummaries.length === 0
              ? "Not checked"
              : undefined
          }
        />
        <p className="pl-verdict-text" data-pl-data="true">
          {hubVerdict}
        </p>
      </section>

      {scan.enabled && client && (
        <div className="pl-discovery">
          <span role="status">
            {!discovery
              ? "Checking Atlas sources…"
              : discovery.incomplete || multicast === null
                ? "Discovery incomplete. Some sources or settings could not be checked."
                : suggestions
                  ? "Review suggested profiles."
                  : "No new profile matches found."}{" "}
            {params.earliest === undefined
              ? "Last 15 minutes"
              : new Date(scan.earliest * 1000).toISOString() +
                " – " +
                new Date(scan.latest * 1000).toISOString()}{" "}
            · Mapped indexes across scopes. Verify scope and fields before
            enabling.
          </span>
          <button
            type="button"
            className="pl-btn-secondary"
            disabled={!discovery}
            onClick={() => {
              if (multicast === null) setConfigRevision((v) => v + 1);
              else setRefresh((v) => v + 1);
            }}
          >
            Rescan sources
          </button>
        </div>
      )}
      {linkError ? (
        <ProtocolStateBanner state="unavailable" reason={linkError} />
      ) : null}
      {configState === "error" && configError ? (
        <ProtocolStateBanner
          state="blocked"
          reason={configError}
          onAction={() => setConfigRevision((v) => v + 1)}
          actionLabel="Retry"
        />
      ) : null}

      {configuredCount > 0 ? (
        <section
          className="pl-traffic-mix"
          aria-label="Traffic and IPv4/IPv6 mix"
          data-testid="protocol-traffic-mix"
        >
          <div className="pl-traffic-mix-head">
            <span className="pl-traffic-mix-title">Traffic &amp; IP mix</span>
            <div className="pl-header-controls">
              {trafficMix ? (
                <StatusChip
                  status={trafficMix.status}
                  title={trafficMix.statusReason}
                />
              ) : null}
              <button
                type="button"
                className="pl-btn-secondary"
                disabled={!live || !client || loadingMix || checkingAll}
                onClick={() => void handleLoadTrafficMix()}
              >
                {loadingMix
                  ? "Loading…"
                  : trafficMix
                    ? "Refresh"
                    : "Load traffic mix"}
              </button>
            </div>
          </div>
          {trafficMix ? (
            <div className="pl-traffic-mix-body" data-pl-data="true">
              <p className="pl-traffic-mix-summary">{trafficMix.summary}</p>
              {trafficMix.topProtocols.length > 0 ? (
                <div className="pl-traffic-mix-chips">
                  {trafficMix.topProtocols.map((b) => (
                    <span key={b.id} className="pl-neutral-tag pl-mono">
                      {b.label} {b.sharePct}%
                    </span>
                  ))}
                  <span className="pl-neutral-tag pl-mono">
                    IPv4 {trafficMix.ipv4Pct}% · IPv6 {trafficMix.ipv6Pct}%
                  </span>
                </div>
              ) : null}
            </div>
          ) : null}
        </section>
      ) : null}

      <section
        className="pl-hub-grid"
        aria-label="Protocol lenses"
        data-testid="protocols-hub-grid"
      >
        {visibleLenses.map((lens) => {
          const id = lens.id;
          const summary = summaries[id];
          const isConfigured = configured(id);
          const unknown = id === "multicast" && multicast === null;
          const matches = discovery?.matches.get(id) ?? [];
          const status = unknown
            ? "unknown"
            : hubCardStatus(Number(isConfigured), summary);
          const label = summary
            ? undefined
            : unknown
              ? "Unavailable"
              : isConfigured
                ? "Not checked"
                : "Not covered";
          const body = (
            <>
              <span className="pl-hub-card-head">
                <span className="pl-hub-card-title">{lens.title}</span>
                {suggested(id) ? (
                  <span className="pl-neutral-tag">Source detected</span>
                ) : (
                  <StatusChip status={status} label={label} />
                )}
              </span>
              <span className="pl-hub-card-summary" data-pl-data="true">
                {lens.summary}
              </span>
              {summary && (
                <span className="pl-hub-card-verdict" data-pl-data="true">
                  {summary.verdict}
                </span>
              )}
              {matches.length > 0 && (
                <span className="pl-signal" data-pl-data="true">
                  {id === "agent_protocols" &&
                  matches[0].source === "otel:traces"
                    ? "Agent or MCP spans"
                    : matches[0].source}{" "}
                  · {matches[0].index}
                  {matches.length > 1 ? " +" + (matches.length - 1) : ""}
                </span>
              )}
            </>
          );
          return (
            <article
              key={id}
              className={
                "pl-hub-card" +
                (suggested(id)
                  ? " pl-suggested"
                  : !isConfigured
                    ? " pl-hub-card-unconfigured"
                    : "")
              }
            >
              {id === "multicast" ? (
                <a
                  className="pl-card-open"
                  id="multicast"
                  ref={(link) => {
                    if (
                      link &&
                      typeof location !== "undefined" &&
                      location.hash === "#multicast" &&
                      document.activeElement === document.body
                    )
                      link.focus();
                  }}
                  href={pageURL("multicast", mcParams)}
                  data-testid="protocol-card-multicast"
                >
                  {body}
                </a>
              ) : (
                <button
                  className="pl-card-open"
                  type="button"
                  data-testid={"protocol-card-" + id}
                  onClick={() => openLens(id)}
                >
                  {body}
                </button>
              )}
              {matches.length > 0 && (
                <details className="pl-profile-review">
                  <summary>
                    {suggested(id)
                      ? "Review suggested profile"
                      : "View detected sources"}
                  </summary>
                  <div data-pl-data="true">
                    <strong>
                      {id === "multicast" ? "Multicast" : sourceForLens(id)}
                    </strong>{" "}
                    ·{" "}
                    {selectedScope
                      ? "Verify scope " + selectedScope
                      : "Choose a routing scope"}
                    <ul>
                      {matches.map((m) => (
                        <li key={m.index + "/" + m.source}>
                          <code>{m.index}</code> · {m.source} ·{" "}
                          {m.count.toLocaleString()}{" "}
                          {m.source.startsWith("metric:")
                            ? "samples"
                            : "events"}
                          {id === "agent_protocols" && (
                            <div className="pl-kind">
                              Source kind{" "}
                              <code>
                                {m.source === "otel:traces"
                                  ? "otel_traces"
                                  : "stream_http"}
                              </code>
                            </div>
                          )}
                          {id === "multicast" && (
                            <div className="pl-kind">
                              Profile{" "}
                              <code>
                                {m.source === "stream:igmp"
                                  ? "multicast_igmp"
                                  : m.source === "stream:netflow"
                                    ? "multicast_netflow"
                                    : "multicast_nxos"}
                              </code>
                            </div>
                          )}
                        </li>
                      ))}
                    </ul>
                    Ask an administrator to verify the observer, fields and
                    validity window before enabling coverage.{" "}
                    <a href={pageURL("setup")}>Admin → Setup</a>
                  </div>
                </details>
              )}
            </article>
          );
        })}
        {visibleLenses.length === 0 ? (
          <div className="pl-hub-card" role="status">
            <div className="pl-hub-card-head">
              <span className="pl-hub-card-title">No matching lenses</span>
            </div>
            <p className="pl-hub-card-summary">
              {hubQuery.trim()
                ? `No protocol lenses match "${hubQuery.trim()}".`
                : hubFilter === "suggested"
                  ? discovery
                    ? "No suggestions in this view."
                    : "Checking sources…"
                  : "No configured protocol lenses in this view."}
            </p>
            <div>
              <button
                type="button"
                className="atlas-btn-secondary"
                onClick={() => {
                  setHubQuery("");
                  setHubFilter("all");
                }}
              >
                Clear filter
              </button>
            </div>
          </div>
        ) : null}
      </section>
    </main>
  );
}
