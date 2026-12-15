import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import styled from "styled-components";
import useSplunkThemeExport from "@splunk/themes/useSplunkTheme";
import { toolkitDefault } from "./interop";
import {
  pageURL,
  SECTION_OF,
  URL_STATE_CHANGED,
  type Page,
  type Section,
} from "./urlState";
import type { SearchClient } from "../data/searchClient";
import { healthIndicator, useHealthStatus } from "../data/healthStatus";
import { NarrowAtlas } from "./mountWidth";
import { ErrorBoundary } from "./ErrorBoundary";
import { QuickJump } from "./QuickJump";
import { CloudRbacBanner } from "./CloudRbacBanner";
import { navigationParams as sharedNavigationParams } from "./navigationParams";
import { splunkCaseClient } from "../investigations/caseClient";

const useSplunkTheme = toolkitDefault(useSplunkThemeExport);
const Root = styled.div`
  background: var(--adm-page);
  color: var(--adm-ink);
  /* Fill the viewport so the page background never stops mid-page. */
  min-height: max(600px, 100vh);
  font-family: inherit;
  &&& :is(h1, h2, h3, h4, p, label, legend, th, td) {
    color: inherit;
  }
  &&& :is(h1, h2, h3, h4, p) {
    font-family: inherit;
  }
`;
const NAV: [Section, Page, string][] = [
  ["explore", "applications", "Explore"],
  ["cases", "cases", "Cases"],
  ["map", "map", "Map"],
  ["protocols", "protocols", "Protocols"],
  ["agents", "agents", "Agents"],
  ["admin", "setup", "Admin"],
];

/** Toolkit theme values also feed the existing SVG map's scoped CSS tokens. */
export function Shell({
  page,
  children,
  live,
}: {
  page: Page;
  children: ReactNode;
  client?: SearchClient;
  live?: boolean;
}) {
  const shell = useRef<HTMLDivElement>(null);
  const notice = useRef<HTMLParagraphElement>(null);
  const pageFocus = useRef(false);
  const focusBeforePointer = useRef(false);
  const [narrow, setNarrow] = useState(false);
  useEffect(() => {
    const root = shell.current;
    if (!root) return;
    // Document capture clears foreign/nav focus; React capture below marks
    // page-owned portals too, even when their DOM is mounted under body.
    const clearFocus = () => {
      pageFocus.current = false;
    };
    const pointerDown = () => {
      focusBeforePointer.current = pageFocus.current;
      pageFocus.current = false;
    };
    document.addEventListener("focusin", clearFocus, true);
    document.addEventListener("pointerdown", pointerDown, true);
    const observer = new ResizeObserver(([entry]) => {
      const next = entry.contentRect.width < 320;
      if (next && pageFocus.current) notice.current?.focus();
      setNarrow(next);
    });
    observer.observe(root);
    return () => {
      observer.disconnect();
      document.removeEventListener("focusin", clearFocus, true);
      document.removeEventListener("pointerdown", pointerDown, true);
    };
  }, []);
  const [search, setSearch] = useState(() =>
    typeof location === "undefined" ? "" : location.search,
  );
  const [casesAvailable, setCasesAvailable] = useState(false);
  useEffect(() => {
    const sync = () => setSearch(location.search);
    window.addEventListener(URL_STATE_CHANGED, sync);
    window.addEventListener("popstate", sync);
    sync();
    return () => {
      window.removeEventListener(URL_STATE_CHANGED, sync);
      window.removeEventListener("popstate", sync);
    };
  }, []);
  useEffect(() => {
    if (!live) {
      setCasesAvailable(false);
      return;
    }
    const controller = new AbortController();
    splunkCaseClient()
      .capabilities(controller.signal)
      .then(
        (capabilities) => {
          if (!controller.signal.aborted)
            setCasesAvailable(capabilities.available);
        },
        () => {
          if (!controller.signal.aborted) setCasesAvailable(false);
        },
      );
    return () => controller.abort();
  }, [live]);
  const showCases = casesAvailable || (!__ADM_SPLUNK_BUILD__ && !live);
  const navigationParams = (target: Page) =>
    sharedNavigationParams(search, page, target);
  const t = useSplunkTheme();
  const dark = t.colorScheme === "dark";
  const tokens = {
    fontFamily: t.fontFamily,
    fontSize: t.fontSize,
    "--adm-page": t.backgroundColorPage,
    "--adm-surface": t.backgroundColorSection,
    "--adm-card": t.backgroundColorSection,
    "--adm-card-head": t.backgroundColorPage,
    "--adm-card-border": t.borderColor,
    "--adm-line": t.borderColorWeak,
    "--adm-ink": t.contentColorDefault,
    "--adm-ink-2": t.contentColorMuted,
    "--adm-muted": t.contentColorMuted,
    "--adm-link": t.contentColorLink,
    "--adm-focus": t.contentColorLink,
    "--adm-select-ring": t.contentColorDefault,
    "--adm-select-bg": dark ? "#1c2e46" : "#e8f0fb",
    "--adm-warn-ink": dark ? "#ffd27a" : "#7a4a00",
    "--adm-warn-bg": dark ? "#3a2c0c" : "#fff2d6",
    "--adm-warn-icon": dark ? "#fab219" : "#b26b00",
    "--adm-ok-ink": dark ? "#8fe0a8" : "#0f5f2f",
    "--adm-ok-bg": dark ? "#12301d" : "#e3f4e8",
    "--adm-error-bg": dark ? "#3b1616" : "#fdecec",
    "--adm-error-ink": dark ? "#ffb4b4" : "#8a1f1f",
    "--adm-shadow": dark
      ? "0 1px 2px rgba(0, 0, 0, 0.4), 0 8px 24px rgba(0, 0, 0, 0.45)"
      : "0 1px 2px rgba(11, 11, 11, 0.06), 0 8px 24px rgba(11, 11, 11, 0.08)",
  } as CSSProperties;
  const health = useHealthStatus();
  const indicator = healthIndicator(
    health?.report,
    // A background refresh keeps showing the last completed assessment.
    !!health?.busy && !health.report,
    health?.error,
    live ?? false,
  );
  const indicatorLabel = {
    unknown: "Health status unknown",
    loading: "Checking pipeline health",
    error: "Pipeline health check failed",
    healthy: "Pipeline health available",
    attention: "Pipeline health needs review",
  }[indicator];
  return (
    <Root
      ref={shell}
      className="atlas"
      data-atlas-theme={t.colorScheme}
      style={tokens}
    >
      <nav className="atlas-nav" aria-label="Application Atlas">
        <strong>Application Atlas</strong>
        {NAV.filter(([, , label]) => label !== "Cases" || showCases).map(
          ([section, target, label]) => (
            <a
              key={section}
              href={pageURL(target, navigationParams(target))}
              aria-current={SECTION_OF[page] === section ? "page" : undefined}
            >
              {label}
            </a>
          ),
        )}
        <QuickJump
          search={search}
          disabled={narrow}
          casesAvailable={showCases}
        />
        <span className="atlas-nav-spacer" />
        <a
          className={`health-status health-${indicator}`}
          href={pageURL("data_health", navigationParams("data_health"))}
          title={indicatorLabel}
          aria-label={indicatorLabel}
        >
          <span aria-hidden="true">●</span> Health
        </a>
        <a
          className="atlas-help-link"
          href={pageURL("help")}
          aria-label="Help"
          title="Help"
          aria-current={page === "help" ? "page" : undefined}
        >
          ?
        </a>
      </nav>
      <p
        ref={notice}
        className="atlas-width-notice"
        role="status"
        tabIndex={-1}
      >
        This view needs more room. Widen the browser window to use Application
        Atlas.
      </p>
      {health?.error?.includes("HTTP 403") && (
        <CloudRbacBanner capability="adm_viewer" message={health.error} />
      )}
      <NarrowAtlas.Provider value={narrow}>
        <div
          className="atlas-page-content"
          onFocusCapture={() => {
            pageFocus.current = true;
          }}
          onPointerDownCapture={() => {
            pageFocus.current = focusBeforePointer.current;
          }}
        >
          <ErrorBoundary label="This page">{children}</ErrorBoundary>
        </div>
      </NarrowAtlas.Provider>
    </Root>
  );
}
