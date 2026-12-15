import * as React from "react";
import * as jsxRuntime from "react/jsx-runtime";
import { createStaticURL } from "@splunk/splunk-utils/url";
import {
  isSafeIdentifier,
  pageURL,
  parseUrlState,
  stateParams,
} from "../app/urlState";
import { validateIndexName } from "../data/deploymentHealth";
import { fingerprint, isObject, literal } from "../data/evidence";
import {
  SearchAccessDeniedError,
  requireNoSearchErrors,
} from "../data/searchClient";
import type { AgentsPage } from "./AgentsPage";

type Ui = { assetVersion: string; AgentsPage: typeof AgentsPage };
type Runtime = typeof globalThis & {
  ApplicationAtlasAgents?: Ui;
  __AtlasAgentsHost?: { assetVersion: string };
};

let pending: Promise<typeof AgentsPage> | undefined;

function assetUrl(file: "pages/agents.js" | "agents.css") {
  const url = new URL(createStaticURL(`app/splunk_adm/${file}`), location.href);
  if (
    url.origin !== location.origin ||
    !url.pathname.endsWith(`/app/splunk_adm/${file}`)
  )
    throw new Error("The Agents asset origin could not be verified.");
  url.searchParams.set("v", __ADM_AGENTS_ASSET_VERSION__);
  return url.href;
}

export function agentsHost(version: string) {
  return Object.freeze({
    assetVersion: version,
    react: React,
    jsxRuntime,
    urlState: { isSafeIdentifier, pageURL, parseUrlState, stateParams },
    deploymentHealth: { validateIndexName },
    evidence: { fingerprint, isObject, literal },
    searchClient: { SearchAccessDeniedError, requireNoSearchErrors },
  });
}

export async function loadAgentsPage() {
  if (!__ADM_SPLUNK_BUILD__) return (await import("./AgentsPage")).AgentsPage;
  if (pending) return pending;
  const runtime = globalThis as Runtime;
  const version = __ADM_AGENTS_ASSET_VERSION__;
  if (
    runtime.__AtlasAgentsHost &&
    runtime.__AtlasAgentsHost.assetVersion !== version
  )
    throw new Error(
      "The Agents host belongs to a different app version. Reload the page.",
    );
  if (!runtime.__AtlasAgentsHost)
    Object.defineProperty(runtime, "__AtlasAgentsHost", {
      value: agentsHost(version),
    });
  pending = new Promise<typeof AgentsPage>((resolve, reject) => {
    const script = document.createElement("script");
    const style = document.createElement("link");
    let loaded = 0;
    let settled = false;
    const finish = (failed: boolean) => {
      if (settled || (!failed && ++loaded < 2)) return;
      settled = true;
      clearTimeout(timer);
      script.onload = script.onerror = style.onload = style.onerror = null;
      const ui = runtime.ApplicationAtlasAgents;
      if (
        !failed &&
        ui?.assetVersion === version &&
        typeof ui.AgentsPage === "function"
      )
        resolve(ui.AgentsPage);
      else {
        script.remove();
        style.remove();
        reject(
          new Error(
            "Agents assets are unavailable or from a different app version.",
          ),
        );
      }
    };
    const timer = setTimeout(() => finish(true), 10000);
    script.async = true;
    style.rel = "stylesheet";
    script.onload = style.onload = () => finish(false);
    script.onerror = style.onerror = () => finish(true);
    try {
      script.src = assetUrl("pages/agents.js");
      style.href = assetUrl("agents.css");
      document.head.append(style, script);
    } catch {
      finish(true);
    }
  }).catch((error: unknown) => {
    pending = undefined;
    throw error;
  });
  return pending;
}

export function AgentsLazyPage(props: React.ComponentProps<typeof AgentsPage>) {
  const [page, setPage] = React.useState<typeof AgentsPage>();
  const [error, setError] = React.useState<string>();
  const [revision, setRevision] = React.useState(0);
  React.useEffect(() => {
    let cancelled = false;
    loadAgentsPage()
      .then((component) => {
        if (!cancelled) setPage(() => component);
      })
      .catch((reason: unknown) => {
        if (!cancelled)
          setError(
            reason instanceof Error ? reason.message : "Agents could not load.",
          );
      });
    return () => {
      cancelled = true;
    };
  }, [revision]);
  if (page) return React.createElement(page, props);
  if (error)
    return (
      <main role="alert">
        <p>{error}</p>
        <button
          type="button"
          onClick={() => {
            setError(undefined);
            setRevision((value) => value + 1);
          }}
        >
          Retry
        </button>
      </main>
    );
  return <main role="status">Loading agent dependency map…</main>;
}
