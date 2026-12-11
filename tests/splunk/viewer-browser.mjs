// Browser qualification for the search-only viewer. Credentials are supplied
// through the environment and are never written to stdout or evidence.
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const require = createRequire(new URL("../../package.json", import.meta.url));
const { chromium, expect } = require("@playwright/test");
const { activation } = require("./research/cisco-pipeline-interface.json");
const contractSelectors = activation.cutover_selectors.map(({ name }) => name);
// Map graph reads go through the reader wrapper (which expands adm_graph).
const GRAPH_SEARCH = /`adm_(application_graph_read|graph)\(/;

async function documentMetadata(
  page,
  targetURL,
  metadataPaths,
  safePath,
  navigate,
  timeout = 90000,
) {
  if (!metadataPaths.length) return [await navigate(), []];
  const target = new URL(targetURL);
  let committed = false;
  let rejectObservation;
  const interrupted = new Promise((_, reject) => {
    rejectObservation = reject;
  });
  const pending = metadataPaths.map(([name, suffix]) => {
    let capture;
    const request = new Promise((resolve) => {
      capture = resolve;
    });
    return { name, suffix, capture, request, captured: false };
  });
  const onCommit = (frame) => {
    if (frame !== page.mainFrame()) return;
    if (committed) {
      const next = new URL(frame.url());
      if (next.origin === target.origin && next.pathname === target.pathname)
        return;
      rejectObservation(
        new Error("Metadata document navigated before completion."),
      );
      return;
    }
    committed = frame.url() === target.href;
  };
  const onRequest = (request) => {
    if (!committed || request.frame() !== page.mainFrame()) return;
    if (request.method() !== "GET") return;
    const url = new URL(request.url());
    if (url.origin !== target.origin) return;
    const path = decodeURIComponent(url.pathname);
    const item = pending.find(
      (candidate) =>
        !candidate.captured &&
        path.endsWith(`/servicesNS/nobody/splunk_adm${candidate.suffix}`),
    );
    if (item) {
      item.captured = true;
      item.capture(request);
    }
  };
  // Register synchronously before navigation: the commit event selects the new
  // document before its first request. Responses from Applications' in-flight
  // health check belong to the outgoing document and must never be consumed.
  page.on("framenavigated", onCommit);
  page.on("request", onRequest);
  const timer = setTimeout(
    () => rejectObservation(new Error("Metadata requests timed out.")),
    timeout,
  );
  try {
    const metadata = Promise.all(
      pending.map(async ({ name, request }) => {
        const response = await (await request).response();
        if (!response)
          throw new Error(`Metadata request has no response: ${name}.`);
        return {
          name,
          status: response.status(),
          path: safePath(response.url()),
          ...(name === "settings" ? { snapshot: await response.json() } : {}),
        };
      }),
    );
    return await Promise.race([
      Promise.all([navigate(), metadata]),
      interrupted,
    ]);
  } finally {
    clearTimeout(timer);
    page.off("framenavigated", onCommit);
    page.off("request", onRequest);
  }
}

const BASE = `http://127.0.0.1:${Number(process.env.ADM_LAB_WEB_PORT || 8000)}`;
const { ADM_VIEWER_USER: user, ADM_VIEWER_PASS: pass } = process.env;
const [earliest, latest, expectedNodes, timezone] = process.argv.slice(2);
if (!user || !pass) throw new Error("viewer credentials missing from env");

const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({
    acceptDownloads: true,
    viewport: { width: 1400, height: 1000 },
  });
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const page = await context.newPage();
  const safePath = (url) =>
    new URL(url).pathname
      .replaceAll(encodeURIComponent(user), "[viewer]")
      .replaceAll(user, "[viewer]");
  const consoleErrors = [];
  const failures = [];
  const searchRequests = [];
  const searchPayloads = [];
  const searchDispatches = [];
  const atlasScripts = [];
  page.on("console", (message) => {
    if (message.type() === "error")
      consoleErrors.push(message.text().slice(0, 300));
  });
  page.on("pageerror", (error) =>
    consoleErrors.push(
      `pageerror: ${(error.stack || String(error)).slice(0, 1200)}`,
    ),
  );
  page.on("request", (request) => {
    if (
      /\/search\/(v2\/)?jobs\/?$/.test(new URL(request.url()).pathname) &&
      request.method() === "POST"
    ) {
      const params = new URLSearchParams(request.postData() || "");
      searchDispatches.push({ search: params.get("search") || "" });
    }
  });
  page.on("response", (response) => {
    const url = response.url();
    if (response.status() >= 400)
      failures.push({ status: response.status(), path: safePath(url) });
    if (
      /\/search\/(v2\/)?jobs\/?$/.test(new URL(url).pathname) &&
      response.request().method() === "POST"
    ) {
      searchRequests.push({
        status: response.status(),
        path: safePath(url),
      });
      const body = response.request().postData() || "";
      const params = new URLSearchParams(body);
      searchPayloads.push({
        status: response.status(),
        earliest: params.get("earliest_time"),
        latest: params.get("latest_time"),
        search: params.get("search") || "",
        scopeOptions: body.includes("adm_scope_options"),
      });
    }
    if (
      response.request().resourceType() === "script" &&
      url.includes("splunk_adm")
    ) {
      atlasScripts.push({
        status: response.status(),
        path: safePath(url),
      });
    }
  });

  await page.goto(`${BASE}/en-US/account/login`);
  await page.locator('input[name="username"]').fill(user);
  await page.locator('input[name="password"]').fill(pass);
  if ((await page.locator('input[name="username"]').inputValue()) !== user) {
    throw new Error("username field did not retain its value");
  }
  await Promise.all([
    page.waitForURL((url) => !url.pathname.includes("/account/login"), {
      timeout: 30000,
    }),
    page.locator('input[type="submit"], button[type="submit"]').first().click(),
  ]);
  process.stdout.write(
    JSON.stringify({ login: "ok", url: new URL(page.url()).pathname }) + "\n",
  );

  async function routeEvidence(path, heading) {
    const response = await page.goto(`${BASE}${path}`, {
      waitUntil: "domcontentloaded",
    });
    const body = (await page.locator("body").innerText()).slice(0, 1000);
    let headingPresent = null;
    if (heading) {
      try {
        await page
          .getByRole("heading", { name: heading, exact: true })
          .waitFor({ state: "visible", timeout: 60000 });
        headingPresent = true;
      } catch {
        headingPresent = false;
      }
    }
    return {
      path,
      status: response?.status() ?? null,
      finalPath: new URL(page.url()).pathname,
      loginRedirect: new URL(page.url()).pathname.includes("/account/login"),
      notFound: /(?:page|view|app)\s+not found|could not be found/i.test(body),
      headingPresent,
    };
  }

  async function chooseScope(label, value) {
    const control = page.getByRole("combobox", { name: label }).first();
    await control.waitFor({ state: "visible", timeout: 60000 });
    const tag = await control.evaluate((element) => element.tagName);
    if (tag === "SELECT") {
      await control
        .selectOption({ label: value })
        .catch(() => control.selectOption(value));
      return;
    }
    await control.click();
    await control.fill("");
    const option = page
      .getByRole("option", { name: value, exact: true })
      .last();
    if (await option.count()) {
      await option.click();
      return;
    }
    await control.fill(value);
    await control.press("Enter");
  }

  /** One-row map header overflow: Changes, Saved views, Legend, Export, settings, help. */
  async function more(item) {
    const menu = page.getByRole("region", {
      name: "More actions",
      exact: true,
    });
    if (!(await menu.count()))
      await page
        .getByRole("button", { name: "More actions", exact: true })
        .click();
    await menu.getByRole("button", { name: item, exact: true }).click();
  }

  async function waitForSearch(after, timeout = 60000) {
    const deadline = Date.now() + timeout;
    while (
      !searchPayloads
        .slice(after)
        .some((item) => GRAPH_SEARCH.test(item.search)) &&
      Date.now() < deadline
    ) {
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    return searchPayloads
      .slice(after)
      .find((item) => GRAPH_SEARCH.test(item.search));
  }

  const rl = createInterface({ input: process.stdin });
  for await (const line of rl) {
    const [command, theme] = line.trim().split(/\s+/);
    if (command === "quit") break;
    if (command !== "theme") continue;
    const evidence = { theme };
    let stage = "live map";
    let catalogSearchStart = null;
    try {
      consoleErrors.length = 0;
      failures.length = 0;
      searchRequests.length = 0;
      atlasScripts.length = 0;
      let demoRequests = 0;
      await page.route("**/demo/*.json", (route) => {
        demoRequests += 1;
        void route.abort();
      });
      stage = "unscoped live map";
      const beforeUnscoped = searchPayloads.length;
      await routeEvidence("/en-US/app/splunk_adm/map?mode=live");
      await expect(
        page.getByRole("combobox", { name: "Environment", exact: true }),
      ).toBeEnabled({ timeout: 150000 });
      await expect(
        page.getByRole("heading", { name: "Choose an application to map" }),
      ).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Build map" }),
      ).toBeDisabled();
      expect(
        searchPayloads
          .slice(beforeUnscoped)
          .filter((request) => GRAPH_SEARCH.test(request.search)),
      ).toHaveLength(0);
      evidence.unscopedLiveMap = { graphSearches: 0, requiresScope: true };
      stage = "live map";
      const map = await routeEvidence(
        `/en-US/app/splunk_adm/map?mode=live&earliest=${encodeURIComponent(earliest)}&latest=${encodeURIComponent(latest)}&service=frontend&environment=demo&cluster=demo-cluster&namespace=shop`,
      );
      evidence.mapRoute = map;
      const root = page.locator("#atlas-root");
      await root.waitFor({ timeout: 60000 });
      const adm = root.locator(".adm");
      await adm.waitFor({ timeout: 60000 });
      await root
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      await adm
        .locator(".scope-service")
        .filter({ hasText: "frontend" })
        .waitFor({ timeout: 150000 });
      const text = await adm.innerText();
      evidence.mounted = await root.getAttribute("data-mounted");
      evidence.theme = await page
        .locator(".atlas")
        .getAttribute("data-atlas-theme");
      evidence.themeOk = evidence.theme === theme;
      evidence.timezone = await adm.getAttribute("data-timezone");
      evidence.timezoneOk = evidence.timezone === timezone;
      // The scoped map shows a one-row header; scope fields live in the
      // Scope popover.
      const scopeButton = adm.getByRole("button", {
        name: "Scope",
        exact: true,
      });
      if ((await scopeButton.getAttribute("aria-expanded")) !== "true")
        await scopeButton.click();
      evidence.scopeFieldStyle = await page
        .getByRole("combobox", { name: "Environment", exact: true })
        .evaluate((element) => {
          const style = getComputedStyle(element);
          return {
            background: style.backgroundColor,
            color: style.color,
            border: style.borderTopWidth,
            shadow: style.boxShadow,
          };
        });
      if ((await scopeButton.getAttribute("aria-expanded")) === "true")
        await scopeButton.click();
      evidence.scopeService = await adm.locator(".scope-service").innerText();
      evidence.scopeDims = await adm.locator(".scope-dims").innerText();
      evidence.notLoaded = text.includes("Splunk · not loaded");
      evidence.incompleteWindow = text.includes("Incomplete window");
      evidence.cards = await adm.locator("[data-hit]").count();
      evidence.expectedNodes = Number(expectedNodes);
      evidence.nodeCount = Number(await adm.getAttribute("data-node-count"));
      evidence.edgeCount = Number(await adm.getAttribute("data-edge-count"));
      evidence.cardsPresent = evidence.cards > 0;
      await root.screenshot({ path: `dist/atlas-live-${theme}.png` });
      evidence.nodesOk = evidence.nodeCount === Number(expectedNodes);
      evidence.demoRequests = demoRequests;

      stage = "map readability";
      // One-row map header: Legend is in More actions, filters in a panel.
      if (await adm.getByRole("region", { name: "Map legend" }).count())
        throw new Error("Legend should start closed");
      await adm
        .getByRole("button", { name: "More actions", exact: true })
        .click();
      await adm
        .getByRole("region", { name: "More actions", exact: true })
        .getByRole("button", { name: "Legend", exact: true })
        .click();
      await adm.getByRole("region", { name: "Map legend" }).waitFor();
      await adm
        .getByRole("button", { name: "Close legend", exact: true })
        .click();
      await adm.getByRole("button", { name: /^Filters/ }).click();
      await adm
        .getByRole("region", { name: "Filters", exact: true })
        .getByLabel("Filter identity", { exact: true })
        .selectOption("unknown");
      await adm.locator(".atlas-filter-status").waitFor();
      if (
        !(await adm.locator(".atlas-filter-status").innerText()).includes(
          "Findings and exports use the full map",
        )
      )
        throw new Error("Missing filter scope explanation");
      await adm
        .getByRole("button", { name: "Close filters", exact: true })
        .click();
      await adm
        .getByRole("button", { name: "Clear filters and focus", exact: true })
        .first()
        .click();
      stage = "focus selection";
      const focusSearch = adm.getByLabel(
        "Highlight by name, IP, EPG, port or device",
      );
      await focusSearch.fill("frontend");
      await focusSearch.press("Enter");
      await adm
        .getByRole("button", { name: "Service frontend", exact: true })
        .click();
      await focusSearch.fill("");
      await adm
        .getByLabel("Focus around selected card", { exact: true })
        .selectOption("1");
      await adm.locator(".atlas-filter-status").waitFor();
      await root.screenshot({ path: `dist/atlas-phase6-focus-${theme}.png` });
      await adm
        .getByRole("button", { name: "Clear filters and focus", exact: true })
        .first()
        .click();
      await adm
        .getByRole("button", { name: "Clear selection", exact: true })
        .click();
      stage = "phase7 emphasis and inspector";
      await focusSearch.fill("frontend");
      await focusSearch.press("Enter");
      await adm
        .getByRole("button", { name: "Service frontend", exact: true })
        .click();
      await adm.locator(".atlas-emphasis-banner").waitFor();
      await expect(
        adm.getByRole("heading", { name: "Service health evidence" }),
      ).toBeVisible();
      evidence.serviceHealthEntry = true;
      const fullName = await adm
        .locator(".atlas-inspector-title h2")
        .textContent();
      await adm.locator(".atlas-inspector-title summary").click();
      await adm
        .getByRole("button", { name: "Copy full name", exact: true })
        .click();
      if (
        (await page.evaluate(() => navigator.clipboard.readText())) !== fullName
      )
        throw new Error("Inspector name copy mismatch");
      await root.screenshot({
        path: `dist/atlas-phase7-inspector-${theme}.png`,
      });
      await adm
        .locator(".atlas-emphasis-banner")
        .getByRole("button", { name: "Clear", exact: true })
        .click();
      await adm.locator(".atlas-emphasis-banner").waitFor({ state: "hidden" });
      if (await focusSearch.inputValue())
        throw new Error("Highlight was not cleared");
      stage = "phase7 path tabs";
      await adm.getByRole("button", { name: "Table", exact: true }).click();
      await adm
        .locator(".table-view table")
        .first()
        .locator("tbody button")
        .first()
        .click();
      if (await adm.locator(".path-strip").count())
        throw new Error("Path strip leaked into Table");
      await adm
        .getByRole("button", { name: "Show candidate path", exact: true })
        .click();
      await adm.locator(".path-strip").waitFor();
      await adm.getByRole("button", { name: "Devices", exact: true }).click();
      await adm.locator(".path-strip").waitFor({ state: "hidden" });
      await adm
        .getByRole("button", { name: "Show candidate path", exact: true })
        .click();
      await adm
        .getByRole("button", { name: "Clear selection", exact: true })
        .click();
      evidence.phase7 = { emphasis: true, copyName: true, pathTabs: true };
      evidence.readability = {
        filters: true,
        focus: true,
        legendCollapsed: true,
      };

      stage = "scope controls";
      const beforeBuild = searchPayloads.length;
      // Scope fields are in the Scope popover of the one-row header.
      const scopeToggle = adm.getByRole("button", {
        name: "Scope",
        exact: true,
      });
      if ((await scopeToggle.getAttribute("aria-expanded")) !== "true")
        await scopeToggle.click();
      await chooseScope("Environment", "demo");
      await chooseScope("Cluster", "demo-cluster");
      await chooseScope("Namespace", "shop");
      await chooseScope("Service", "frontend");
      const timeRange = page.getByLabel("Time range").first();
      await timeRange.waitFor({ state: "visible", timeout: 60000 });
      evidence.timezonePicker = {
        name:
          (await timeRange.getAttribute("data-zone-name")) ??
          (await timeRange.getAttribute("data-atlas-timezone-name")),
        offset: Number(
          (await timeRange.getAttribute("data-atlas-timezone-offset")) ?? "NaN",
        ),
      };
      const timeTag = await timeRange.evaluate((element) => element.tagName);
      if (timeTag === "SELECT") {
        await timeRange.selectOption("-1h");
      } else {
        await timeRange.getByRole("button").click();
        await page
          .locator('[data-test="time-range-dialog"]')
          .screenshot({ path: `dist/atlas-picker-${theme}.png` });
        await page
          .getByRole("button", { name: "Presets", exact: true })
          .click();
        await page
          .getByText(/Last (60 minutes|hour)/i)
          .last()
          .click();
      }
      const buildStartedAt = Math.floor(Date.now() / 1000);
      await page
        .getByRole("button", { name: "Build map", exact: true })
        .click();
      const buildSearch = await waitForSearch(beforeBuild);
      const buildObservedAt = Math.floor(Date.now() / 1000);
      if (!buildSearch?.earliest)
        throw new Error("Build map issued no bounded graph search");
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      await page
        .getByText(/Incomplete window/i)
        .waitFor({ state: "visible", timeout: 60000 });
      evidence.scopeControls = {
        buildEarliest: buildSearch?.earliest,
        buildLatest: buildSearch?.latest,
        buildStartedAt,
        buildObservedAt,
        incompleteWindow: true,
        optionSearch: searchPayloads.some((request) => request.scopeOptions),
      };

      stage = "live map reload";
      const liveReload = `${BASE}/en-US/app/splunk_adm/map?mode=live&tab=services&earliest=${encodeURIComponent(earliest)}&latest=${encodeURIComponent(latest)}&service=frontend&environment=demo&cluster=demo-cluster&namespace=shop`;
      await page.goto(liveReload, { waitUntil: "domcontentloaded" });
      const reloaded = page.locator(".adm");
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      evidence.reload = {
        scopeService: await reloaded.locator(".scope-service").innerText(),
        nodeCount: Number(await reloaded.getAttribute("data-node-count")),
        edgeCount: Number(await reloaded.getAttribute("data-edge-count")),
        cards: await reloaded.locator("[data-hit]").count(),
      };
      stage = "legacy dependency_map redirect";
      const legacy = `${BASE}/en-US/app/splunk_adm/dependency_map?mode=live&earliest=${encodeURIComponent(earliest)}&latest=${encodeURIComponent(latest)}&service=frontend&environment=demo&cluster=demo-cluster&namespace=shop`;
      await page.goto(legacy, { waitUntil: "domcontentloaded" });
      await page.waitForURL(
        (url) => /\/app\/splunk_adm\/map\/?$/.test(url.pathname),
        { timeout: 60000 },
      );
      const legacyMap = page.locator(".adm");
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      const legacyUrl = new URL(page.url());
      evidence.legacy = {
        path: legacyUrl.pathname,
        earliest: legacyUrl.searchParams.get("earliest"),
        latest: legacyUrl.searchParams.get("latest"),
        scopeService: await legacyMap.locator(".scope-service").innerText(),
        nodeCount: Number(await legacyMap.getAttribute("data-node-count")),
        edgeCount: Number(await legacyMap.getAttribute("data-edge-count")),
      };
      evidence.legacyRedirectOk =
        evidence.legacy.path.endsWith("/map") &&
        evidence.legacy.earliest === earliest &&
        evidence.legacy.latest === latest &&
        evidence.legacy.scopeService === "frontend" &&
        evidence.legacy.nodeCount === evidence.reload.nodeCount &&
        evidence.legacy.edgeCount === evidence.reload.edgeCount;
      stage = "live evidence search";
      // Findings are a header toggle in the one-row map header.
      const findingsToggle = page.getByRole("button", { name: /^Findings/ });
      if ((await findingsToggle.getAttribute("aria-expanded")) !== "true")
        await findingsToggle.click();
      const liveFinding = page
        .getByRole("article")
        .filter({ hasText: "Unknown endpoint identity" })
        .first();
      await liveFinding.waitFor({ state: "visible", timeout: 60000 });
      await liveFinding
        .getByRole("button", { name: "Show path", exact: true })
        .click();
      const liveSearch = page.getByRole("link", {
        name: "Open in Search",
        exact: true,
      });
      const liveHref = await liveSearch.getAttribute("href");
      const popupPromise = page.waitForEvent("popup", { timeout: 30000 });
      const [searchPopup] = await Promise.all([
        popupPromise,
        liveSearch.click(),
      ]);
      let searchSid;
      let macroRequest = false;
      searchPopup.on("response", async (response) => {
        if (
          response.request().method() !== "POST" ||
          !/\/search\/(?:v2\/)?jobs\/?$/.test(new URL(response.url()).pathname)
        )
          return;
        const body = response.request().postData() || "";
        if (!body.includes("adm_flow_evidence")) return;
        macroRequest = true;
        try {
          const payload = await response.json();
          const sid = payload.sid ?? payload.entry?.[0]?.content?.sid;
          if (typeof sid === "string" && sid.length > 0) searchSid = sid;
        } catch {
          // The UI may return an HTML error; evidence remains false.
        }
      });
      await searchPopup.waitForLoadState("domcontentloaded").catch(() => {});
      const searchDeadline = Date.now() + 120000;
      let completed = false;
      let nonEmpty = false;
      while (Date.now() < searchDeadline && (!searchSid || !completed)) {
        if (searchSid) {
          const state = await searchPopup.request
            .get(
              `${BASE}/en-US/splunkd/__raw/servicesNS/${encodeURIComponent(user)}/splunk_adm/search/jobs/${encodeURIComponent(searchSid)}?output_mode=json`,
            )
            .catch(() => null);
          if (state?.ok()) {
            const payload = await state.json().catch(() => ({}));
            const content = payload.entry?.[0]?.content ?? {};
            const failed =
              content.dispatchState === "FAILED" ||
              content.isFailed === true ||
              content.isFailed === 1 ||
              content.isFailed === "1";
            if (failed) break;
            completed =
              content.dispatchState === "DONE" ||
              content.isDone === true ||
              content.isDone === 1 ||
              content.isDone === "1";
            if (completed) {
              const results = await searchPopup.request
                .get(
                  `${BASE}/en-US/splunkd/__raw/servicesNS/${encodeURIComponent(user)}/splunk_adm/search/jobs/${encodeURIComponent(searchSid)}/results?count=1&output_mode=json`,
                )
                .catch(() => null);
              if (results?.ok()) {
                const resultPayload = await results.json().catch(() => ({}));
                nonEmpty =
                  Array.isArray(resultPayload.results) &&
                  resultPayload.results.length > 0;
              }
            }
          }
        }
        if (!searchSid || !completed)
          await new Promise((resolve) => setTimeout(resolve, 500));
      }
      await searchPopup.close().catch(() => {});
      evidence.liveEvidence = {
        selected: (await page.locator("[data-hit].selected").count()) > 0,
        target: await liveSearch.getAttribute("target"),
        rel: await liveSearch.getAttribute("rel"),
        safeHref:
          !!liveHref &&
          liveHref.includes("adm_flow_evidence") &&
          liveHref.includes(earliest) &&
          liveHref.includes(latest),
        searchPopup: {
          opened: true,
          dispatched: Boolean(searchSid),
          macroRequest,
          completed,
          nonEmpty,
        },
      };
      stage = "live applications catalog route";
      const catalogEarliest = String(Number(latest) - 3600);
      catalogSearchStart = searchPayloads.length;
      await page.goto(
        `${BASE}/en-US/app/splunk_adm/applications?mode=live&earliest=${catalogEarliest}&latest=${encodeURIComponent(latest)}`,
        { waitUntil: "domcontentloaded" },
      );
      stage = "live applications heading";
      await page
        .getByRole("heading", { name: "Explore", exact: true })
        .waitFor({ state: "visible", timeout: 60000 });
      stage = "live application catalog table";
      const catalogTable = page.locator(
        '#atlas-root [aria-label="Application catalog"]',
      );
      await catalogTable.waitFor({ state: "visible", timeout: 60000 });
      stage = "live application catalog row";
      const catalogRow = catalogTable.locator(
        'button[aria-label="Open map for frontend"]',
      );
      await catalogRow.waitFor({ state: "visible", timeout: 60000 });
      if (await catalogRow.isDisabled())
        throw new Error("catalog map action is disabled for frontend");
      await catalogRow.click();
      await page.waitForURL(
        (url) => /\/app\/splunk_adm\/map\/?$/.test(url.pathname),
        { timeout: 60000 },
      );
      const catalogMapUrl = new URL(page.url());
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      evidence.catalog = {
        loaded: true,
        mapPath: catalogMapUrl.pathname,
        service: catalogMapUrl.searchParams.get("service"),
        earliest: catalogMapUrl.searchParams.get("earliest"),
        latest: catalogMapUrl.searchParams.get("latest"),
      };
      await page.goto(
        `${BASE}/en-US/app/splunk_adm/applications?mode=live&earliest=${catalogEarliest}&latest=${encodeURIComponent(latest)}`,
        { waitUntil: "domcontentloaded" },
      );
      await page
        .getByRole("heading", { name: "Explore", exact: true })
        .waitFor({ state: "visible", timeout: 60000 });
      stage = "live application Find";
      const findControls = page.locator("#atlas-root .atlas-omnibox");
      const findInput = findControls.getByLabel(
        /Find an address, EPG, or device/,
      );
      await findInput.fill("10.42.0.20");
      stage = "live Find submit";
      await findControls
        .getByRole("button", { name: "Find", exact: true })
        .click();
      stage = "live Find result";
      const findRow = page
        .locator('#atlas-root [aria-label="Find results"]')
        .first()
        .getByRole("button", {
          name: "Open map for checkout",
          exact: true,
        });
      await findRow.waitFor({ state: "visible", timeout: 60000 });
      stage = "live Find map";
      await findRow.click();
      await page.waitForURL(
        (url) => /\/app\/splunk_adm\/map\/?$/.test(url.pathname),
        { timeout: 60000 },
      );
      const findMapUrl = new URL(page.url());
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      evidence.find = {
        loaded: true,
        mapPath: findMapUrl.pathname,
        service: findMapUrl.searchParams.get("service"),
        earliest: findMapUrl.searchParams.get("earliest"),
        latest: findMapUrl.searchParams.get("latest"),
      };
      stage = "phase8 live changes compare";
      await more("Changes");
      await page
        .getByRole("button", { name: "Compare previous window", exact: true })
        .click();
      await page
        .getByText(/^Previous:/)
        .waitFor({ state: "visible", timeout: 60000 });
      await page
        .getByText(/^Current:/)
        .waitFor({ state: "visible", timeout: 60000 });
      evidence.phase8LiveChanges = {
        previous: true,
        current: true,
        added:
          (await page.getByText(/^[1-9]\d* connections added/).count()) > 0,
      };
      await page.keyboard.press("Escape");
      await page.unroute("**/demo/*.json");

      // The Splunk build has no demo mode: stale ?mode=demo links must open
      // the live views without requesting captured demo data.
      stage = "demo link opens live applications";
      let staleDemoRequests = 0;
      await page.route("**/demo/*.json", (route) => {
        staleDemoRequests += 1;
        void route.abort();
      });
      await page.goto(
        `${BASE}/en-US/app/splunk_adm/applications?mode=demo&scenario=aci`,
        { waitUntil: "domcontentloaded" },
      );
      await page
        .getByRole("heading", { name: "Explore", exact: true })
        .waitFor({ state: "visible", timeout: 60000 });
      if (
        (await page.locator("text=Application Atlas could not load").count()) >
        0
      )
        throw new Error("Applications failed to load from a demo link");
      const applicationsDemoChip = await page
        .getByText("Demo data", { exact: true })
        .count();

      stage = "demo link opens live map";
      await page.goto(
        `${BASE}/en-US/app/splunk_adm/map?mode=demo&earliest=${encodeURIComponent(earliest)}&latest=${encodeURIComponent(latest)}&service=frontend&environment=demo&cluster=demo-cluster&namespace=shop`,
        { waitUntil: "domcontentloaded" },
      );
      const demo = page.locator(".adm");
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      evidence.demoLinkLive = {
        applications: applicationsDemoChip === 0,
        map:
          (await demo.getByText("Synthetic demo", { exact: true }).count()) ===
          0,
        cards: await demo.locator("[data-hit]").count(),
        demoRequests: staleDemoRequests,
      };
      await page.unroute("**/demo/*.json");
      await (async () => {
        const panel = demo.getByRole("region", {
          name: "Filters",
          exact: true,
        });
        if (!(await panel.count()))
          await demo.getByRole("button", { name: /^Filters/ }).click();
        await panel.getByLabel("Hide infrastructure", { exact: true }).check();
        await demo.locator(".atlas-filter-status").waitFor();
        await panel
          .getByLabel("Hide infrastructure", { exact: true })
          .uncheck();
        await demo
          .getByRole("button", { name: "Close filters", exact: true })
          .click();
      })();
      if (await demo.locator(".atlas-filter-status").count())
        throw new Error("Map filter did not clear");

      stage = "phase8 saved views and link";
      await more("Saved views");
      await page.evaluate(() => {
        const original = navigator.clipboard.writeText.bind(
          navigator.clipboard,
        );
        Object.defineProperty(navigator.clipboard, "writeText", {
          configurable: true,
          value: (value) => {
            window.__ADM_SAVED_CLIPBOARD__ = value;
            return original(value);
          },
        });
      });
      await page
        .getByRole("button", { name: "Copy link", exact: true })
        .click();
      const copiedViewUrl = await page.evaluate(
        () => window.__ADM_SAVED_CLIPBOARD__ || navigator.clipboard.readText(),
      );
      const copiedParams = new URL(copiedViewUrl).searchParams;
      if (
        !new URL(copiedViewUrl).pathname.includes("/app/splunk_adm/") ||
        copiedParams.get("service") !== "frontend" ||
        !copiedParams.get("earliest") ||
        !copiedParams.get("latest")
      )
        throw new Error("saved link omitted validated state");
      await page
        .getByLabel("View name", { exact: true })
        .fill("Native demo view");
      await page
        .getByRole("button", { name: "Save view", exact: true })
        .click();
      await page
        .getByRole("link", { name: "Native demo view", exact: true })
        .waitFor({ state: "visible", timeout: 60000 });
      await page
        .locator(".atlas-saved-views")
        .screenshot({ path: `dist/atlas-phase8-saved-views-${theme}.png` });
      const savedHref = await page
        .getByRole("link", { name: "Native demo view", exact: true })
        .getAttribute("href");
      await page.reload({ waitUntil: "domcontentloaded" });
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      await more("Saved views");
      await page
        .getByRole("link", { name: "Native demo view", exact: true })
        .waitFor({ state: "visible", timeout: 60000 });
      await page
        .getByRole("link", { name: "Native demo view", exact: true })
        .click();
      await page
        .locator('.adm[data-loaded="true"]')
        .waitFor({ timeout: 150000 });
      await more("Saved views");
      await page.getByRole("button", { name: "Delete", exact: true }).click();
      await page
        .getByRole("link", { name: "Native demo view", exact: true })
        .waitFor({ state: "detached", timeout: 60000 });
      evidence.phase8SavedViews = {
        copiedPath: new URL(copiedViewUrl).pathname,
        savedHref,
        reopened: true,
        deleted: true,
      };

      stage = "phase8 export";
      let printCalls = 0;
      await page.evaluate(() => {
        window.__ADM_ORIGINAL_PRINT__ = window.print;
        window.print = () => {
          window.__ADM_PRINT_CALLS__ = (window.__ADM_PRINT_CALLS__ || 0) + 1;
          window.__ADM_PRINT_VIEWBOX__ = document
            .querySelector(".atlas-print-output svg")
            ?.getAttribute("viewBox");
        };
      });
      await more("Export");
      const pngDownload = page.waitForEvent("download");
      await page.getByRole("button", { name: /Map image \(PNG\)/ }).click();
      const png = await pngDownload;
      await png.saveAs(`dist/atlas-phase8-map-${theme}.png`);
      const stream = await png.createReadStream();
      const chunks = [];
      for await (const chunk of stream) chunks.push(chunk);
      const bytes = Buffer.concat(chunks);
      if (
        bytes.length === 0 ||
        !bytes
          .subarray(0, 8)
          .equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]))
      )
        throw new Error("PNG export signature invalid");
      await page.getByRole("button", { name: /Print \/ PDF/ }).click();
      printCalls = await page.evaluate(() => window.__ADM_PRINT_CALLS__ || 0);
      const viewBox = await page.evaluate(() => window.__ADM_PRINT_VIEWBOX__);
      const dimensions = viewBox?.trim().split(/\s+/).map(Number) || [];
      if (
        printCalls !== 1 ||
        dimensions.length !== 4 ||
        dimensions[2] <= 0 ||
        dimensions[3] <= 0
      )
        throw new Error("print SVG viewBox is invalid");
      if (await page.locator(".atlas-print-output").count())
        throw new Error("print output was not cleaned up");
      await page.evaluate(() => {
        window.print = window.__ADM_ORIGINAL_PRINT__;
      });
      evidence.phase8Export = {
        pngBytes: bytes.length,
        pngSignature: true,
        printCalls,
        printViewBoxPositive: true,
        printOutputRemoved:
          (await page.locator(".atlas-print-output").count()) === 0,
      };

      stage = "supporting views";
      evidence.routes = {};
      for (const name of ["applications", "data_health", "multicast", "help"]) {
        stage = `view ${name}`;
        const healthSearchStart = searchDispatches.length;
        const metadataPaths =
          name === "data_health"
            ? [
                ["settings", "/adm/deployment-settings"],
                ...contractSelectors.map((selector) => [
                  selector,
                  `/configs/conf-macros/${selector}`,
                ]),
              ]
            : [];
        if (name === "data_health") stage = "Data health metadata headers";
        const path = `/en-US/app/splunk_adm/${name}`;
        const [route, metadata] = await documentMetadata(
          page,
          `${BASE}${path}`,
          metadataPaths,
          safePath,
          () =>
            routeEvidence(
              path,
              name === "data_health"
                ? "Data health"
                : name === "applications"
                  ? "Explore"
                  : name[0].toUpperCase() + name.slice(1),
            ),
        );
        evidence.routes[name] = route;
        if (name === "data_health") {
          stage = "Data health unknown state";
          const settings = metadata.find((item) => item.name === "settings");
          const contractMetadata = metadata.filter(
            (item) => item.name !== "settings",
          );
          expect(settings.status).toBe(200);
          expect(settings.snapshot.state).toBe("absent");
          expect(settings.snapshot.canWrite).toBe(false);
          expect(contractMetadata).toHaveLength(contractSelectors.length);
          for (const item of contractMetadata) expect(item.status).toBe(403);
          const unknownStatus = page.getByRole("status").filter({
            hasText: "Deployment expectations are unknown.",
          });
          await expect(unknownStatus).toBeVisible({ timeout: 90000 });
          await expect(
            page.getByRole("button", { name: "Check again", exact: true }),
          ).toBeEnabled();
          await page
            .getByRole("heading", { name: "Data sources", exact: true })
            .waitFor({ state: "visible", timeout: 90000 });
          await page
            .getByRole("heading", { name: "Scheduled searches", exact: true })
            .waitFor({ state: "visible", timeout: 90000 });
          evidence.healthTables = {
            sources: await page
              .getByRole("heading", { name: "Data sources", exact: true })
              .count(),
            scheduled: await page
              .getByRole("heading", { name: "Scheduled searches", exact: true })
              .count(),
          };
          const probeRequests = searchDispatches
            .slice(healthSearchStart)
            .filter((item) => item.search.includes("adm_health_")).length;
          expect(probeRequests).toBe(0);
          evidence.healthUnknown = {
            visible: true,
            metadataHeadersObserved: true,
            healthCompleted: true,
            settingsStatus: settings.status,
            settingsState: settings.snapshot.state,
            contractMetadata,
            probeCounter: "request",
            probeRequests,
          };
          evidence.healthRequests = probeRequests;
        }
      }
      stage = "setup view";
      evidence.setup = {
        app: await routeEvidence("/en-US/app/splunk_adm/setup"),
        manager: await routeEvidence("/en-US/manager/splunk_adm/setup"),
      };
      const setupRest = await page.request.get(
        `${BASE}/en-US/splunkd/__raw/servicesNS/nobody/splunk_adm/data/ui/views/setup?output_mode=json`,
      );
      evidence.setupRestStatus = setupRest.status();
      evidence.searchRequests = [...searchRequests];
      evidence.graphRequests = searchPayloads.filter((item) =>
        GRAPH_SEARCH.test(item.search),
      ).length;
      evidence.atlasScripts = [...atlasScripts];
      evidence.consoleErrorCount = consoleErrors.length;
      evidence.failedResponses = [...failures];
      evidence.requireMismatch = consoleErrors.some((error) =>
        /Mismatched anonymous define/.test(error),
      );
    } catch (error) {
      evidence.error = `browser qualification failed at ${stage}`;
      const message = error instanceof Error ? error.message : "";
      evidence.errorDetail = message
        .split("\n")[0]
        .replaceAll(user, "[viewer]")
        .replaceAll(pass, "[redacted]")
        .slice(0, 240);
      evidence.errorKind = message.includes("strict mode violation")
        ? "ambiguous locator"
        : message.includes("Timeout")
          ? "timeout"
          : "browser check";
      evidence.consoleErrorCount = consoleErrors.length;
      if (
        stage.startsWith("live application") ||
        stage.startsWith("live Find")
      ) {
        const catalogActions = await page
          .locator('#atlas-root [aria-label="Application catalog"] button')
          .evaluateAll((buttons) =>
            buttons.map((button) => ({
              label: button.getAttribute("aria-label"),
              text: button.textContent?.trim() ?? "",
              disabled: button.disabled,
            })),
          )
          .catch(() => []);
        evidence.catalogDiagnostics = {
          stage,
          path: new URL(page.url()).pathname,
          headingCount: await page
            .getByRole("heading", { name: "Explore", exact: true })
            .count()
            .catch(() => 0),
          catalogTableCount: await page
            .locator('#atlas-root [aria-label="Application catalog"]')
            .count(),
          catalogRowCount: await page
            .locator('#atlas-root [aria-label="Application catalog"] tbody tr')
            .count(),
          findResultCount: await page
            .locator('#atlas-root [aria-label="Find results"] tbody tr')
            .count()
            .catch(() => 0),
          catalogActions,
          alerts: await page
            .locator("#atlas-root [role=alert]")
            .allInnerTexts()
            .then((messages) =>
              messages.map((message) =>
                message
                  .replaceAll(user, "[viewer]")
                  .replaceAll(pass, "[redacted]")
                  .slice(0, 300),
              ),
            )
            .catch(() => []),
          searches: searchPayloads
            .slice(catalogSearchStart ?? searchPayloads.length)
            .map((request) => ({
              status: request.status,
              catalogSearch: request.search.includes("adm_app_catalog"),
              scopeFallback: request.search.includes("adm_scope_options"),
            })),
          failedResponses: failures.slice(-8),
          consoleErrors: consoleErrors
            .slice(-5)
            .map((message) =>
              message
                .replaceAll(user, "[viewer]")
                .replaceAll(pass, "[redacted]")
                .slice(0, 300),
            ),
        };
      }
    }
    process.stdout.write(JSON.stringify(evidence) + "\n");
  }
  rl.close();
} catch {
  process.stdout.write(
    JSON.stringify({
      error: "browser qualification failed",
      stage: "initialization",
    }) + "\n",
  );
  process.exitCode = 1;
} finally {
  await browser.close();
}
