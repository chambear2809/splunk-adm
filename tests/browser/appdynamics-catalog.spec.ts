import { expect, test } from "@playwright/test";

function controllerRows(
  snapshot: string,
  index: string,
  snapshotAt: number,
  label: string,
) {
  return [
    {
      record_type: "snapshot",
      record_counts: {
        total_records: 8,
        applications: 2,
        tiers: 2,
        nodes: 2,
        backends: 1,
      },
    },
    {
      record_type: "application",
      application_id: 101,
      application_name: label,
    },
    { record_type: "tier", application_id: 101, tier_id: 8, tier_name: "API" },
    {
      record_type: "node",
      application_id: 101,
      tier_id: 8,
      node_id: 5,
      node_name: "checkout-api-1",
      machine_name: "k8s-worker",
      ip_addresses: [{ ip: "192.0.2.15", matchable: true }],
    },
    {
      record_type: "backend",
      application_id: 101,
      backend_id: 271,
      backend_name: "Checkout MySQL",
      exit_point_type: "JDBC",
    },
    {
      record_type: "application",
      application_id: 102,
      application_name: "Inventory",
    },
    {
      record_type: "tier",
      application_id: 102,
      tier_id: 9,
      tier_name: "Inventory API",
    },
    {
      record_type: "node",
      application_id: 102,
      tier_id: 9,
      node_id: 6,
      node_name: "inventory-api-1",
      ip_addresses: [],
    },
  ].map((record, position) => ({
    index,
    _indextime: String(snapshotAt + 1),
    _raw: JSON.stringify({
      ...record,
      schema: "application_atlas.appdynamics_inventory.v1",
      schema_version: 1,
      source: "appdynamics_inventory",
      controller_authority: "controller-test",
      scope: "lab",
      identity_basis: "controller_application_model_ids",
      snapshot_id: snapshot,
      snapshot_at: snapshotAt,
      collection_started_at: snapshotAt - 1,
      collection_completed_at: snapshotAt,
      collection_skew_seconds: 1,
      observed_at: snapshotAt,
      snapshot_complete: true,
      record_id: String(position),
      record_fingerprint: String(position + 1).padStart(64, "0"),
    }),
  }));
}

test("Controller applications open and switch on Map from qualified snapshots", async ({
  page,
}) => {
  const now = Math.floor(Date.now() / 1000);
  const rows = controllerRows("approved", "atlas_asset", now - 20, "Checkout");
  rows[3].index = "atlas_asset_previous";
  const replay = { ...rows[1], index: "atlas_asset_previous" };
  const decoy = controllerRows(
    "decoy",
    "outside_selector",
    now - 10,
    "Wrong Checkout",
  );
  const conflict = {
    ...replay,
    _raw: JSON.stringify({
      ...JSON.parse(replay._raw),
      application_name: "Conflicting Checkout",
    }),
  };
  await page.addInitScript(
    ({ clean, conflicting, now }) => {
      window.__ADM_APPD_ROWS__ = new URLSearchParams(location.search).has(
        "conflict",
      )
        ? [...clean, conflicting]
        : clean;
      const drop = {
        observed_at: now - 450,
        source_ip: "192.0.2.16",
        destination_ip: "192.0.2.15",
        flow_cluster: "cluster",
        collector_cluster: "cluster",
        node_path: "k8s-worker",
        destination_cluster: "default",
        adm_dst_pod: "shop/checkout-api-1",
        adm_hp_dport: 8080,
        adm_hp_proto: "tcp",
        adm_hp_verdict: "DROPPED",
        adm_hp_reason: "TTL_EXCEEDED",
      };
      window.__ADM_APPD_NETWORK__ = {
        identity: [
          {
            entity_kind: "pod",
            source: "k8s_pods",
            entity_name: "checkout-api-1",
            node: "k8s-worker",
            ip: "192.0.2.15",
            entity_id: "pod-uid",
            scope: "cluster-routing",
            cluster: "cluster",
            namespace: "shop",
            scope_mapping_verified: 1,
            adm_pod_start: now - 3600,
          },
        ],
        flows: [
          drop,
          { ...drop, adm_hp_verdict: "FORWARDED", adm_hp_reason: "" },
          {
            ...drop,
            source_ip: drop.destination_ip,
            destination_ip: drop.source_ip,
            source_cluster: "default",
            destination_cluster: "",
            adm_src_pod: drop.adm_dst_pod,
            adm_dst_pod: "",
            adm_hp_dport: 49152,
            adm_hp_verdict: "FORWARDED",
            adm_hp_reason: "",
          },
        ],
      };
    },
    { clean: [...rows, replay, ...decoy], conflicting: conflict, now },
  );
  await page.route(/\/configs\/v1\/conftypes\/macros\/stanzas:get/, (route) =>
    route.fulfill({
      json: {
        settings: [
          {
            setting: "definition",
            value: (() => {
              const stanza = route.request().postDataJSON()?.stanza;
              if (stanza === "adm_appdynamics_inventory_schema_qualified")
                return "1";
              if (stanza === "adm_appdynamics_catalog_profile") return "0";
              return "(index=atlas_asset OR index=atlas_asset_previous)";
            })(),
          },
        ],
      },
    }),
  );
  await page.route(/\/adm\/deployment-settings\?/, (route) =>
    route.fulfill({
      json: {
        state: "configured",
        observedRevisions: ["fixture"],
        settings: {
          schemaVersion: 1,
          revision: "fixture",
          sources: {
            appdynamics_inventory: {
              state: "active",
              cadenceSeconds: 60,
              staleAfterSeconds: 3600,
            },
          },
        },
      },
    }),
  );
  await page.route(
    /\/storage\/collections\/data\/adm_observer_scope\?/,
    (route) =>
      route.fulfill({
        json: new URL(route.request().url()).searchParams.has("skip")
          ? []
          : [
              {
                _key: "appd-fixture",
                observer_kind: "appd_controller",
                observer: "controller-test",
                scope: "lab",
                mapping_status: "verified",
                controller_origin: "https://controller.example.test",
              },
            ],
      }),
  );
  await page.route(/\/map\?/, async (route) => {
    const harness = new URL(
      "/tests/browser/browser.html",
      route.request().url(),
    );
    await route.fulfill({ response: await route.fetch({ url: harness.href }) });
  });

  const applications =
    "/tests/browser/browser.html?page=applications&mode=live&earliest=-2h&latest=-5m";
  await page.goto(applications);
  await page.getByText("AppDynamics applications", { exact: true }).click();
  const catalog = page.getByRole("region", {
    name: "AppDynamics Controller catalog",
  });
  const checkout = catalog.getByRole("link", { name: "Checkout", exact: true });
  await expect(checkout).toHaveCount(1);
  await expect(catalog.getByText("Wrong Checkout")).toHaveCount(0);
  const searches = await page.evaluate(() =>
    window.__ADM_REQUESTS__?.filter(({ spl }) =>
      spl.includes("adm:appdynamics_inventory"),
    ),
  );
  expect(searches).toHaveLength(1);
  expect(searches?.[0].spl).toContain(
    "(index=atlas_asset OR index=atlas_asset_previous)",
  );
  expect(searches?.[0].spl).not.toContain("outside_selector");
  await checkout.click();
  await expect(page).toHaveURL(/appd_snapshot=approved/);
  await expect(
    page.getByRole("heading", {
      name: "Checkout · Controller application ID 101",
    }),
  ).toBeVisible();
  await expect(page.getByText("checkout-api-1", { exact: true })).toHaveCount(
    1,
  );
  const topology = page.getByRole("region", { name: "AppDynamics topology" });
  await expect(page.getByLabel("Time range", { exact: true })).toBeVisible();
  const dependencies = topology.getByRole("region", {
    name: "Controller-modeled dependencies",
  });
  await expect(dependencies).toContainText(
    "Controller-modeled · application scope",
  );
  await expect(
    dependencies.getByRole("heading", { name: "Checkout MySQL" }),
  ).toBeVisible();
  const layout = topology.locator(".controller-topology-layout");
  await expect(layout).toHaveCSS("display", "grid");
  const connector = dependencies.locator(".controller-topology-dependencies");
  expect(
    await connector.evaluate((element) => {
      const stroke = getComputedStyle(element, "::before");
      return { style: stroke.borderTopStyle, width: stroke.borderTopWidth };
    }),
  ).toEqual({ style: "dashed", width: "2px" });

  const canvas = topology.getByRole("group", { name: "Topology canvas" });
  const zoom = topology.getByLabel("Topology zoom level");
  await expect(zoom).toHaveText("100%");
  const initialWidth = (await layout.boundingBox())!.width;
  const zoomIn = topology.getByRole("button", { name: "Zoom in" });
  await zoomIn.click();
  await zoomIn.click();
  await expect(zoom).toHaveText("156%");
  expect((await layout.boundingBox())!.width).toBeGreaterThan(initialWidth);
  await canvas.evaluate((element) => {
    element.scrollLeft = 0;
  });
  await canvas.scrollIntoViewIfNeeded();
  const bounds = (await canvas.boundingBox())!;
  await page.mouse.move(bounds.x + 210, bounds.y + 10);
  await page.mouse.down();
  await page.mouse.move(bounds.x + 50, bounds.y + 10, { steps: 5 });
  await page.mouse.up();
  await expect
    .poll(() => canvas.evaluate((element) => element.scrollLeft))
    .toBeGreaterThan(100);
  await topology.getByRole("button", { name: "Fit topology to view" }).click();
  await expect(zoom).toHaveText("100%");
  expect(await canvas.evaluate((element) => element.scrollLeft)).toBe(0);
  await page.mouse.move(bounds.x + 180, bounds.y + 15);
  await page.keyboard.down("Control");
  await page.mouse.wheel(0, -110);
  await page.keyboard.up("Control");
  await expect(zoom).toHaveText("132%");
  await topology.getByRole("button", { name: "Zoom out" }).click();
  await expect(zoom).toHaveText("105%");
  await topology.getByRole("button", { name: "Fit topology to view" }).click();

  const inspector = topology.getByRole("complementary", {
    name: "Topology details",
  });
  await topology.getByRole("button", { name: "API", exact: true }).click();
  await expect(inspector).toContainText("Tier ID");
  await expect(inspector).toContainText("Reported nodes");
  const node = topology.getByRole("button", {
    name: "checkout-api-1",
    exact: true,
  });
  await node.click();
  await expect(inspector).toContainText("Node ID");
  await expect(inspector).toContainText("Controller addresses");
  await inspector
    .getByRole("button", { name: "Close topology details" })
    .click();
  await expect(inspector).toHaveCount(0);
  await expect(node).toBeFocused();
  await dependencies
    .getByRole("button", { name: "Checkout MySQL", exact: true })
    .click();
  await expect(inspector).toContainText("Backend ID");
  await expect(inspector).toContainText("JDBC");
  await expect(inspector).toContainText(
    "Controller-modeled · application scope",
  );

  await page
    .getByRole("group", { name: "Application Map view" })
    .getByRole("button", { name: "Network", exact: true })
    .click();
  const communications = page.getByRole("region", {
    name: "Network communications",
  });
  await communications
    .getByRole("combobox", { name: "Controller node" })
    .selectOption("8:5");
  await communications
    .getByRole("button", { name: "Check Hubble observations" })
    .click();
  await expect(
    communications.getByText("Blocked", { exact: true }),
  ).toBeVisible();
  const blockedBadge = communications.locator(".blocked-badge rect");
  await blockedBadge.scrollIntoViewIfNeeded();
  // Force the forwarded hit path through the badge to reproduce the overlap
  // regardless of the browser's viewport and the fixture's layout.
  await blockedBadge.evaluate((rect) => {
    const hit = Array.from(
      rect
        .closest("svg")!
        .querySelectorAll<SVGPathElement>(".edge:not(.blocked) .edge-hit"),
    ).at(-1)!;
    const center = new DOMPoint(0, 0)
      .matrixTransform((rect as SVGRectElement).getScreenCTM()!)
      .matrixTransform(hit.getScreenCTM()!.inverse());
    hit.setAttribute("d", `M${center.x - 10},${center.y} H${center.x + 10}`);
  });
  const badgeBox = await blockedBadge.boundingBox();
  if (!badgeBox) throw new Error("Blocked badge is not on the map");
  await page.mouse.click(
    badgeBox.x + badgeBox.width / 2,
    badgeBox.y + badgeBox.height / 2,
  );
  const selectedObservation = communications.getByRole("region", {
    name: "Selected network observations",
  });
  await expect(selectedObservation).toContainText("Hubble · DROPPED");
  await expect(selectedObservation).toContainText("TTL_EXCEEDED");
  await selectedObservation
    .getByRole("button", { name: "Close network details" })
    .click();
  await communications
    .getByRole("button", { name: /^Blocked connection from / })
    .press("Enter");
  await expect(selectedObservation).toContainText("Hubble · DROPPED");
  await expect(
    communications.getByRole("checkbox", { name: "Dropped only" }),
  ).not.toBeChecked();
  await communications
    .getByRole("group", { name: "Network view" })
    .getByRole("button", { name: "Table", exact: true })
    .click();
  const observations = communications.getByRole("table", {
    name: "Observed Hubble traffic",
  });
  await expect(observations.getByText("TTL_EXCEEDED")).toBeVisible();
  await expect(observations.getByText("FORWARDED")).toHaveCount(2);
  await communications.getByRole("checkbox", { name: "Dropped only" }).check();
  await expect(observations.getByText("FORWARDED")).toHaveCount(0);
  await expect(
    observations.getByText("DROPPED", { exact: true }),
  ).toBeVisible();

  const selector = page.getByRole("combobox", {
    name: "AppDynamics application",
  });
  await expect(selector).toHaveValue("101");
  await selector.selectOption("102");
  await page.getByRole("link", { name: "Open on Map" }).click();
  await expect(page).toHaveURL(/appd_app=102/);
  const selectedParams = new URL(page.url()).searchParams;
  expect(selectedParams.get("earliest")).toBe("-2h");
  expect(selectedParams.get("latest")).toBe("-5m");
  await expect(
    page.getByRole("heading", {
      name: "Inventory · Controller application ID 102",
    }),
  ).toBeVisible();
  await expect(
    page.getByText("inventory-api-1", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText("checkout-api-1", { exact: true })).toHaveCount(
    0,
  );
  await expect(dependencies).toContainText(
    "No Controller-modeled dependencies reported",
  );
  await expect(dependencies.getByText("Checkout MySQL")).toHaveCount(0);
  await expect(inspector).toHaveCount(0);
  await expect(observations).toHaveCount(0);
  await expect
    .poll(() =>
      page.evaluate(() =>
        window.__ADM_REQUESTS__?.some(
          ({ spl }) =>
            spl.includes("appdynamics_custom_metrics") &&
            spl.includes('adm_appd_app="102"'),
        ),
      ),
    )
    .toBe(true);

  const staleUrl = new URL(page.url());
  staleUrl.searchParams.set("appd_snapshot", "older");
  await page.goto(staleUrl.href);
  await expect(page.getByRole("alert")).toContainText(
    "snapshot is no longer current",
  );
  await expect(topology).toHaveCount(0);
  await expect(page.getByText("inventory-api-1", { exact: true })).toHaveCount(
    0,
  );
  await selector.selectOption("102");
  await page.getByRole("link", { name: "Open on Map" }).click();
  await expect(page).toHaveURL(/appd_snapshot=approved/);
  await expect(
    page.getByText("inventory-api-1", { exact: true }),
  ).toBeVisible();

  await page.goto("/map?mode=live&earliest=-1h&latest=now");
  const trigger = page.getByRole("button", {
    name: "AppDynamics",
    exact: true,
  });
  await trigger.click();
  const picker = page.getByRole("region", { name: "AppDynamics applications" });
  await picker.getByRole("combobox").focus();
  await page.keyboard.press("Escape");
  await expect(picker).toHaveCount(0);
  await expect(trigger).toBeFocused();
  await trigger.click();
  await picker.getByRole("combobox").selectOption("101");
  await picker.getByRole("link", { name: "Open on Map" }).click();
  await expect(page).toHaveURL(/appd_app=101/);
  await expect(page.getByText("checkout-api-1", { exact: true })).toBeVisible();

  await page.goto(applications + "&conflict=1");
  await page.getByText("AppDynamics applications", { exact: true }).click();
  await expect(catalog.getByRole("status")).toContainText(
    "conflicting replayed records",
  );
  await expect(checkout).toHaveCount(0);
});
