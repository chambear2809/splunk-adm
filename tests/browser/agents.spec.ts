import { expect, test } from "@playwright/test";
import { mkdirSync } from "node:fs";

const SHOT_DIR = "test-results/agents-ux";

test.describe("Agents workspace", () => {
  test.beforeAll(() => {
    mkdirSync(SHOT_DIR, { recursive: true });
  });

  test("opens the Agents route in demo mode", async ({ page }) => {
    await page.goto("/agents?mode=demo");
    await expect(page.getByTestId("agents-page")).toBeVisible();
    await expect(page.getByTestId("agents-verdict")).toBeVisible();
    await expect(page.getByTestId("agents-kpi-agents")).toBeVisible();
  });

  test("enters Agent Dependency Mapping from the Map route and returns", async ({
    page,
  }) => {
    await page.goto(
      "/map?mode=demo&ag_trace=trace-demo-42&ag_earliest=1700000000&ag_latest=1700000060&ag_index=otel_demo",
    );
    const toggle = page.getByTestId("map-agent-dependency-link");
    await expect(toggle).toBeVisible();
    await toggle.click();
    await expect
      .poll(() => {
        const url = new URL(page.url());
        return Object.fromEntries(url.searchParams.entries());
      })
      .toMatchObject({
        agent_mode: "1",
        ag_trace: "trace-demo-42",
        ag_earliest: "1700000000",
        ag_latest: "1700000060",
        ag_index: "otel_demo",
      });
    await expect(page.getByTestId("agents-page")).toBeVisible();
    await expect(
      page.getByRole("heading", { name: /Agent dependenc/ }),
    ).toBeVisible();
    await expect(page.getByLabel("Agent topology")).toBeVisible();
    await page.getByRole("link", { name: "Network map" }).click();
    await expect(page).toHaveURL(/\/map\?/);
    const returned = new URL(page.url());
    expect(returned.searchParams.get("ag_trace")).toBe("trace-demo-42");
    expect(returned.searchParams.get("ag_earliest")).toBe("1700000000");
    expect(returned.searchParams.get("ag_latest")).toBe("1700000060");
    await expect(page.getByTestId("map-agent-dependency-link")).toBeVisible();
  });

  test("carries the selected map window into Agent Dependency Mapping", async ({
    page,
  }) => {
    await page.goto(
      "/map?mode=live&service=frontend&environment=demo&cluster=demo-cluster&namespace=shop&earliest=1700000100&latest=1700000160",
    );
    await page.getByTestId("map-agent-dependency-link").click();
    await expect(page).toHaveURL(
      /agent_mode=1.*ag_earliest=1700000100.*ag_latest=1700000160/,
    );
  });

  for (const theme of ["light", "dark"] as const) {
    for (const viewport of [
      { width: 1440, height: 900 },
      { width: 1280, height: 800 },
    ] as const) {
      test(`captures ${viewport.width}x${viewport.height} ${theme}`, async ({
        page,
      }) => {
        await page.setViewportSize(viewport);
        await page.emulateMedia({ colorScheme: theme });
        await page.goto(`/agents?mode=demo&theme=${theme}`);
        await expect(page.getByTestId("agents-verdict")).toBeVisible();
        await page.screenshot({
          path: `${SHOT_DIR}/agents-${viewport.width}x${viewport.height}-${theme}.png`,
          fullPage: false,
        });
      });
    }
  }
});
