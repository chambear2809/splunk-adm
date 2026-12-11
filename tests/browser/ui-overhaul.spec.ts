import { expect, test, type Page } from "@playwright/test";
import { mkdirSync, writeFileSync } from "node:fs";

const SHOT_DIR = "test-results/ui-overhaul";

const VIEWPORTS = [
  { width: 1440, height: 900 },
  { width: 1280, height: 800 },
] as const;
const THEMES = ["light", "dark"] as const;

const VIEWS = [
  {
    name: "explore",
    path: "/applications?mode=demo",
    ready: (page: Page) =>
      page.getByRole("table", { name: "Application catalog" }),
  },
  {
    name: "map",
    path: "/map?mode=demo",
    ready: (page: Page) => page.locator('.adm[data-loaded="true"]'),
  },
  {
    name: "agents",
    path: "/agents?mode=demo",
    ready: (page: Page) => page.getByTestId("agents-verdict"),
  },
  {
    name: "protocols",
    path: "/protocols?mode=demo",
    ready: (page: Page) => page.getByTestId("protocols-hub"),
  },
  {
    name: "cases",
    path: "/cases?mode=demo",
    ready: (page: Page) => page.getByRole("heading", { name: "Shared cases" }),
  },
  {
    name: "endpoints",
    path: "/endpoints?mode=demo",
    ready: (page: Page) => page.getByLabel("IP address"),
  },
  {
    name: "migration",
    path: "/migration?mode=demo",
    ready: (page: Page) =>
      page.getByRole("heading", { name: "Migration move groups" }),
  },
] as const;

async function noHorizontalOverflow(page: Page): Promise<boolean> {
  return page.evaluate(
    () =>
      document.documentElement.scrollWidth <=
      document.documentElement.clientWidth,
  );
}

test.describe("UI/UX overhaul screenshots and layout budgets", () => {
  test.beforeAll(() => {
    mkdirSync(SHOT_DIR, { recursive: true });
  });

  for (const theme of THEMES) {
    for (const viewport of VIEWPORTS) {
      for (const view of VIEWS) {
        test(`${view.name} ${viewport.width}x${viewport.height} ${theme}`, async ({
          page,
        }) => {
          await page.setViewportSize(viewport);
          await page.emulateMedia({ colorScheme: theme });
          await page.goto(`${view.path}&theme=${theme}`);
          await expect(view.ready(page)).toBeVisible();
          await expect.poll(() => noHorizontalOverflow(page)).toBe(true);

          if (view.name === "explore") {
            const catalog = page.getByRole("table", {
              name: "Application catalog",
            });
            const box = (await catalog.boundingBox())!;
            expect(box.y).toBeLessThanOrEqual(150);
            const unstyled = await page
              .locator(".atlas-explore button:not([class])")
              .count();
            expect(unstyled).toBe(0);
          }

          if (view.name === "map" && viewport.width === 1280) {
            const metrics = await page.evaluate(() => {
              const toolbar = document.querySelector(".toolbar");
              const canvas = document.querySelector(".map-area");
              const toolbarBox = toolbar?.getBoundingClientRect();
              const canvasBox = canvas?.getBoundingClientRect();
              return {
                toolbarHeight: toolbarBox?.height ?? 999,
                canvasTop: canvasBox?.y ?? 999,
              };
            });
            expect(metrics.toolbarHeight).toBeLessThanOrEqual(40);
            expect(metrics.canvasTop).toBeLessThanOrEqual(125);
          }

          if (view.name === "agents") {
            const box = (await page
              .locator(".agents-workspace")
              .boundingBox())!;
            expect(box.y).toBeLessThanOrEqual(220);
          }

          await page.screenshot({
            path: `${SHOT_DIR}/${view.name}-${viewport.width}x${viewport.height}-${theme}.png`,
            fullPage: false,
          });
        });
      }
    }
  }

  test("QuickJump and Explore Trace popover at 1440 light", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.emulateMedia({ colorScheme: "light" });
    await page.goto("/applications?mode=demo&theme=light");
    await expect(
      page.getByRole("table", { name: "Application catalog" }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Quick jump" }).click();
    await expect(
      page.getByRole("dialog", { name: "Quick jump" }),
    ).toBeVisible();
    await page.screenshot({
      path: `${SHOT_DIR}/explore-quickjump-1440x900-light.png`,
      fullPage: false,
    });
    await page.keyboard.press("Escape");
    await page
      .getByRole("button", { name: "Trace", exact: true })
      .and(page.locator("[aria-expanded]"))
      .click();
    await expect(page.getByRole("form", { name: "Trace path" })).toBeVisible();
    await page.screenshot({
      path: `${SHOT_DIR}/explore-trace-popover-1440x900-light.png`,
      fullPage: false,
    });
  });

  test.afterAll(() => {
    writeFileSync(
      `${SHOT_DIR}/index.md`,
      [
        "# UI/UX overhaul screenshots",
        "",
        "Captured against Vite demo data (`?mode=demo`).",
        "",
      ].join("\n"),
    );
  });
});
