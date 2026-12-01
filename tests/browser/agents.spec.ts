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
