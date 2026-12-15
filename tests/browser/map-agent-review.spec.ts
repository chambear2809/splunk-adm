import { expect, test } from "@playwright/test";

test.describe("Map and Agents responsive review", () => {
  test("keeps an untouched live scope quiet and Build map disabled", async ({
    page,
  }) => {
    await page.goto("/tests/browser/browser.html?mode=live");
    await page.getByRole("button", { name: "Scope", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Build map" }),
    ).toBeDisabled();
    await expect(
      page.getByText("Choose the preceding scope first."),
    ).toHaveCount(0);
    await expect(page.getByText("Invalid scope", { exact: true })).toHaveCount(
      0,
    );
  });

  test("keeps the Agent fleet inside a mobile scroll region and exposes its summary", async ({
    page,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/agents?mode=demo");
    const verdict = page.getByTestId("agents-verdict");
    await expect(verdict).toHaveAttribute("aria-label", /^Summary: /);
    const fleet = page.getByRole("region", { name: "Agent fleet table" });
    await expect(fleet).toBeVisible();
    expect(
      await fleet.evaluate((node) => node.scrollWidth > node.clientWidth),
    ).toBe(true);
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(390);
  });
});
