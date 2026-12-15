import { expect, test } from "@playwright/test";
test("keeps the investigation window when opening a case preview and announces presets", async ({
  page,
}) => {
  await page.goto(
    "/applications?mode=demo&earliest=1700000000&latest=1700003600",
  );
  await page.getByRole("link", { name: "Cases", exact: true }).click();
  await expect(page.getByLabel("Case window start (UTC)")).toHaveValue(
    "2023-11-14T22:13:20Z",
  );
  await expect(page.getByLabel("Case window end (UTC)")).toHaveValue(
    "2023-11-14T23:13:20Z",
  );
  await page.getByRole("button", { name: "4h", exact: true }).click();
  await expect(
    page.getByRole("form", { name: "Case window" }).getByRole("status"),
  ).toContainText("Selected UTC window");
  await expect(
    page.getByRole("button", { name: "Open shared cases" }),
  ).toBeDisabled();
});
test("returns from Multicast to the focused lens card", async ({ page }) => {
  await page.goto("/protocols?mode=demo");
  await page.getByTestId("protocol-card-multicast").click();
  await page.getByRole("link", { name: "All protocols" }).click();
  await expect(page.getByTestId("protocol-card-multicast")).toBeFocused();
});
test("shows one actionable no-coverage verdict", async ({ page }) => {
  await page.goto(
    "/tests/browser/protocols.html?scenario=sample_lens&state=unavailable&theme=light",
  );
  await expect(page.getByTestId("protocol-state-unavailable")).toContainText(
    "Setup",
  );
  await expect(page.getByText("Not covered", { exact: true })).toHaveCount(1);
});
test("offers functional example device and impact targets", async ({
  page,
}) => {
  await page.goto("/device?mode=demo");
  await page.getByRole("link", { name: /Explore example device/ }).click();
  await expect(page).toHaveURL(/id=192.0.2.73/);
  await page.goto("/impact?mode=demo");
  await page.getByRole("button", { name: "Try leaf-101" }).click();
  await expect(page.locator(".atlas-impact-headline")).toContainText(
    "leaf-101 down",
  );
});
