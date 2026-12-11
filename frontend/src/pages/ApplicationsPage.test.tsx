import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import type { UrlState } from "../app/urlState";
import { ApplicationsPage, buildCatalogSuggestions } from "./ApplicationsPage";
import type { CatalogRow } from "../data/catalog";

const row = (
  service: string,
  environment = "prod",
  cluster = "eks-1",
  namespace = "shop",
): CatalogRow => ({
  _key: service || "empty",
  service,
  environment,
  cluster,
  namespace,
});

const dummyState = (trace?: UrlState["trace"]): UrlState => ({
  args: {
    service: "frontend",
    environment: "demo",
    cluster: "demo-cluster",
    namespace: "shop",
  },
  earliest: "-15m",
  latest: "now",
  mode: "live",
  scenario: "aci",
  tab: "network",
  query: "",
  ...(trace ? { trace } : {}),
});

describe("buildCatalogSuggestions", () => {
  it("merges catalog services and captured queries without duplicates", () => {
    const options = buildCatalogSuggestions(
      [
        {
          _key: "1",
          service: "frontend",
          environment: "prod",
          cluster: "eks-1",
          namespace: "shop",
        },
      ],
      ["10.42.0.15", "frontend"],
    );
    expect(options.find((o) => o.value === "frontend")?.label).toContain(
      "prod",
    );
    expect(options.some((o) => o.value === "10.42.0.15")).toBe(true);
    expect(options.filter((o) => o.value === "frontend")).toHaveLength(1);
  });

  it("skips empty catalog services and captured queries", () => {
    const options = buildCatalogSuggestions(
      [row(""), row("checkout")],
      ["", "10.0.0.1"],
    );
    expect(options.map((option) => option.value)).toEqual([
      "checkout",
      "10.0.0.1",
    ]);
  });

  it("caps merged suggestions at 40", () => {
    const rows = Array.from({ length: 45 }, (_, index) => row(`svc-${index}`));
    const options = buildCatalogSuggestions(rows, ["extra-query"]);
    expect(options).toHaveLength(40);
    expect(options.some((option) => option.value === "extra-query")).toBe(
      false,
    );
  });
});

describe("ApplicationsPage explore chrome", () => {
  it("keeps the find label and collapses Trace/Device behind toggles", () => {
    const html = renderToStaticMarkup(
      <ApplicationsPage state={dummyState()} />,
    );
    expect(html).toContain('id="atlas-find-value"');
    expect(html).toContain("Find an address, EPG, or device");
    expect(html).toContain("Application, IP, MAC, EPG or device");
    expect(html).toContain(">Trace<");
    expect(html).toContain(">Device<");
    expect(html).not.toContain('aria-label="Trace source"');
    expect(html).not.toContain('aria-label="Device name or ID"');
    expect(html).not.toContain('aria-label="Investigate"');
  });

  it("opens the trace popover when a trace request is present", () => {
    const html = renderToStaticMarkup(
      <ApplicationsPage
        state={dummyState({ src: "10.0.0.1", dst: "10.0.0.2" })}
      />,
    );
    expect(html).toContain('aria-label="Trace path"');
    expect(html).toContain('aria-expanded="true"');
    expect(html).toContain("atlas-inline-popover");
  });
});
