import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { HeatMatrix } from "./HeatMatrix";
import { isSafeLink, ProtocolLensLayout } from "./ProtocolLensLayout";
import { StatusChip } from "./StatusChip";

interface Row {
  id: string;
  name: string;
  attention: boolean;
  status?: "ok" | "attention" | "not_covered";
}

describe("isSafeLink", () => {
  it("accepts same-origin paths and https only", () => {
    expect(isSafeLink("/en-US/app/search/search?q=x")).toBe(true);
    expect(isSafeLink("https://splunk.example.com/x")).toBe(true);
    expect(isSafeLink("javascript:alert(1)")).toBe(false);
    expect(isSafeLink("http://example.com")).toBe(false);
    expect(isSafeLink(undefined)).toBe(false);
  });

  it("rejects protocol-relative forms browsers normalize off-site", () => {
    expect(isSafeLink("//evil.example")).toBe(false);
    expect(isSafeLink("/\\evil.example")).toBe(false);
    expect(isSafeLink("/\t/evil.example")).toBe(false);
    expect(isSafeLink("/\n/evil.example")).toBe(false);
  });
});

describe("ProtocolLensLayout verdict status under degraded sources", () => {
  function renderVerdict(
    verdictStatus: "ok" | "none_observed" | "attention",
    bannerState?: "partial",
  ) {
    return renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="Test Lens"
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="attention"
        coverageLabel="2 sources"
        verdict="2 of 2 pairs within bounds."
        verdictStatus={verdictStatus}
        banner={
          bannerState
            ? { state: bannerState, reason: "One source was blocked." }
            : undefined
        }
        kpis={[]}
        rows={[{ id: "a", name: "a", attention: false }]}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );
  }

  it("never renders a green OK verdict next to a partial banner", () => {
    expect(renderVerdict("ok", "partial")).toContain("pl-verdict-attention");
    expect(renderVerdict("none_observed", "partial")).toContain(
      "pl-verdict-unknown",
    );
    expect(renderVerdict("ok")).toContain("pl-verdict-ok");
  });

  it("downgrades ok chips nested inside lens-owned wrapper components under a partial banner", () => {
    const WrappedChip = ({ status }: { status: "ok" | "attention" }) => (
      <div className="lens-owned">
        <StatusChip status={status} label="OK" />
      </div>
    );
    const WrappedMatrix = () => (
      <section>
        <HeatMatrix
          title="Matrix"
          rowHeader="Row"
          rows={["a"]}
          columns={["c1"]}
          cells={[{ row: "a", col: "c1", status: "ok", value: "0%" }]}
        />
      </section>
    );
    const render = (view: "overview" | "matrix") =>
      renderToStaticMarkup(
        <ProtocolLensLayout<Row>
          title="Test Lens"
          scope="prod:dc1"
          scopes={["prod:dc1"]}
          earliest={1700000000}
          latest={1700003600}
          view={view}
          coverageStatus="attention"
          coverageLabel="1 source"
          verdict="Partial."
          verdictStatus="unknown"
          banner={{ state: "partial", reason: "One source was blocked." }}
          kpis={[]}
          rows={[{ id: "r", name: "row", attention: false }]}
          columns={[
            {
              key: "status",
              header: "Status",
              render: () => <WrappedChip status="ok" />,
            },
          ]}
          matrixView={<WrappedMatrix />}
          onScopeChange={vi.fn()}
          onViewChange={vi.fn()}
          onInvestigate={vi.fn()}
          onBackToHub={vi.fn()}
        />,
      );
    const overview = render("overview");
    expect(overview).toContain("lens-owned");
    expect(overview).not.toContain("pl-status-ok");
    expect(overview).toContain("pl-status-unknown");
    expect(overview).not.toMatch(/>OK</);
    const matrix = render("matrix");
    expect(matrix).not.toContain("pl-cell-ok");
    expect(matrix).toContain("pl-cell-unknown");
  });

  it("downgrades ok KPI tiles, table rows, and HeatMatrix cells to unknown under partial/blocked/loading banners while preserving attention and not_covered", () => {
    const renderWithBanner = (
      banner: { state: "partial" | "blocked"; reason?: string } | undefined,
      view: "overview" | "matrix" = "overview",
      testRows: Row[] = [
        { id: "r-ok", name: "row-ok", attention: false, status: "ok" },
        {
          id: "r-nc",
          name: "row-nc",
          attention: false,
          status: "not_covered",
        },
      ],
    ) =>
      renderToStaticMarkup(
        <ProtocolLensLayout<Row>
          title="Test Lens"
          scope="prod:dc1"
          scopes={["prod:dc1"]}
          earliest={1700000000}
          latest={1700003600}
          view={view}
          coverageStatus="attention"
          coverageLabel="2 sources"
          verdict="1 row needs attention."
          verdictStatus="attention"
          banner={banner}
          kpis={[
            {
              id: "k-ok",
              label: "Healthy Metric",
              value: "10",
              unit: "flows",
              status: "ok",
            },
            {
              id: "k-attn",
              label: "Flagged Metric",
              value: "2",
              unit: "flows",
              status: "attention",
            },
            {
              id: "k-nc",
              label: "Uncollected Metric",
              value: "Not covered",
              status: "not_covered",
            },
          ]}
          rows={testRows}
          columns={[
            { key: "name", header: "Host", render: (r) => r.name },
            {
              key: "status",
              header: "Status",
              render: (r) => <StatusChip status={r.status ?? "ok"} />,
            },
          ]}
          matrixView={
            <>
              <HeatMatrix
                title="Matrix"
                rowHeader="Row"
                rows={["a"]}
                columns={["c1", "c2", "c3"]}
                cells={[
                  { row: "a", col: "c1", status: "ok", value: "0%" },
                  { row: "a", col: "c2", status: "attention", value: "5%" },
                  {
                    row: "a",
                    col: "c3",
                    status: "not_covered",
                    value: "Not covered",
                  },
                ]}
              />
            </>
          }
          onScopeChange={vi.fn()}
          onViewChange={vi.fn()}
          onInvestigate={vi.fn()}
          onBackToHub={vi.fn()}
        />,
      );

    // Baseline complete render preserves ok
    const cleanOverview = renderWithBanner(undefined, "overview");
    expect(cleanOverview).toContain("pl-kpi-tile-ok");
    expect(cleanOverview).toContain("pl-status-ok");

    // Partial banner (non-cap) downgrades ok -> unknown on KPIs, rows, and matrix cells
    const partialOverview = renderWithBanner(
      { state: "partial", reason: "One source was blocked." },
      "overview",
    );
    expect(partialOverview).not.toContain("pl-kpi-tile-ok");
    expect(partialOverview).not.toContain("pl-kpi-icon-ok");
    expect(partialOverview).not.toContain("pl-status-ok");
    expect(partialOverview).toContain("pl-kpi-tile-unknown");
    expect(partialOverview).toContain("pl-status-unknown");
    expect(partialOverview).toContain("pl-kpi-tile-attention");
    expect(partialOverview).toContain("pl-kpi-tile-not_covered");
    expect(partialOverview).toContain("pl-status-not_covered");

    // Flagged rows preserve attention under partial banner
    const partialFlagged = renderWithBanner(
      { state: "partial", reason: "One source was blocked." },
      "overview",
      [
        {
          id: "r-attn",
          name: "row-attn",
          attention: true,
          status: "attention",
        },
      ],
    );
    expect(partialFlagged).toContain("pl-status-attention");
    expect(partialFlagged).not.toContain("pl-status-ok");

    const partialMatrix = renderWithBanner(
      { state: "partial", reason: "One source was blocked." },
      "matrix",
    );
    expect(partialMatrix).not.toContain("pl-cell-ok");
    expect(partialMatrix).not.toContain("pl-status-ok");
    expect(partialMatrix).toContain("pl-cell-unknown");
    expect(partialMatrix).toContain("pl-cell-attention");
    expect(partialMatrix).toContain("pl-cell-not_covered");

    // Cap-only banner still shows rows and Capped pill, while never showing ok
    const capOnlyOverview = renderWithBanner(
      {
        state: "partial",
        reason: "Sample capped at 256 rows — narrow the UTC window or filter.",
      },
      "overview",
    );
    expect(capOnlyOverview).toContain("row-ok");
    expect(capOnlyOverview).toContain('data-testid="protocol-cap-indicator"');
    expect(capOnlyOverview).not.toContain(
      'data-testid="protocol-state-banner"',
    );
    expect(capOnlyOverview).not.toContain("pl-kpi-tile-ok");
    expect(capOnlyOverview).not.toContain("pl-status-ok");
    expect(capOnlyOverview).toContain("pl-kpi-tile-unknown");
    expect(capOnlyOverview).toContain("pl-status-unknown");

    // Blocked banner hides body and never renders ok
    const blockedOverview = renderWithBanner(
      { state: "blocked", reason: "Access denied." },
      "overview",
    );
    expect(blockedOverview).not.toContain("pl-kpi-tile-ok");
    expect(blockedOverview).not.toContain("pl-status-ok");
  });
});

describe("ProtocolLensLayout metric picker", () => {
  it("keeps the catalog out of the closed picker DOM and uses disclosure attributes", () => {
    const html = renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="Test Lens"
        lensId="ai_fabric"
        extraMetrics={["symbol_errors"]}
        onExtraMetricsChange={vi.fn()}
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="RDMA health is within bounds."
        verdictStatus="ok"
        kpis={[]}
        rows={[{ id: "a", name: "a", attention: false }]}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );
    expect(html).toContain('data-testid="protocol-metric-picker"');
    expect(html).toContain('title="Add metrics"');
    expect(html).toContain('data-has-selection="true"');
    expect(html).not.toContain("aria-pressed=");
    expect(html).not.toContain("protocol-metric-picker-panel");
    expect(html).not.toContain("IB symbol errors");
  });

  it("renders formatted extra values in a separated drawer section and downgrades missing extras to Unknown under partial banner", () => {
    interface RoutingTestRow extends Row {
      peerAsn?: number;
    }
    const okHtml = renderToStaticMarkup(
      <ProtocolLensLayout<RoutingTestRow>
        title="Routing"
        lensId="routing"
        extraMetrics={["bgpPeerRemoteAs", "local_asn"]}
        selectedId="r1"
        onExtraMetricsChange={vi.fn()}
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="1 peer healthy."
        verdictStatus="ok"
        kpis={[]}
        rows={[{ id: "r1", name: "leaf1", attention: false, peerAsn: 65001 }]}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        drawerOpen
        drawerBody={<div>Base detail</div>}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );
    expect(okHtml).toContain('data-testid="protocol-extra-metrics"');
    expect(okHtml).toContain("Added metrics");
    expect(okHtml).toContain("65001");
    expect(okHtml).not.toContain("65.0k");
    expect(okHtml).toContain("pl-status-not_covered");

    const partialHtml = renderToStaticMarkup(
      <ProtocolLensLayout<RoutingTestRow>
        title="Routing"
        lensId="routing"
        extraMetrics={["local_asn"]}
        selectedId="r1"
        onExtraMetricsChange={vi.fn()}
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="attention"
        coverageLabel="Partial"
        verdict="Partial evidence."
        verdictStatus="unknown"
        banner={{ state: "partial", reason: "One source failed." }}
        kpis={[]}
        rows={[{ id: "r1", name: "leaf1", attention: false }]}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        drawerOpen
        drawerBody={<div>Base detail</div>}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );
    expect(partialHtml).toContain("pl-status-unknown");
    expect(partialHtml).not.toContain("pl-status-not_covered");

    for (const degradedState of ["estimate_only", "stale_config"] as const) {
      const degradedHtml = renderToStaticMarkup(
        <ProtocolLensLayout<RoutingTestRow>
          title="Routing"
          lensId="routing"
          extraMetrics={["local_asn"]}
          selectedId="r1"
          onExtraMetricsChange={vi.fn()}
          scope="prod:dc1"
          scopes={["prod:dc1"]}
          earliest={1700000000}
          latest={1700003600}
          view="overview"
          coverageStatus="unknown"
          coverageLabel="Unknown"
          verdict="Degraded."
          verdictStatus="unknown"
          banner={{ state: degradedState, reason: "Degraded state." }}
          kpis={[]}
          rows={[{ id: "r1", name: "leaf1", attention: false }]}
          columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
          drawerOpen
          drawerBody={<div>Base detail</div>}
          onScopeChange={vi.fn()}
          onViewChange={vi.fn()}
          onInvestigate={vi.fn()}
          onBackToHub={vi.fn()}
        />,
      );
      expect(degradedHtml).toContain("pl-status-unknown");
      expect(degradedHtml).not.toContain("pl-status-not_covered");
    }
  });

  it("does not crash when passed a malformed extraMetrics prop", () => {
    const html = renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="Test Lens"
        lensId="ai_fabric"
        extraMetrics={["rdma_*"]}
        onExtraMetricsChange={vi.fn()}
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="OK."
        verdictStatus="ok"
        kpis={[]}
        rows={[]}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );
    expect(html).toContain('data-testid="protocol-metric-picker"');
  });
});

describe("ProtocolLensLayout healthy row preview cap", () => {
  it("collapses > 20 healthy rows to the first 20 with a Show all (N) trigger", () => {
    const rows: Row[] = Array.from({ length: 28 }, (_, idx) => ({
      id: `r-${idx}`,
      name: `host-${idx}`,
      attention: false,
    }));

    const html = renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="Test Lens"
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="All 28 hosts healthy."
        verdictStatus="ok"
        kpis={[]}
        rows={rows}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );

    expect(html).toContain("host-0");
    expect(html).toContain("host-19");
    expect(html).not.toContain("host-20");
    expect(html).toContain("Show all (28)");
  });

  it("caps long all-flagged tables at 20 rows initially behind Show all and folds cap-only banners into the verdict", () => {
    const rows: Row[] = Array.from({ length: 22 }, (_, idx) => ({
      id: `f-${idx}`,
      name: `flagged-${idx}`,
      attention: true,
    }));

    const html = renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="Test Lens"
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="22 hosts need attention."
        verdictStatus="attention"
        banner={{
          state: "partial",
          reason:
            "Sample capped at row limit — narrow the UTC window or filter.",
        }}
        kpis={[]}
        rows={rows}
        columns={[{ key: "name", header: "Host", render: (r) => r.name }]}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );

    expect(html).toContain("flagged-19");
    expect(html).not.toContain("flagged-20");
    expect(html).toContain("Show all (22)");
    expect(html).toContain('data-testid="protocol-cap-indicator"');
    expect(html).not.toContain('data-testid="protocol-state-banner"');
  });

  it("renders SPL filter bar, bidirectional toggle, window preset selector, table quick-search, and Focus flow button", () => {
    const html = renderToStaticMarkup(
      <ProtocolLensLayout<Row>
        title="TCP Health"
        scope="prod:dc1"
        scopes={["prod:dc1"]}
        earliest={1700000000}
        latest={1700003600}
        view="overview"
        coverageStatus="ok"
        coverageLabel="1 source"
        verdict="1 flow healthy."
        verdictStatus="ok"
        kpis={[]}
        rows={[{ id: "r-1", name: "10.0.0.1 -> 10.0.0.2", attention: false }]}
        columns={[{ key: "name", header: "Flow", render: (r) => r.name }]}
        filter={{ src: "10.0.0.1", port: "443", bidirectional: true }}
        filterFields={[
          {
            key: "src",
            label: "Source IP",
            placeholder: "Source IP",
            primary: true,
          },
          {
            key: "dst",
            label: "Dest IP",
            placeholder: "Dest IP",
            primary: true,
          },
          { key: "port", label: "Port", placeholder: "Port", primary: true },
        ]}
        supportsBidirectional
        onApplyFilter={vi.fn()}
        onWindowChange={vi.fn()}
        drawerOpen
        drawerTitle="Flow Detail"
        drawerBody={<div>Detail</div>}
        onFocusFlow={vi.fn()}
        onScopeChange={vi.fn()}
        onViewChange={vi.fn()}
        onInvestigate={vi.fn()}
        onBackToHub={vi.fn()}
      />,
    );

    expect(html).toContain('data-testid="protocol-filter-bar"');
    expect(html).toContain('data-testid="protocol-filter-src"');
    expect(html).toContain('data-testid="protocol-filter-port"');
    expect(html).toContain('data-testid="protocol-filter-bidir"');
    expect(html).toContain('data-testid="protocol-window-select"');
    expect(html).toContain('data-testid="protocol-table-search"');
    expect(html).toContain('data-testid="protocol-focus-flow"');
    expect(html).toContain("10.0.0.1");
    expect(html).toContain("443");
  });
});
