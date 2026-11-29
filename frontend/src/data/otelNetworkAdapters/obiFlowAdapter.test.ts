import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  OBI_ADAPTER_ID,
  OBI_EXPERIMENTAL_OPT_IN_DEFAULT,
  OBI_MATURITY,
  OBI_SCHEMA_QUALIFIED,
  OBI_SPAN_PROJECTED_FIELDS,
  areFlowPlanesMergeable,
  assertNoCrossPlaneFlowMix,
  assertObiNoDoubleCount,
  buildObiMetricsMstatsSpl,
  buildObiSpanSearch,
  evaluateObiClusterOptIn,
  normalizeObiBatch,
  normalizeObiObservation,
} from "./index";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const OBI_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/otel-network/obi_ebpf_flows.ndjson",
);

function readNdjson(filePath: string): Array<Record<string, unknown>> {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  return raw
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("obiFlowAdapter", () => {
  it("defaults experimental opt-in to false and marks schema unqualified", () => {
    expect(OBI_ADAPTER_ID).toBe("otel_obi_ebpf");
    expect(OBI_EXPERIMENTAL_OPT_IN_DEFAULT).toBe(false);
    expect(OBI_MATURITY).toBe("alpha_unqualified");
    expect(OBI_SCHEMA_QUALIFIED).toBe(false);
    expect(OBI_SPAN_PROJECTED_FIELDS).not.toContain("_raw");
    expect(OBI_SPAN_PROJECTED_FIELDS).not.toContain("http_url");
    expect(OBI_SPAN_PROJECTED_FIELDS).not.toContain("url.full");
    expect(OBI_SPAN_PROJECTED_FIELDS).not.toContain("db.statement");
    expect(OBI_SPAN_PROJECTED_FIELDS).not.toContain("src_user");
  });

  it("blocks activation by default when optIn is omitted or false", () => {
    const decision = evaluateObiClusterOptIn({
      cluster: "calico-prod-west",
      cni: "calico",
      hubbleActive: false,
    });
    expect(decision.enabled).toBe(false);
    if (!decision.enabled) {
      expect(decision.blockCode).toBe("opt_in_required");
    }
    expect(() =>
      assertObiNoDoubleCount({
        cluster: "calico-prod-west",
        cni: "calico",
      }),
    ).toThrow(/opt-in/i);
  });

  it("prevents double-counting when Cilium/Hubble is active even if optIn is true", () => {
    const hubbleFlagDecision = evaluateObiClusterOptIn({
      cluster: "calico-prod-west",
      optIn: true,
      hubbleActive: true,
      cni: "calico",
    });
    expect(hubbleFlagDecision.enabled).toBe(false);
    if (!hubbleFlagDecision.enabled) {
      expect(hubbleFlagDecision.blockCode).toBe(
        "hubble_active_double_count_guard",
      );
    }

    const ciliumCniDecision = evaluateObiClusterOptIn({
      cluster: "cilium-prod-east",
      optIn: true,
      cni: "cilium",
    });
    expect(ciliumCniDecision.enabled).toBe(false);
    if (!ciliumCniDecision.enabled) {
      expect(ciliumCniDecision.blockCode).toBe("cilium_cni_use_hubble");
    }

    const sourceListDecision = evaluateObiClusterOptIn({
      cluster: "mixed-prod",
      optIn: true,
      activeSources: ["otel:k8s:events", "cilium:hubble:flow"],
    });
    expect(sourceListDecision.enabled).toBe(false);
    if (!sourceListDecision.enabled) {
      expect(sourceListDecision.blockCode).toBe(
        "hubble_active_double_count_guard",
      );
    }
  });

  it("blocks unsupported runtimes (Fargate, GKE Autopilot, Windows, FIPS)", () => {
    for (const distribution of [
      "eks/fargate",
      "gke/autopilot",
      "windows",
      "fips",
    ]) {
      const decision = evaluateObiClusterOptIn({
        cluster: "managed-cluster",
        optIn: true,
        cni: "calico",
        distribution,
      });
      expect(decision.enabled).toBe(false);
      if (!decision.enabled) {
        expect(decision.blockCode).toBe("unsupported_runtime");
      }
    }
  });

  it("allows opted-in non-Cilium Linux cluster and rejects cross-plane flow mixing", () => {
    const decision = evaluateObiClusterOptIn({
      cluster: "calico-prod-west",
      optIn: true,
      cni: "calico",
      hubbleActive: false,
      distribution: "eks-linux-amd64",
    });
    expect(decision.enabled).toBe(true);

    expect(areFlowPlanesMergeable("otel_obi_ebpf", "otel_obi_ebpf")).toBe(true);
    expect(areFlowPlanesMergeable("otel_obi_ebpf", "cilium_hubble")).toBe(
      false,
    );
    expect(areFlowPlanesMergeable("otel_obi_ebpf", "stream_netflow")).toBe(
      false,
    );
    expect(areFlowPlanesMergeable("otel_obi_ebpf", "stream_sflow")).toBe(false);

    expect(() =>
      assertNoCrossPlaneFlowMix([
        { sourcetype: "otel:traces" },
        { sourcetype: "cilium:hubble:flow" },
      ]),
    ).toThrow(/double-counting/i);
  });

  it("builds bounded OBI span and mstats SPL queries only when opted in without Hubble", () => {
    expect(() =>
      buildObiSpanSearch({
        index: "otel_traces",
        cluster: "calico-prod-west",
        optIn: false,
        cni: "calico",
      }),
    ).toThrow(/opt-in/i);

    const spanSpl = buildObiSpanSearch({
      index: "otel_traces",
      earliest: 1764246600,
      latest: 1764246900,
      cluster: "calico-prod-west",
      maxRows: 40,
      optIn: true,
      cni: "calico",
      hubbleActive: false,
    });
    expect(spanSpl).toContain('index="otel_traces"');
    expect(spanSpl).toContain("| head 41 | table ");
    expect(spanSpl).not.toContain("_raw");
    expect(spanSpl).not.toContain("http_url");
    expect(spanSpl).not.toContain("db.statement");

    const metricSpl = buildObiMetricsMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      cluster: "calico-prod-west",
      maxRows: 40,
      optIn: true,
      cni: "flannel",
      hubbleActive: false,
    });
    expect(metricSpl).toContain("| mstats");
    expect(metricSpl).toContain("http.server.request.duration");
    expect(metricSpl).toContain("| head 41");
    expect(metricSpl).not.toContain("_raw");
  });

  it("normalizes fixture OBI observations, strips sensitive fields, and rejects Hubble/NetFlow records", () => {
    const records = readNdjson(OBI_FIXTURE);
    const batch = normalizeObiBatch(
      records.map((rec, i) =>
        i === 0
          ? {
              ...rec,
              _raw: "raw-event",
              http_url: "https://example.invalid/checkout?token=abc",
              "url.full": "https://example.invalid/checkout?token=abc",
              "db.statement": "SELECT * FROM users",
              src_user: "alice",
              cookie: "session=secret",
            }
          : rec,
      ),
      {
        cluster: "calico-prod-west",
        optIn: true,
        cni: "calico",
        hubbleActive: false,
        maxRows: 50,
      },
    );

    expect(batch.enabled).toBe(true);
    expect(batch.rows).toHaveLength(3);
    expect(batch.mergeableWithHubbleOrNetflow).toBe(false);
    expect(batch.maturity).toBe("alpha_unqualified");
    expect(batch.rows[0].deliveryGuaranteed).toBe(false);
    expect(batch.rows[0].policyEnforcementClaimed).toBe(false);
    expect(batch.rows[0].destPort).toBe(8080);

    const serialized = JSON.stringify(batch);
    expect(serialized).not.toContain("raw-event");
    expect(serialized).not.toContain("token=abc");
    expect(serialized).not.toContain("SELECT * FROM users");
    expect(serialized).not.toContain("alice");
    expect(serialized).not.toContain("session=secret");

    const rejected = normalizeObiObservation(
      { sourcetype: "cilium:hubble:flow", src_ip: "10.42.0.5" },
      {
        cluster: "calico-prod-west",
        optIn: true,
        cni: "calico",
        hubbleActive: false,
      },
    );
    expect(rejected.status).toBe("rejected");
  });

  it("converts OTel SemConv seconds-based *.duration mstats fields x1000 to latencyMs while preserving duration_ms", () => {
    const baseOpts = {
      cluster: "calico-prod-west",
      optIn: true,
      cni: "calico" as const,
      hubbleActive: false,
    };

    const serverObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        http_server_latency: 0.0142,
        http_server_count: 42,
      },
      baseOpts,
    );
    expect(serverObs.status).toBe("ok");
    if (serverObs.status === "ok") {
      expect(serverObs.latencyMs).toBe(14.2);
      expect(serverObs.observedSamples).toBe(42);
    }

    const clientObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "frontend",
        http_client_latency: 0.0085,
      },
      baseOpts,
    );
    expect(clientObs.status).toBe("ok");
    if (clientObs.status === "ok") {
      expect(clientObs.latencyMs).toBe(8.5);
    }

    const rpcObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "auth",
        rpc_server_latency: 0.005,
      },
      baseOpts,
    );
    expect(rpcObs.status).toBe("ok");
    if (rpcObs.status === "ok") {
      expect(rpcObs.latencyMs).toBe(5);
    }

    const dbObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "orders",
        db_client_latency: 0.0224,
      },
      baseOpts,
    );
    expect(dbObs.status).toBe("ok");
    if (dbObs.status === "ok") {
      expect(dbObs.latencyMs).toBe(22.4);
    }

    // Span duration_ms remains in milliseconds without double-scaling
    const spanObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        duration_ms: 14.2,
      },
      baseOpts,
    );
    expect(spanObs.status).toBe("ok");
    if (spanObs.status === "ok") {
      expect(spanObs.latencyMs).toBe(14.2);
    }

    // Sub-millisecond ("us", "µs", "ns") and unknown duration units
    const usObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        http_server_latency: 500,
        unit: "us",
      },
      baseOpts,
    );
    expect(usObs.status).toBe("ok");
    if (usObs.status === "ok") {
      expect(usObs.latencyMs).toBe(0.5);
    }

    const microSignObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        http_server_latency: 1250,
        unit: "µs",
      },
      baseOpts,
    );
    expect(microSignObs.status).toBe("ok");
    if (microSignObs.status === "ok") {
      expect(microSignObs.latencyMs).toBe(1.25);
    }

    const nsUnitObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        http_server_latency: 2500000,
        unit: "ns",
      },
      baseOpts,
    );
    expect(nsUnitObs.status).toBe("ok");
    if (nsUnitObs.status === "ok") {
      expect(nsUnitObs.latencyMs).toBe(2.5);
    }

    const unknownUnitObs = normalizeObiObservation(
      {
        "k8s.cluster.name": "calico-prod-west",
        "service.name": "checkout",
        http_server_latency: 500,
        unit: "ticks",
      },
      baseOpts,
    );
    expect(unknownUnitObs.status).toBe("ok");
    if (unknownUnitObs.status === "ok") {
      expect(unknownUnitObs.latencyMs).toBeUndefined();
      expect(unknownUnitObs.limitations.join(" ")).toMatch(
        /Unsupported OBI duration unit/i,
      );
    }
  });
});
