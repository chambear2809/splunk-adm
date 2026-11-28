import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  PROMETHEUS_MAX_ENTITY_CARDINALITY,
  PROMETHEUS_MAX_LABELS_PER_SERIES,
  PROMETHEUS_MAX_QUERY_DIMENSIONS,
  buildCoreDnsMstatsSpl,
  buildEnvoyMstatsSpl,
  buildFrrMetallbBgpMstatsSpl,
  buildK8sNetEventsSearch,
  normalizeCoreDnsMetricsRows,
  normalizeEnvoyMetricsRows,
  normalizeK8sNetEvents,
  normalizePrometheusBgpRows,
  validatePrometheusCardinalityGuard,
} from "./index";

const REPO_ROOT = path.resolve(__dirname, "../../../..");
const K8S_EVENTS_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/otel-network/k8s_net_events.ndjson",
);
const PROMETHEUS_FIXTURE = path.join(
  REPO_ROOT,
  "fixtures/otel-network/prometheus_net_exporters.ndjson",
);

function readNdjson(filePath: string): Array<Record<string, unknown>> {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  return raw
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

describe("k8sNetEventsAdapter", () => {
  it("builds bounded k8s_events search without _raw or wildcards", () => {
    expect(() =>
      buildK8sNetEventsSearch({ index: "unconfigured_optional" }),
    ).toThrow(/unconfigured/i);

    const spl = buildK8sNetEventsSearch({
      index: "k8s",
      earliest: 1764246600,
      latest: 1764246900,
      cluster: "calico-prod-west",
      maxRows: 30,
    });
    expect(spl).toContain('index="k8s"');
    expect(spl).toContain("NetworkNotReady");
    expect(spl).toContain("FailedCreatePodSandBox");
    expect(spl).toContain("| head 31 | table ");
    expect(spl).not.toContain("_raw");
    expect(spl).not.toContain("http_url");
  });

  it("normalizes NetworkNotReady, CNI IPAM, and DNS k8s_events while ignoring non-network Scheduled events and sanitizing secrets", () => {
    const records = readNdjson(K8S_EVENTS_FIXTURE);
    records[0] = {
      ...records[0],
      message:
        "network plugin is not ready; Authorization: Bearer secret-tok-1234 https://api.example.invalid/check?token=xyz",
      _raw: "raw-k8s",
    };

    const result = normalizeK8sNetEvents(records, { maxRows: 50 });
    expect(result.maturity).toBe("alpha_unqualified");
    expect(result.schemaQualified).toBe(false);
    expect(result.ignoredNonNetworkCount).toBe(1);
    expect(result.rows).toHaveLength(3);

    expect(result.rows[0].category).toBe("network_not_ready");
    expect(result.rows[0].status).toBe("attention");
    expect(result.rows[0].message).not.toContain("secret-tok-1234");
    expect(result.rows[0].message).not.toContain("token=xyz");
    expect(result.rows[0].message).toContain("[redacted]");

    expect(result.rows[1].category).toBe("cni_ipam");
    expect(result.rows[1].status).toBe("attention");

    expect(result.rows[2].category).toBe("dns_warning");
    expect(result.rows[2].status).toBe("attention");
  });

  it("enforces Prometheus cardinality limits and forbids high-cardinality or sensitive labels", () => {
    const ok = validatePrometheusCardinalityGuard({
      dimensions: ["host", "zone", "rcode", "type"],
      seriesLabels: ["host", "zone", "rcode", "type"],
    });
    expect(ok.maxEntities).toBe(PROMETHEUS_MAX_ENTITY_CARDINALITY);

    expect(() =>
      validatePrometheusCardinalityGuard({
        dimensions: ["host", "zone"],
        seriesLabels: Array.from(
          { length: PROMETHEUS_MAX_LABELS_PER_SERIES + 1 },
          (_, i) => `lbl_${i}`,
        ),
      }),
    ).toThrow(/label limit/i);

    expect(() =>
      validatePrometheusCardinalityGuard({
        dimensions: Array.from(
          { length: PROMETHEUS_MAX_QUERY_DIMENSIONS + 1 },
          (_, i) => `dim_${i}`,
        ),
      }),
    ).toThrow(/cardinality limit/i);

    for (const forbidden of [
      "qname",
      "client_ip",
      "http_url",
      "src_user",
      "_raw",
    ]) {
      expect(() =>
        validatePrometheusCardinalityGuard({
          dimensions: ["host"],
          seriesLabels: ["host", forbidden],
        }),
      ).toThrow(/forbidden|dropped/i);
    }
  });

  it("builds bounded | mstats queries for FRR, MetalLB, CoreDNS, and Envoy and enforces entity caps on normalization", () => {
    const frrSpl = buildFrrMetallbBgpMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      exporterKind: "frr",
      maxRows: 40,
    });
    expect(frrSpl).toContain("frr_bgp_peer_state");
    expect(frrSpl).toContain("| head 41");
    expect(frrSpl).not.toContain("qname");

    const metallbSpl = buildFrrMetallbBgpMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      exporterKind: "metallb",
      maxRows: 40,
    });
    expect(metallbSpl).toContain("metallb_bgp_session_up");
    expect(metallbSpl).toContain("| head 41");

    const corednsSpl = buildCoreDnsMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      maxRows: 40,
    });
    expect(corednsSpl).toContain("coredns_dns_responses_total");
    expect(corednsSpl).toContain("BY host zone rcode type");
    expect(corednsSpl).not.toContain("qname");

    const envoySpl = buildEnvoyMstatsSpl({
      index: "netmetrics",
      earliest: 1764246600,
      latest: 1764246900,
      maxRows: 40,
    });
    expect(envoySpl).toContain("envoy_cluster_upstream_cx_active");
    expect(envoySpl).toContain("BY host envoy_cluster_name");

    const promFixtures = readNdjson(PROMETHEUS_FIXTURE);
    const bgpRows = normalizePrometheusBgpRows(
      promFixtures.filter(
        (r) =>
          String(r.metric_name).startsWith("frr_") ||
          String(r.metric_name).startsWith("metallb_"),
      ),
    );
    expect(bgpRows.rows).toHaveLength(3);
    expect(bgpRows.rows[0].exporter).toBe("frr");
    expect(bgpRows.rows[0].status).toBe("ok");
    expect(bgpRows.rows[1].status).toBe("attention");
    expect(bgpRows.rows[2].exporter).toBe("metallb");

    const dnsBatch = normalizeCoreDnsMetricsRows(
      promFixtures.filter(
        (r) => r.metric_name === "coredns_dns_responses_total",
      ),
    );
    expect(dnsBatch.rows).toHaveLength(2);
    expect(dnsBatch.rows[1].status).toBe("attention");

    const overflowInput = Array.from(
      { length: PROMETHEUS_MAX_ENTITY_CARDINALITY + 15 },
      (_, i) => ({
        host: `envoy-edge-${i}`,
        envoy_cluster_name: `svc_${i}`,
        upstream_cx_active: 10,
      }),
    );
    const envoyBatch = normalizeEnvoyMetricsRows(overflowInput);
    expect(envoyBatch.rows).toHaveLength(PROMETHEUS_MAX_ENTITY_CARDINALITY);
    expect(envoyBatch.coverage.cardinalityCapped).toBe(true);
    expect(envoyBatch.coverage.droppedForCardinality).toBe(15);
  });
});
