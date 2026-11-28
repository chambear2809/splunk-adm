"""Exercise OTel network collector bounded SPL and | mstats queries in the Splunk lab."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import time
import unittest
import uuid

import lab

ROOT = Path(__file__).resolve().parents[2]
OTEL_FIXTURES = ROOT / "fixtures" / "otel-network"
EXCLUDED_SENSITIVE_FIELDS = (
    "_" + "raw",
    "http" + "_url",
    "url" + ".full",
    "db" + ".statement",
    "src" + "_user",
    "dest" + "_user",
    "pass" + "word",
)

FRONTEND_SPL_RUNNER = """
import { createServer } from 'vite';
import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const vite = await createServer({
  configFile: false,
  appType: 'custom',
  logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});
try {
  const mod = await vite.ssrLoadModule('/frontend/src/data/otelNetworkAdapters/index.ts');
  if (input.kind === 'call') {
    console.log(JSON.stringify(mod[input.fn](...input.args)));
  } else {
    throw new Error(`Unsupported kind: ${input.kind}`);
  }
} finally {
  await vite.close();
}
"""


def _call_frontend(fn: str, *args):
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"kind": "call", "fn": fn, "args": list(args)}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend OTel adapter call {fn} failed ({completed.returncode}): {completed.stderr}"
        )
    return json.loads(completed.stdout)


def _poll_search(
    spl: str,
    earliest: int,
    latest: int,
    min_rows: int,
    timeout: float = 30.0,
) -> list[dict]:
    deadline = time.monotonic() + timeout
    rows: list[dict] = []
    while True:
        rows = lab.search(spl, earliest, latest)
        if len(rows) >= min_rows or time.monotonic() >= deadline:
            return rows
        time.sleep(1.5)


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab")
class OtelNetworkLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300

    def test_cisco_os_device_and_interface_mstats_queries(self):
        """Ingest cisco_os metric fixtures and execute bounded | mstats SPL."""
        host = f"nxos-lab-{self.token}"
        t0 = self.earliest + 60
        fixture_rows = [
            json.loads(line)
            for line in (OTEL_FIXTURES / "cisco_os_metrics.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        metrics_payload: list[dict] = []
        for idx, rec in enumerate(fixture_rows):
            if rec.get("host") != "nxos-leaf-01":
                continue
            metric_name = rec["metric_name"]
            fields: dict = {
                f"metric_name:{metric_name}": rec["value"],
                "device.name": host,
                "cisco.os.type": "nxos",
            }
            if "network.interface.name" in rec:
                fields["network.interface.name"] = rec["network.interface.name"]
            if "direction" in rec:
                fields["direction"] = rec["direction"]
            metrics_payload.append(
                {
                    "time": t0 + (idx % 2) * 30,
                    "host": host,
                    "sourcetype": "otel:metrics",
                    "fields": fields,
                }
            )
            # Second sample so rate() has >=2 points on counters
            if (
                metric_name.startswith("system.network.")
                and metric_name != "system.network.interface.status"
            ):
                fields_t1 = dict(fields)
                fields_t1[f"metric_name:{metric_name}"] = float(rec["value"]) + 1000.0
                metrics_payload.append(
                    {
                        "time": t0 + 90,
                        "host": host,
                        "sourcetype": "otel:metrics",
                        "fields": fields_t1,
                    }
                )

        lab.ingest_metrics("netmetrics", metrics_payload)

        device_spl = _call_frontend(
            "buildCiscoOsDeviceMstatsSpl",
            {
                "index": "netmetrics",
                "earliest": self.earliest,
                "latest": self.latest + 180,
                "device": host,
                "maxRows": 25,
            },
        )
        self.assertIn("| head 26", device_spl)
        for excluded in EXCLUDED_SENSITIVE_FIELDS:
            self.assertNotIn(excluded, device_spl)

        device_rows = _poll_search(
            device_spl, self.earliest, self.latest + 180, min_rows=1
        )
        self.assertGreaterEqual(len(device_rows), 1, f"{device_spl}\n{device_rows!r}")
        self.assertEqual(str(device_rows[0].get("host")), host)

        if_spl = _call_frontend(
            "buildCiscoOsInterfaceMstatsSpl",
            {
                "index": "netmetrics",
                "earliest": self.earliest,
                "latest": self.latest + 180,
                "device": host,
                "interfaceDimension": "network.interface.name",
                "maxRows": 25,
            },
        )
        self.assertIn("| head 26", if_spl)
        if_rows = _poll_search(if_spl, self.earliest, self.latest + 180, min_rows=1)
        self.assertGreaterEqual(len(if_rows), 1, f"{if_spl}\n{if_rows!r}")

    def test_obi_ebpf_span_search_requires_opt_in_and_projects_safe_columns(self):
        """Verify OBI rejects unopted/Hubble-active clusters and returns bounded safe rows."""
        blocked = _call_frontend(
            "evaluateObiClusterOptIn",
            {
                "cluster": f"calico-lab-{self.token}",
                "optIn": True,
                "hubbleActive": True,
                "cni": "calico",
            },
        )
        self.assertFalse(blocked["enabled"])
        self.assertEqual(blocked["blockCode"], "hubble_active_double_count_guard")

        host_token = f"obi-lab-{self.token}"
        cluster_token = f"calico-lab-{self.token}"
        fixture_rows = [
            json.loads(line)
            for line in (OTEL_FIXTURES / "obi_ebpf_flows.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        envelopes: list[dict] = []
        for idx, rec in enumerate(fixture_rows):
            event = dict(rec)
            event.pop("_time", None)
            event["host"] = host_token
            event["k8s.cluster.name"] = cluster_token
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 10,
                    "host": host_token,
                    "source": "otel:traces",
                    "sourcetype": "otel:traces",
                    "index": "otel_traces",
                    "event": event,
                }
            )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        spl = _call_frontend(
            "buildObiSpanSearch",
            {
                "index": "otel_traces",
                "earliest": self.earliest,
                "latest": self.latest + 60,
                "cluster": cluster_token,
                "maxRows": 20,
                "optIn": True,
                "cni": "calico",
                "hubbleActive": False,
            },
        )
        self.assertIn("| head 21 | table ", spl)
        for excluded in EXCLUDED_SENSITIVE_FIELDS:
            self.assertNotIn(excluded, spl)

        rows = _poll_search(
            spl, self.earliest, self.latest + 60, min_rows=len(envelopes)
        )
        self.assertEqual(len(rows), len(envelopes))
        for row in rows:
            for excluded in EXCLUDED_SENSITIVE_FIELDS:
                self.assertNotIn(excluded, row)

    def test_k8s_net_events_and_prometheus_exporters(self):
        """Ingest k8s_events and FRR/CoreDNS/Envoy Prometheus metrics and verify bounded queries."""
        cluster_token = f"k8s-lab-{self.token}"
        event_rows = [
            json.loads(line)
            for line in (OTEL_FIXTURES / "k8s_net_events.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        envelopes: list[dict] = []
        for idx, rec in enumerate(event_rows):
            event = dict(rec)
            event.pop("_time", None)
            event["k8s.cluster.name"] = cluster_token
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 10,
                    "host": f"node-{self.token}",
                    "source": "otel:k8s:events",
                    "sourcetype": "otel:k8s:events",
                    "index": "k8s",
                    "event": event,
                }
            )
        lab._hec_post(
            ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        )

        k8s_spl = _call_frontend(
            "buildK8sNetEventsSearch",
            {
                "index": "k8s",
                "earliest": self.earliest,
                "latest": self.latest + 60,
                "cluster": cluster_token,
                "maxRows": 20,
            },
        )
        self.assertIn("| head 21 | table ", k8s_spl)
        # Note: k8s_net_events.ndjson has NetworkNotReady, FailedCreatePodSandBox,
        # and Unhealthy (CoreDNS); kube-system/CoreDNS Unhealthy is classified by
        # normalizeK8sNetEvents, while the SPL prefilter targets k8s_network_event_reasons.
        rows = _poll_search(k8s_spl, self.earliest, self.latest + 60, min_rows=2)
        self.assertEqual(len(rows), 2)
        reasons = {r.get("k8s.event.reason") for r in rows}
        self.assertIn("NetworkNotReady", reasons)
        self.assertNotIn("Scheduled", reasons)

        # Ingest FRR + CoreDNS + Envoy Prometheus metrics into netmetrics
        prom_rows = [
            json.loads(line)
            for line in (OTEL_FIXTURES / "prometheus_net_exporters.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        prom_host = f"prom-lab-{self.token}"
        t0 = self.earliest + 60
        metric_events: list[dict] = []
        for rec in prom_rows:
            metric_name = rec["metric_name"]
            fields = {
                f"metric_name:{metric_name}": rec["value"],
                "k8s.cluster.name": cluster_token,
            }
            for dim in (
                "vrf",
                "peer",
                "peer_as",
                "zone",
                "rcode",
                "type",
                "envoy_cluster_name",
            ):
                if dim in rec:
                    fields[dim] = rec[dim]
            metric_events.append(
                {
                    "time": t0,
                    "host": prom_host,
                    "sourcetype": "otel:metrics",
                    "fields": fields,
                }
            )
            if (
                metric_name.endswith("_total")
                or metric_name == "envoy_cluster_upstream_cx_connect_fail"
            ):
                fields_t1 = dict(fields)
                fields_t1[f"metric_name:{metric_name}"] = float(rec["value"]) + 10.0
                metric_events.append(
                    {
                        "time": t0 + 60,
                        "host": prom_host,
                        "sourcetype": "otel:metrics",
                        "fields": fields_t1,
                    }
                )
        lab.ingest_metrics("netmetrics", metric_events)

        frr_spl = _call_frontend(
            "buildFrrMetallbBgpMstatsSpl",
            {
                "index": "netmetrics",
                "earliest": self.earliest,
                "latest": self.latest + 180,
                "host": prom_host,
                "exporterKind": "frr",
                "maxRows": 20,
            },
        )
        self.assertIn("| head 21", frr_spl)
        frr_rows = _poll_search(frr_spl, self.earliest, self.latest + 180, min_rows=2)
        self.assertGreaterEqual(len(frr_rows), 2)

        coredns_spl = _call_frontend(
            "buildCoreDnsMstatsSpl",
            {
                "index": "netmetrics",
                "earliest": self.earliest,
                "latest": self.latest + 180,
                "host": prom_host,
                "maxRows": 20,
            },
        )
        self.assertNotIn("qname", coredns_spl)
        dns_rows = _poll_search(
            coredns_spl, self.earliest, self.latest + 180, min_rows=1
        )
        self.assertGreaterEqual(len(dns_rows), 1)

        envoy_spl = _call_frontend(
            "buildEnvoyMstatsSpl",
            {
                "index": "netmetrics",
                "earliest": self.earliest,
                "latest": self.latest + 180,
                "host": prom_host,
                "maxRows": 20,
            },
        )
        envoy_rows = _poll_search(
            envoy_spl, self.earliest, self.latest + 180, min_rows=1
        )
        self.assertGreaterEqual(len(envoy_rows), 1)
