"""Exercise graduated OpenConfig gNMI | mstats and event searches in the disposable Splunk lab."""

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
METRICS_INDEX = "netmetrics"
EVENTS_INDEX = "otel_traces"
EXCLUDED_FIELDS = (
    "_raw",
    "credentials",
    "community",
    "src" + "_user",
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
  const mod = await vite.ssrLoadModule('/frontend/src/trace/gnmi/search.ts');
  if (input.kind === 'mstats') {
    console.log(JSON.stringify(mod.buildGnmiMstatsSearchJob(input.options)));
  } else if (input.kind === 'events') {
    console.log(JSON.stringify(mod.buildGnmiEventSearch(input.options)));
  } else {
    throw new Error(`Unsupported kind: ${input.kind}`);
  }
} finally {
  await vite.close();
}
"""


def _build_spl(kind: str, options: dict):
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"kind": kind, "options": options}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend gNMI SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class OtelGnmiLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300
        self.scope = f"gnmi-lab-{self.token}"

    def test_gnmireverse_mstats_returns_interface_bgp_dom_qos_without_excluded_fields(
        self,
    ):
        """Ingest multi-vendor OpenConfig metrics into netmetrics and verify bounded | mstats queries."""
        t0 = self.earliest + 60
        lab.ingest_metrics(
            METRICS_INDEX,
            [
                {
                    "time": t0,
                    "host": "192.0.2.21",
                    "sourcetype": "otel:gnmireverse",
                    "fields": {
                        "atlas.scope": self.scope,
                        "gnmi.target": "192.0.2.21:6030",
                        "atlas.interface": "Ethernet1/1",
                        "atlas.ifindex": "1001",
                        "vendor": "arista",
                        "state": "UP",
                        "metric_name:openconfig.interfaces.interface.state.counters.in-discards": 4,
                        "metric_name:openconfig.interfaces.interface.state.counters.out-discards": 1,
                        "metric_name:openconfig.interfaces.interface.state.counters.carrier-transitions": 2,
                        "metric_name:openconfig.interfaces.interface.state.oper-status_state": 1,
                    },
                },
                {
                    "time": t0 + 5,
                    "host": "192.0.2.22",
                    "sourcetype": "otel:gnmireverse",
                    "fields": {
                        "atlas.scope": self.scope,
                        "gnmi.target": "192.0.2.22",
                        "network_instance": "default",
                        "neighbor_address": "198.51.100.2",
                        "vendor": "juniper",
                        "state": "ESTABLISHED",
                        "metric_name:openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.session-state": 1,
                        "metric_name:openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.state.peer-as": 65102,
                        "metric_name:openconfig.network-instances.network-instance.protocols.protocol.bgp.neighbors.neighbor.afi-safis.afi-safi.state.prefixes.received": 1420,
                    },
                },
                {
                    "time": t0 + 10,
                    "host": "192.0.2.21",
                    "sourcetype": "otel:gnmireverse",
                    "fields": {
                        "atlas.scope": self.scope,
                        "gnmi.target": "192.0.2.21:6030",
                        "component": "Ethernet1/1",
                        "atlas.interface": "Ethernet1/1",
                        "channel": "0",
                        "vendor": "arista",
                        "metric_name:openconfig.components.component.transceiver.physical-channels.channel.state.input-power.instant": -3.8,
                        "metric_name:openconfig.components.component.transceiver.physical-channels.channel.state.output-power.instant": -1.4,
                    },
                },
                {
                    "time": t0 + 15,
                    "host": "192.0.2.23",
                    "sourcetype": "otel:gnmireverse",
                    "fields": {
                        "atlas.scope": self.scope,
                        "gnmi.target": "192.0.2.23:57400",
                        "atlas.interface": "ethernet-1/1",
                        "queue_name": "af1",
                        "vendor": "nokia",
                        "metric_name:openconfig.qos.interfaces.interface.output.queues.queue.state.dropped-pkts": 19,
                    },
                },
            ],
        )

        checks = [
            ("interface_counters", "in_discards", "4"),
            ("bgp_neighbor", "bgp_prefixes_received", "1420"),
            ("transceiver_dom", "dom_rx_power", "-3.8"),
            ("qos_queue", "oc_qos_queue_drops", "19"),
        ]
        for family, alias, expected_val in checks:
            job = _build_spl(
                "mstats",
                {
                    "index": METRICS_INDEX,
                    "scope": self.scope,
                    "family": family,
                    "earliest": self.earliest,
                    "latest": self.latest + 60,
                    "maxRows": 25,
                    "transport": "gnmireverse",
                },
            )
            spl = job["search"]
            self.assertEqual(job["earliest"], self.earliest)
            self.assertEqual(job["latest"], self.latest + 60)
            self.assertNotIn("*", spl)
            self.assertNotIn("AND AND", spl)
            self.assertNotRegex(spl, r"\bearliest=")
            self.assertNotRegex(spl, r"\blatest=")
            for forbidden in EXCLUDED_FIELDS:
                self.assertNotIn(forbidden, spl)
            rows = _poll_search(spl, job["earliest"], job["latest"], min_rows=1)
            self.assertGreaterEqual(len(rows), 1, f"{family}: {spl}\n{rows!r}")
            self.assertEqual(str(rows[0].get(alias)), expected_val, rows)
            for row in rows:
                for forbidden in EXCLUDED_FIELDS:
                    self.assertNotIn(forbidden, row)

    def test_gnmi_event_search_projects_allowlist_and_excludes_sensitive_fields(self):
        """Ingest event-shaped gnmireverse records and confirm | table strips excluded fields."""
        event = {
            "row_type": "interface_context",
            "source": "gnmireverse",
            "atlas.scope": self.scope,
            "atlas.vendor": "sonic",
            "gnmi.mode": "gnmireverse",
            "gnmi.target": "192.0.2.24:50051",
            "atlas.interface": "Ethernet0",
            "atlas.ifindex": "3001",
            "metric_name": "openconfig.interfaces.interface.state.counters.in-discards",
            "value": 7,
            "credentials": "do-not-project",
            "community": "private",
            "src" + "_user": "alice",
        }
        envelope = {
            "time": self.earliest + 40,
            "host": "192.0.2.24",
            "source": "gnmireverse",
            "sourcetype": "otel:gnmireverse",
            "index": EVENTS_INDEX,
            "event": event,
        }
        lab._hec_post((json.dumps(envelope) + "\n").encode("utf-8"))

        spl = _build_spl(
            "events",
            {
                "index": EVENTS_INDEX,
                "scope": self.scope,
                "family": "interface_counters",
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 25,
                "transport": "gnmireverse",
            },
        )
        self.assertLess(spl.index("| head "), spl.index("| table "))
        for forbidden in EXCLUDED_FIELDS:
            self.assertNotIn(forbidden, spl)

        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0].get("atlas.interface"), "Ethernet0")
        for forbidden in EXCLUDED_FIELDS:
            self.assertNotIn(forbidden, rows[0])


if __name__ == "__main__":
    unittest.main()
