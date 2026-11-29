"""Exercise hybrid cloud transit bounded SPL searches in the disposable Splunk lab."""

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
FIXTURES_DIR = ROOT / "fixtures" / "cloud-transit"
LAB_INDEX = "adm_alt_x"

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
  const mod = await vite.ssrLoadModule('/frontend/src/ecosystem/cloudTransit/index.ts');
  console.log(JSON.stringify(mod.buildCloudTransitSearch(input.source, input.config, input.selection)));
} finally {
  await vite.close();
}
"""


def _build_cloud_transit_spl(source: str, config: dict, selection: dict) -> str:
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"source": source, "config": config, "selection": selection}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend cloudTransit SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class CloudTransitLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 60
        self.earliest = self.latest - 600
        self.aws_host = f"aws-ta-hf-{self.token}"
        self.azure_host = f"mscs-hf-{self.token}"
        self.gcp_host = f"gcp-ta-hf-{self.token}"

    def _rewrite_timestamp(self, event_obj: dict, epoch: int) -> dict:
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
        if "Timestamp" in event_obj:
            event_obj["Timestamp"] = iso
        if "time" in event_obj:
            event_obj["time"] = iso
        if "interval" in event_obj and isinstance(event_obj["interval"], dict):
            event_obj["interval"]["startTime"] = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch - 60)
            )
            event_obj["interval"]["endTime"] = iso
        return event_obj

    def test_cloud_transit_isolated_provider_searches_without_raw(self):
        """Ingest AWS, Azure, and GCP transit fixtures and verify isolated bounded SPL."""
        envelopes: list[dict] = []
        provider_hosts = {
            "aws_transit.ndjson": self.aws_host,
            "azure_transit.ndjson": self.azure_host,
            "gcp_transit.ndjson": self.gcp_host,
        }
        event_time = self.earliest + 120
        for filename, host in provider_hosts.items():
            for line in (
                (FIXTURES_DIR / filename).read_text(encoding="utf-8").splitlines()
            ):
                if not line.strip():
                    continue
                rec = json.loads(line)
                event_obj = self._rewrite_timestamp(
                    json.loads(rec["event"]), event_time
                )
                envelopes.append(
                    {
                        "time": event_time,
                        "host": host,
                        "source": rec["source"],
                        "sourcetype": rec["sourcetype"],
                        "index": LAB_INDEX,
                        "event": event_obj,
                    }
                )

        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        config = {
            "source": "cloud_transit",
            "state": "active",
            "indexes": [LAB_INDEX],
            "authorities": [self.aws_host, self.azure_host, self.gcp_host],
            "schemaQualified": True,
            "staleAfterSeconds": 1800,
            "mappings": [
                {
                    "observer_kind": "cloud_transit",
                    "observer": self.aws_host,
                    "scope": "prod",
                    "cluster": "",
                    "mapping_status": "verified",
                    "account_id": "123456789012",
                    "region": "us-east-1",
                },
                {
                    "observer_kind": "cloud_transit",
                    "observer": self.azure_host,
                    "scope": "prod",
                    "cluster": "",
                    "mapping_status": "verified",
                    "region": "eastus2",
                },
                {
                    "observer_kind": "cloud_transit",
                    "observer": self.gcp_host,
                    "scope": "prod",
                    "cluster": "",
                    "mapping_status": "verified",
                    "region": "us-central1",
                },
            ],
        }
        selection = {
            "schemaVersion": 1,
            "workflow": "endpoint",
            "selectionId": f"lab-transit-{self.token}",
            "trafficContract": 1,
            "window": {"start": self.earliest, "end": self.latest},
            "scope": "prod",
            "addresses": ["10.40.1.15"],
            "contexts": [],
            "identityBasis": "scoped transit test",
            "configurationFingerprint": "a" * 64,
        }

        expected_counts = {
            ("aws_dx", "aws", 2),
            ("aws_tgw", "aws", 2),
            ("aws_natgw", "aws", 2),
            ("azure_expressroute", "azure", 2),
            ("azure_vwan", "azure", 2),
            ("gcp_cloud_router", "gcp", 4),
            ("gcp_interconnect", "gcp", 2),
        }

        for transit_source, provider, min_records in expected_counts:
            spl = _build_cloud_transit_spl(transit_source, config, selection)
            self.assertLess(spl.index("| head 10001"), spl.index("| fields ct_shape"))
            self.assertLess(
                spl.index("| eventstats count AS source_scan_count"),
                spl.index("| eval adm_keep=if(ct_source_match=1"),
            )
            self.assertIn("| fields - _raw", spl)
            self.assertNotRegex(spl, r"\b(join|append|multisearch)\b")

            rows = _poll_search(
                spl, self.earliest, self.latest, min_rows=min_records + 1
            )
            records = [r for r in rows if r.get("kind") == "supplemental_record"]
            completions = [
                r for r in rows if r.get("kind") == "supplemental_completion"
            ]
            self.assertEqual(len(completions), 1)
            self.assertEqual(
                len(records), min_records, f"{transit_source}: {records!r}"
            )
            self.assertEqual(len(rows), len(records) + 1, f"{transit_source}: {rows!r}")
            completion = completions[0]
            self.assertEqual(int(completion["returned_count"]), len(records))
            self.assertEqual(int(completion["input_count"]), len(records))
            self.assertGreaterEqual(
                int(completion["source_scan_count"]), int(completion["input_count"])
            )
            for row in records:
                self.assertNotIn("_raw", row)
                self.assertEqual(str(row.get("ct_parse_ok")), "1")
                self.assertEqual(str(row.get("ct_source_match")), "1")
                self.assertEqual(row.get("ct_provider"), provider)
                self.assertTrue(row.get("ct_metric_name"))
                self.assertTrue(row.get("ct_metric_unit"))
                self.assertTrue(row.get("ct_statistic"))

            by_metric = {r.get("ct_metric_name"): r for r in records}
            if transit_source == "aws_dx":
                self.assertEqual(
                    by_metric["VirtualInterfaceBgpStatus"].get("ct_statistic"),
                    "Minimum",
                )
                self.assertEqual(
                    by_metric["VirtualInterfaceBgpEvent"].get("ct_statistic"),
                    "Event",
                )
                self.assertEqual(
                    by_metric["VirtualInterfaceBgpEvent"].get("ct_bgp_state"),
                    "down",
                )
            elif transit_source == "aws_tgw":
                self.assertEqual(
                    by_metric["PacketDropCountBlackhole"].get("ct_statistic"),
                    "Sum",
                )
                self.assertEqual(by_metric["BytesIn"].get("ct_statistic"), "Sum")
            elif transit_source == "aws_natgw":
                self.assertEqual(
                    by_metric["ErrorPortAllocation"].get("ct_statistic"),
                    "Sum",
                )
                self.assertEqual(
                    by_metric["ActiveConnectionCount"].get("ct_statistic"),
                    "Maximum",
                )
            elif transit_source == "azure_expressroute":
                self.assertEqual(
                    by_metric["BgpAvailability"].get("ct_statistic"),
                    "Average",
                )
                self.assertEqual(
                    by_metric["BitsInPerSecond"].get("ct_statistic"),
                    "Average",
                )
            elif transit_source == "azure_vwan":
                self.assertEqual(
                    by_metric["BgpPeerStatus"].get("ct_statistic"),
                    "Average",
                )
                self.assertEqual(
                    by_metric["PacketDropCount"].get("ct_statistic"),
                    "Total",
                )
            elif transit_source == "gcp_cloud_router":
                self.assertEqual(
                    by_metric["router.googleapis.com/bgp/session_up"].get(
                        "ct_statistic"
                    ),
                    "GAUGE",
                )
                self.assertEqual(
                    by_metric["router.googleapis.com/bgp/session_up"].get(
                        "ct_bgp_state"
                    ),
                    "up",
                )
                self.assertEqual(
                    by_metric["router.googleapis.com/nat/allocated_ports"].get(
                        "ct_statistic"
                    ),
                    "GAUGE",
                )
                self.assertEqual(
                    by_metric["router.googleapis.com/nat/port_usage"].get(
                        "ct_statistic"
                    ),
                    "GAUGE",
                )
                self.assertEqual(
                    by_metric[
                        "router.googleapis.com/nat/dropped_sent_packets_count"
                    ].get("ct_statistic"),
                    "DELTA",
                )
                self.assertEqual(
                    by_metric[
                        "router.googleapis.com/nat/dropped_sent_packets_count"
                    ].get("ct_status_detail"),
                    "OUT_OF_RESOURCES",
                )
            elif transit_source == "gcp_interconnect":
                self.assertEqual(
                    by_metric[
                        "interconnect.googleapis.com/network/attachment/operational_status"
                    ].get("ct_statistic"),
                    "GAUGE",
                )
                self.assertEqual(
                    by_metric[
                        "interconnect.googleapis.com/network/interconnect/dropped_packets_count"
                    ].get("ct_statistic"),
                    "DELTA",
                )


if __name__ == "__main__":
    unittest.main()
