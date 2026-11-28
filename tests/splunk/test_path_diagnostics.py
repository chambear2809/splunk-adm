"""Exercise pathDiagnostics SPL builders in the disposable Splunk lab."""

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
FIXTURES = ROOT / "fixtures" / "path-diagnostics"
LAB_INDEX = "netflow"
EXCLUDED_FIELDS = (
    "http" + "_url",
    "src" + "_user",
    "dest" + "_user",
    "_raw",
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
  const mod = await vite.ssrLoadModule('/frontend/src/trace/pathDiagnostics/search.ts');
  const fn = mod[input.fn];
  if (typeof fn !== 'function') {
    throw new Error(`Unknown builder: ${input.fn}`);
  }
  console.log(JSON.stringify(fn(input.options)));
} finally {
  await vite.close();
}
"""


def _build_spl(fn: str, options: dict) -> str:
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"fn": fn, "options": options}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend pathDiagnostics SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class PathDiagnosticsLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300

    def test_mtu_mismatch_and_icmp_ptb_spl_queries(self):
        """Ingest MTU mismatch + ICMP PTB fixtures and verify bounded SPL returns expected rows."""
        host_token = f"path-mtu-{self.token}"
        lines = (
            (FIXTURES / "mtu_mismatch.ndjson").read_text(encoding="utf-8").splitlines()
        )
        envelopes: list[dict] = []
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            event = dict(rec["event"])
            if rec["sourcetype"] == "sc4snmp:event":
                event_host = "192.0.2.12:161"
            else:
                event_host = host_token
            envelopes.append(
                {
                    "time": self.earliest + 20 + idx * 5,
                    "host": event_host,
                    "source": rec["source"],
                    "sourcetype": rec["sourcetype"],
                    "index": LAB_INDEX,
                    "event": event,
                }
            )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        ingested = _poll_search(
            f'search index="{LAB_INDEX}" (host="{host_token}" OR host="192.0.2.12:161") | head 10 | table sourcetype',
            self.earliest,
            self.latest,
            min_rows=len(envelopes),
        )
        self.assertGreaterEqual(len(ingested), len(envelopes))

        dme_spl = _build_spl(
            "buildDmeMtuSearch",
            {
                "index": LAB_INDEX,
                "device": host_token,
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 25,
            },
        )
        self.assertLess(dme_spl.index("| head "), dme_spl.index("| table "))
        dme_rows = _poll_search(dme_spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(str(dme_rows[0].get("mtu")), "1500")

        icmp_spl = _build_spl(
            "buildIcmpPtbSearch",
            {
                "index": LAB_INDEX,
                "srcIp": "10.10.20.11",
                "dstIp": "10.30.40.25",
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 25,
            },
        )
        self.assertLess(icmp_spl.index("| head "), icmp_spl.index("| table "))
        icmp_rows = _poll_search(icmp_spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(str(icmp_rows[0].get("type")), "3")
        self.assertEqual(str(icmp_rows[0].get("code")), "4")

        tcp_spl = _build_spl(
            "buildTcpStallSearch",
            {
                "index": LAB_INDEX,
                "srcIp": "10.10.20.11",
                "dstIp": "10.30.40.25",
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 25,
            },
        )
        tcp_rows = _poll_search(tcp_spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(str(tcp_rows[0].get("duplicate_packets_out")), "4")

        for spl, rows in (
            (dme_spl, dme_rows),
            (icmp_spl, icmp_rows),
            (tcp_spl, tcp_rows),
        ):
            for excluded in EXCLUDED_FIELDS:
                self.assertNotIn(excluded, spl)
                for row in rows:
                    self.assertNotIn(excluded, row)

    def test_asymmetric_firewall_and_ecmp_observer_spl_queries(self):
        """Ingest asymmetric firewall + ECMP NetFlow/sFlow fixtures and verify bounded SPL."""
        host_token = f"path-asym-{self.token}"
        lines = (
            (FIXTURES / "asymmetric_ecmp.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        envelopes: list[dict] = []
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 3,
                    "host": host_token,
                    "source": rec["source"],
                    "sourcetype": rec["sourcetype"],
                    "index": LAB_INDEX,
                    "event": dict(rec["event"]),
                }
            )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        nf_spl = _build_spl(
            "buildObserverDirectionSearch",
            {
                "index": LAB_INDEX,
                "sourceFamily": "stream_netflow",
                "srcIp": "10.10.20.11",
                "dstIp": "203.0.113.10",
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 50,
            },
        )
        nf_rows = _poll_search(nf_spl, self.earliest, self.latest, min_rows=10)
        self.assertGreaterEqual(len(nf_rows), 10)

        sf_spl = _build_spl(
            "buildObserverDirectionSearch",
            {
                "index": LAB_INDEX,
                "sourceFamily": "stream_sflow",
                "srcIp": "10.10.20.11",
                "dstIp": "203.0.113.10",
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 25,
            },
        )
        sf_rows = _poll_search(sf_spl, self.earliest, self.latest, min_rows=1)
        self.assertGreaterEqual(len(sf_rows), 1)
        self.assertEqual(str(sf_rows[0].get("sflow_sampling_rate")), "512")

        for spl, rows in ((nf_spl, nf_rows), (sf_spl, sf_rows)):
            for excluded in EXCLUDED_FIELDS:
                self.assertNotIn(excluded, spl)
                for row in rows:
                    self.assertNotIn(excluded, row)


if __name__ == "__main__":
    unittest.main()
