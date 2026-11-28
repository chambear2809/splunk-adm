"""Exercise sFlow and NSX IPFIX bounded SPL searches in the disposable Splunk lab."""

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
SFLOW_FIXTURES = ROOT / "fixtures" / "sflow"
EXCLUDED_FIELDS = (
    "http" + "_url",
    "src" + "_user",
    "dest" + "_user",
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
  const mod = await vite.ssrLoadModule('/frontend/src/data/sflowProfile.ts');
  if (input.kind === 'sflow') {
    console.log(JSON.stringify(mod.buildSflowBoundedSearch(input.options)));
  } else if (input.kind === 'nsx_ipfix') {
    console.log(JSON.stringify(mod.buildNsxIpfixBoundedSearch(input.options)));
  } else {
    throw new Error(`Unsupported kind: ${input.kind}`);
  }
} finally {
  await vite.close();
}
"""


def _build_spl(kind: str, options: dict) -> str:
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
            f"Frontend sFlow SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class SflowLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300

    def test_sflow_bounded_search_returns_sampled_rows_without_excluded_columns(self):
        """Ingest stream:sflow fixtures and verify bounded SPL returns sampled rows only."""
        host_token = f"sflow-lab-{self.token}"
        fixture_lines = (
            (SFLOW_FIXTURES / "stream_sflow.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        envelopes: list[dict] = []
        for idx, line in enumerate(fixture_lines):
            if not line.strip():
                continue
            event = json.loads(line)
            event.pop("_time", None)
            event["host"] = host_token
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 10,
                    "host": host_token,
                    "source": "stream:sflow",
                    "sourcetype": "stream:sflow",
                    "index": "netflow",
                    "event": event,
                }
            )
        self.assertGreaterEqual(len(envelopes), 4)
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        ingested = _poll_search(
            f'search index="netflow" sourcetype="stream:sflow" host="{host_token}" | head 10 | table seqnumber',
            self.earliest,
            self.latest,
            min_rows=len(envelopes),
        )
        self.assertEqual(len(ingested), len(envelopes))

        spl = _build_spl(
            "sflow",
            {
                "index": "netflow",
                "device": host_token,
                "maxRows": 25,
            },
        )
        self.assertLess(spl.index("| head "), spl.index("| table "))
        for excluded in (*EXCLUDED_FIELDS, "_raw"):
            self.assertNotIn(excluded, spl)

        rows = _poll_search(spl, self.earliest, self.latest, min_rows=len(envelopes))
        self.assertEqual(len(rows), len(envelopes))
        sampling_rates = {str(r.get("sflow_sampling_rate")) for r in rows}
        self.assertEqual(sampling_rates, {"512", "1024", "2048"})
        exporters = {r.get("exporter_ip") for r in rows}
        self.assertEqual(exporters, {"192.0.2.21", "192.0.2.22", "192.0.2.23"})
        for row in rows:
            for excluded in (*EXCLUDED_FIELDS, "_raw"):
                self.assertNotIn(excluded, row)

    def test_nsx_ipfix_bounded_search_returns_ipfix_rows(self):
        """Ingest vmware_nsx_ipfix fixtures and verify bounded Stream IPFIX SPL."""
        host_token = f"nsx-ipfix-lab-{self.token}"
        fixture_lines = (
            (SFLOW_FIXTURES / "nsx_ipfix.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        envelopes: list[dict] = []
        for idx, line in enumerate(fixture_lines):
            if not line.strip():
                continue
            event = json.loads(line)
            event.pop("_time", None)
            event["host"] = host_token
            envelopes.append(
                {
                    "time": self.earliest + 40 + idx * 10,
                    "host": host_token,
                    "source": "stream:netflow",
                    "sourcetype": "stream:netflow",
                    "index": "netflow",
                    "event": event,
                }
            )
        self.assertEqual(len(envelopes), 2)
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        ingested = _poll_search(
            f'search index="netflow" sourcetype="stream:netflow" host="{host_token}" | head 10 | table flow_id',
            self.earliest,
            self.latest,
            min_rows=2,
        )
        self.assertEqual(len(ingested), 2)

        spl = _build_spl(
            "nsx_ipfix",
            {
                "index": "netflow",
                "device": host_token,
                "maxRows": 25,
            },
        )
        self.assertIn("netflow_version=10", spl)
        self.assertLess(spl.index("| head "), spl.index("| table "))

        rows = _poll_search(spl, self.earliest, self.latest, min_rows=2)
        self.assertEqual(len(rows), 2)
        segments = {str(r.get("layer2_segment_id")) for r in rows}
        self.assertEqual(segments, {"70100", "70101"})
        for row in rows:
            for excluded in (*EXCLUDED_FIELDS, "_raw"):
                self.assertNotIn(excluded, row)


if __name__ == "__main__":
    unittest.main()
