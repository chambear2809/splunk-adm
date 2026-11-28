"""Exercise Intersight FI pinning SPL against TA-grounded fixtures in the Splunk lab."""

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
INTERSIGHT_FIXTURES = ROOT / "fixtures/intersight/intersight_fi_pinning.ndjson"
LAB_INDEX = "adm_alt_x"


def _scalar(value) -> str:
    if isinstance(value, list):
        return str(value[0]) if value else ""
    if value is None:
        return ""
    return str(value)


FRONTEND_SPL_RUNNER = """
import { createServer } from 'vite';
import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const vite = await createServer({
  configFile: false, appType: 'custom', logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});
try {
  const { buildIntersightPinSearch } = await vite.ssrLoadModule('/frontend/src/trace/intersight/search.ts');
  console.log(JSON.stringify(buildIntersightPinSearch(input.options)));
} finally {
  await vite.close();
}
"""


def _build_pin_spl(options: dict) -> str:
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"options": options}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend Intersight SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class IntersightPathsRuntimeTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300
        # Derive deterministic test-unique MAC suffixes so concurrent or repeat
        # lab runs do not collide with prior events in adm_alt_x.
        b4 = self.token[0:2]
        b5 = self.token[2:4]
        self.mac_map = {
            "00:25:B5:0A:00:01": f"02:25:b5:0a:{b4}:{b5}",
            "00:25:B5:0B:00:01": f"02:25:b5:0b:{b4}:{b5}",
            "00:25:B5:0A:00:04": f"02:25:b5:0c:{b4}:{b5}",
        }
        self.host_token = f"intersight-lab-{self.token}"

    def test_intersight_pin_search_returns_bounded_networkobjects_and_profiles(self):
        """Confirm buildIntersightPinSearch retrieves FI pin and switch profile rows without _raw."""
        lines = INTERSIGHT_FIXTURES.read_text(encoding="utf-8").splitlines()
        envelopes: list[dict] = []
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            event = dict(rec["event"])
            event["Moid"] = f"{event['Moid']}-{self.token}"
            if "MacAddress" in event and event["MacAddress"] in self.mac_map:
                event["MacAddress"] = self.mac_map[event["MacAddress"]]
                event["OriginalMacAddress"] = event["MacAddress"]
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 5,
                    "host": self.host_token,
                    "source": rec["source"],
                    "sourcetype": rec["sourcetype"],
                    "index": LAB_INDEX,
                    "event": event,
                }
            )

        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        raw_check = (
            f'search index="{LAB_INDEX}" host="{self.host_token}" '
            "| head 20 | table Moid source sourcetype"
        )
        ingested = _poll_search(
            raw_check, self.earliest, self.latest, min_rows=len(envelopes)
        )
        self.assertEqual(
            len(ingested),
            len(envelopes),
            f"Expected {len(envelopes)} Intersight events indexed, got {ingested!r}",
        )

        spl = _build_pin_spl(
            {
                "index": LAB_INDEX,
                "hostMacs": [
                    self.mac_map["00:25:B5:0A:00:01"],
                    self.mac_map["00:25:B5:0B:00:01"],
                ],
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 200,
            }
        )
        self.assertNotIn("cisco:intersight:fabric", spl)
        self.assertIn("cisco:intersight:networkobjects", spl)
        self.assertIn("cisco:intersight:profiles", spl)
        self.assertNotIn("_raw", spl)

        # Scope the search to this test run's host token to isolate from prior runs.
        scoped_spl = spl.replace(
            f"index={LAB_INDEX} ",
            f'index={LAB_INDEX} host="{self.host_token}" ',
            1,
        )
        rows = _poll_search(scoped_spl, self.earliest, self.latest, min_rows=9)
        self.assertEqual(
            len(rows), 9, f"Expected 9 matched Intersight rows, got {rows!r}"
        )

        for row in rows:
            self.assertNotIn("_raw", row)

        sources = {row.get("source") for row in rows}
        self.assertEqual(
            sources,
            {
                "adapterHostEthInterface",
                "etherPhysicalPort",
                "etherPortChannel",
                "fabricSwitchProfile",
                "fabricSwitchClusterProfile",
            },
        )
        matched_macs = {
            _scalar(row.get("MacAddress")).lower()
            for row in rows
            if _scalar(row.get("source")) == "adapterHostEthInterface"
        }
        self.assertEqual(
            matched_macs,
            {
                self.mac_map["00:25:B5:0A:00:01"],
                self.mac_map["00:25:B5:0B:00:01"],
            },
        )


if __name__ == "__main__":
    unittest.main()
