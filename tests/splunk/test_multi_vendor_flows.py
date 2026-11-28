"""Exercise multi-vendor firewall & NSX DFW bounded SPL in the Splunk lab."""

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
FIXTURE_DIR = ROOT / "fixtures" / "multi-vendor-flows"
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
  const mod = await vite.ssrLoadModule('/frontend/src/ecosystem/multiVendorFlows/index.ts');
  if (input.kind === 'pan_v4') {
    console.log(JSON.stringify(mod.buildPanV4CompatSearch(input.config, input.selection)));
  } else if (input.kind === 'fortigate_v16') {
    console.log(JSON.stringify(mod.buildFortigateV16CompatSearch(input.config, input.selection)));
  } else {
    const contract = mod.MULTI_VENDOR_CONTRACTS[input.kind];
    if (!contract) throw new Error(`Unsupported source: ${input.kind}`);
    console.log(JSON.stringify(mod.buildMultiVendorSearch(contract, input.config, input.selection)));
  }
} finally {
  await vite.close();
}
"""

EXCLUDED_FIELDS = (
    "_raw",
    "src" + "_user",
    "dest" + "_user",
    "http" + "_url",
    "cookie",
)


def _build_spl(kind: str, config: dict, selection: dict) -> str:
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"kind": kind, "config": config, "selection": selection}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend multiVendorFlows SPL builder failed ({completed.returncode}): {completed.stderr}"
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
    while True:
        rows = lab.search(spl, earliest, latest)
        if len(rows) >= min_rows or time.monotonic() >= deadline:
            return rows
        time.sleep(1.5)


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab")
class MultiVendorFlowsLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300

    def _selection(self, addresses: list[str]) -> dict:
        return {
            "schemaVersion": 1,
            "workflow": "endpoint",
            "selectionId": f"lab-{self.token}",
            "trafficContract": 1,
            "window": {"start": self.earliest, "end": self.latest},
            "scope": "prod",
            "addresses": addresses,
            "contexts": [],
            "identityBasis": "scoped address",
            "configurationFingerprint": "a" * 64,
        }

    def _config(self, source: str, observer_kind: str, host: str) -> dict:
        return {
            "source": source,
            "state": "active",
            "indexes": [LAB_INDEX],
            "authorities": [host],
            "schemaQualified": True,
            "staleAfterSeconds": 1800,
            "mappings": [
                {
                    "observer_kind": observer_kind,
                    "observer": host,
                    "scope": "prod",
                    "cluster": "",
                    "mapping_status": "verified",
                }
            ],
        }

    def _ingest_fixture(self, filename: str, host_token: str) -> list[dict]:
        lines = (FIXTURE_DIR / filename).read_text(encoding="utf-8").splitlines()
        envelopes: list[dict] = []
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            envelopes.append(
                {
                    "time": self.earliest + 30 + idx * 5,
                    "host": host_token,
                    "source": rec["source"],
                    "sourcetype": rec["sourcetype"],
                    "index": LAB_INDEX,
                    "event": rec["event"],
                }
            )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)
        return envelopes

    def test_isolated_juniper_checkpoint_nsx_searches_without_raw_or_user_fields(self):
        """Ingest Juniper, Check Point, NSX DFW, and negative fixtures; verify isolation and no _raw."""
        j_host = f"srx-lab-{self.token}"
        c_host = f"cp-lab-{self.token}"
        n_host = f"nsx-lab-{self.token}"

        j_env = self._ingest_fixture("juniper_traffic.ndjson", j_host)
        c_env = self._ingest_fixture("checkpoint_traffic.ndjson", c_host)
        n_env = self._ingest_fixture("nsx_dfw_traffic.ndjson", n_host)
        # Ingest negative NSX event with forbidden src_user/http_url under a distinct host
        neg_host = f"nsx-neg-{self.token}"
        neg_lines = (
            (FIXTURE_DIR / "negative_unqualified.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        neg_rec = json.loads(neg_lines[3])
        lab._hec_post(
            (
                json.dumps(
                    {
                        "time": self.earliest + 80,
                        "host": neg_host,
                        "source": neg_rec["source"],
                        "sourcetype": neg_rec["sourcetype"],
                        "index": LAB_INDEX,
                        "event": neg_rec["event"],
                    }
                )
                + "\n"
            ).encode("utf-8")
        )

        j_spl = _build_spl(
            "juniper_traffic",
            self._config("juniper_traffic", "juniper_firewall", j_host),
            self._selection(["10.50.1.15"]),
        )
        c_spl = _build_spl(
            "checkpoint_traffic",
            self._config("checkpoint_traffic", "checkpoint_firewall", c_host),
            self._selection(["10.60.1.25"]),
        )
        n_spl = _build_spl(
            "nsx_dfw_traffic",
            self._config("nsx_dfw_traffic", "nsx_dfw", neg_host),
            self._selection(["10.70.1.15"]),
        )
        n_clean_spl = _build_spl(
            "nsx_dfw_traffic",
            self._config("nsx_dfw_traffic", "nsx_dfw", n_host),
            self._selection(["10.70.1.15"]),
        )

        # Verify vendor sourcetypes stay strictly isolated
        self.assertIn("juniper:junos:firewall", j_spl)
        self.assertNotIn("cp_log", j_spl)
        self.assertNotIn("vmware:nsx:dfw", j_spl)

        self.assertIn('"cp_log"', c_spl)
        self.assertNotIn("juniper:", c_spl)
        self.assertNotIn("vmware:nsx:dfw", c_spl)

        self.assertIn("vmware:nsx:dfw", n_spl)
        self.assertNotIn("cp_log", n_spl)
        self.assertNotIn("juniper:", n_spl)

        for spl in (j_spl, c_spl, n_spl, n_clean_spl):
            self.assertNotRegex(spl, r"\b(join|append|multisearch)\b")
            self.assertIn("| head 10001", spl)
            self.assertIn("| fields - _raw", spl)
            projected = spl.replace("| fields - _raw", "").replace("len(_raw)", "")
            for forbidden in EXCLUDED_FIELDS:
                self.assertNotIn(forbidden, projected)

        j_rows = _poll_search(
            j_spl, self.earliest, self.latest, min_rows=len(j_env) + 1
        )
        j_records = [r for r in j_rows if r.get("kind") == "supplemental_record"]
        self.assertEqual(len(j_records), len(j_env))

        c_rows = _poll_search(
            c_spl, self.earliest, self.latest, min_rows=len(c_env) + 1
        )
        c_records = [r for r in c_rows if r.get("kind") == "supplemental_record"]
        self.assertEqual(len(c_records), len(c_env))

        n_rows = _poll_search(
            n_clean_spl, self.earliest, self.latest, min_rows=len(n_env) + 1
        )
        n_records = [r for r in n_rows if r.get("kind") == "supplemental_record"]
        self.assertEqual(len(n_records), len(n_env))

        neg_rows = _poll_search(n_spl, self.earliest, self.latest, min_rows=2)
        neg_records = [r for r in neg_rows if r.get("kind") == "supplemental_record"]
        self.assertEqual(len(neg_records), 1)

        for row in j_records + c_records + n_records + neg_records:
            for forbidden in EXCLUDED_FIELDS:
                self.assertNotIn(forbidden, row)
            self.assertEqual(row.get("fw_parse_ok"), "1")


if __name__ == "__main__":
    unittest.main()
