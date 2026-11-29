"""Exercise FMC Access Control Policy intent SPL against fixtures in the Splunk lab."""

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
FMC_POLICY_FIXTURE = ROOT / "fixtures/fmc-policy/fmc_access_policy.ndjson"
MACROS_CONF = ROOT / "splunk_app/splunk_adm/default/macros.conf"
LAB_INDEX = "adm_alt_x"


def _read_macro_definition(stanza_name: str) -> str:
    content = MACROS_CONF.read_text(encoding="utf-8")
    in_stanza = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_stanza = stripped == f"[{stanza_name}]"
            continue
        if in_stanza and stripped.startswith("definition"):
            _, _, val = stripped.partition("=")
            return val.strip()
    raise AssertionError(f"Macro [{stanza_name}] not found in {MACROS_CONF}")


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
  configFile: false,
  appType: 'custom',
  logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});
try {
  const mod = await vite.ssrLoadModule('/frontend/src/segmentation/fmcPolicy/index.ts');
  console.log(JSON.stringify(mod.buildFmcPolicySearch(input.options)));
} finally {
  await vite.close();
}
"""


def _build_fmc_policy_spl(options: dict) -> str:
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
            f"Frontend FMC policy SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class FmcPolicyLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300
        self.host_token = f"fmc-lab-{self.token}.example.invalid"

    def test_shipped_fmc_macros_fail_closed(self):
        """Assert shipped macros.conf gates remain fail-closed unless explicitly qualified."""
        shipped_qualified = _read_macro_definition("adm_fmc_policy_schema_qualified")
        shipped_index_def = _read_macro_definition("adm_index_fmc_policy")
        self.assertEqual(shipped_qualified, "0")
        self.assertEqual(shipped_index_def, "index=unconfigured_optional")

        completed = subprocess.run(
            ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
            cwd=ROOT,
            input=json.dumps(
                {
                    "options": {
                        "index": LAB_INDEX,
                        "earliest": self.earliest,
                        "latest": self.latest,
                        "schemaQualified": shipped_qualified == "1",
                    }
                }
            ),
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("qualified", completed.stderr.lower())

    def test_fmc_policy_search_returns_bounded_policy_rules_without_raw(self):
        """Ingest cisco:sfw:policy fixtures and assert bounded SPL returns policy intent rows."""
        lines = FMC_POLICY_FIXTURE.read_text(encoding="utf-8").splitlines()
        envelopes: list[dict] = []
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            event = dict(rec["event"])
            event["policy_id"] = f"{event['policy_id']}-{self.token}"
            event["rule_id"] = f"{event['rule_id']}-{self.token}"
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

        spl = _build_fmc_policy_spl(
            {
                "index": LAB_INDEX,
                "earliest": self.earliest,
                "latest": self.latest,
                "maxRows": 200,
                "authorities": [self.host_token],
                "schemaQualified": True,
            }
        )
        self.assertIn('sourcetype="cisco:sfw:policy"', spl)
        self.assertNotIn("cisco:sfw:estreamer", spl)
        self.assertNotIn(
            "_raw",
            spl.replace(
                'adm_event_bytes=len(replace(replace(replace(_raw,"[\\x{0080}-\\x{07FF}]","xx"),"[\\x{0800}-\\x{FFFF}]","xxx"),"[\\x{10000}-\\x{10FFFF}]","xxxx"))',
                "",
            ),
        )
        self.assertLess(spl.index("| head 201"), spl.index("| table "))

        rows = _poll_search(spl, self.earliest, self.latest, min_rows=len(envelopes))
        self.assertEqual(
            len(rows),
            len(envelopes),
            f"Expected {len(envelopes)} FMC policy rows, got {rows!r}",
        )

        for row in rows:
            self.assertNotIn("_raw", row)
            self.assertGreater(int(_scalar(row.get("adm_event_bytes")) or "0"), 0)
            self.assertEqual(_scalar(row.get("sourcetype")), "cisco:sfw:policy")
            self.assertEqual(_scalar(row.get("policy_name")), "DC1-Prod-Perimeter-ACP")
            self.assertTrue(_scalar(row.get("rule_name")))
            self.assertTrue(_scalar(row.get("action")))


if __name__ == "__main__":
    unittest.main()
