"""Exercise NAT/CGNAT & session-table saturation SPL and SC4SNMP | mstats in the Splunk lab."""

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
FIXTURES_DIR = ROOT / "fixtures" / "nat-saturation"
LAB_INDEX = "adm_alt_x"
METRICS_INDEX = "netmetrics"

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
  const mod = await vite.ssrLoadModule('/frontend/src/ecosystem/natSaturation/index.ts');
  console.log(JSON.stringify(mod.buildNatSaturationSearch(input.source, input.config, input.selection)));
} finally {
  await vite.close();
}
"""


def _build_nat_spl(source: str, config: dict, selection: dict) -> str:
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
            f"Frontend natSaturation SPL builder failed ({completed.returncode}): {completed.stderr}"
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
class NatSaturationLabTest(unittest.TestCase):
    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 60
        self.earliest = self.latest - 600
        self.asa_host = f"asa-edge-{self.token}"
        self.pan_host = f"pan-fw-{self.token}"
        self.fgt_host = f"fgt-fw-{self.token}"
        self.f5_host = f"bigip-{self.token}"
        self.aws_host = f"aws-ta-hf-{self.token}"
        self.snmp_host = f"sc4snmp-asa-{self.token}"

    def _rewrite_event(self, raw_event: str, epoch: int, sourcetype: str) -> str | dict:
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
        if sourcetype in (
            "pan:system",
            "pan:traffic",
            "f5:bigip:icontrol",
            "aws:cloudwatch",
        ):
            obj = json.loads(raw_event)
            if "generated_time" in obj:
                obj["generated_time"] = iso
            if "timestamp" in obj:
                obj["timestamp"] = iso
            if "Timestamp" in obj:
                obj["Timestamp"] = iso
            return obj
        if sourcetype in ("fortigate_event", "fgt_event"):
            if "000000000" in raw_event:
                return raw_event.replace("1795705320000000000", f"{epoch}000000000")
            return raw_event.replace("1795705350", str(epoch))
        return raw_event.replace("2026-11-26T15:02:00Z", iso).replace(
            "2026-11-26T15:02:30Z", iso
        )

    def test_nat_saturation_isolated_searches_and_sc4snmp_mstats(self):
        """Ingest event + metric fixtures + negative leaks; verify isolated SPL without _raw."""
        host_map = {
            "asa-edge-01": self.asa_host,
            "pan-fw-01": self.pan_host,
            "fgt-fw-01": self.fgt_host,
            "bigip-01": self.f5_host,
            "aws-ta-hf": self.aws_host,
        }
        event_time = self.earliest + 120
        envelopes: list[dict] = []
        for filename in (
            "asa_nat.ndjson",
            "pan_session.ndjson",
            "fortigate_session.ndjson",
            "f5_snat.ndjson",
            "aws_natgw.ndjson",
            "negative_unqualified.ndjson",
        ):
            for line in (
                (FIXTURES_DIR / filename).read_text(encoding="utf-8").splitlines()
            ):
                if not line.strip():
                    continue
                rec = json.loads(line)
                envelopes.append(
                    {
                        "time": event_time,
                        "host": host_map[rec["host"]],
                        "source": rec["source"],
                        "sourcetype": rec["sourcetype"],
                        "index": LAB_INDEX,
                        "event": self._rewrite_event(
                            rec["event"], event_time, rec["sourcetype"]
                        ),
                    }
                )

        lab._hec_post(
            ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        )

        metric_points: list[dict] = []
        for line in (
            (FIXTURES_DIR / "sc4snmp_session.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        ):
            if not line.strip():
                continue
            pt = json.loads(line)
            metric_points.append(
                {
                    "time": event_time,
                    "host": self.snmp_host,
                    "sourcetype": pt["sourcetype"],
                    "fields": pt["fields"],
                }
            )
        lab.ingest_metrics(METRICS_INDEX, metric_points)

        mappings = [
            {
                "observer_kind": "nat_gateway",
                "observer": host,
                "scope": "prod",
                "cluster": "",
                "mapping_status": "verified",
                **(
                    {"account_id": "123456789012", "region": "us-east-1"}
                    if host == self.aws_host
                    else {}
                ),
            }
            for host in (
                self.asa_host,
                self.pan_host,
                self.fgt_host,
                self.f5_host,
                self.aws_host,
                self.snmp_host,
            )
        ]

        event_config = {
            "source": "nat_saturation",
            "state": "active",
            "indexes": [LAB_INDEX],
            "authorities": [
                self.asa_host,
                self.pan_host,
                self.fgt_host,
                self.f5_host,
                self.aws_host,
            ],
            "schemaQualified": True,
            "staleAfterSeconds": 1800,
            "mappings": mappings,
        }
        selection = {
            "schemaVersion": 1,
            "workflow": "endpoint",
            "selectionId": f"lab-nat-{self.token}",
            "trafficContract": 1,
            "window": {"start": self.earliest, "end": self.latest},
            "scope": "prod",
            "addresses": ["10.40.1.15"],
            "contexts": [],
            "identityBasis": "scoped nat saturation test",
            "configurationFingerprint": "a" * 64,
        }

        expected_counts = {
            (
                "asa_nat",
                2,
                3,
            ),  # 2 valid + 1 malformed 202010 (713228 Username=alice excluded)
            ("pan_session", 3, 3),  # subtype=general excluded
            ("fortigate_session", 2, 2),  # 0100032001 admin excluded
            ("f5_snat", 2, 2),  # 01070417 AUDIT and 01220002 iRule excluded
            ("aws_natgw", 2, 3),  # 2 valid + 1 missing NatGatewayId
        }
        for source, valid_count, total_matched in expected_counts:
            spl = _build_nat_spl(source, event_config, selection)
            self.assertLess(
                spl.index("| head 10001"), spl.index("| fields nat_source_match")
            )
            self.assertLess(
                spl.index("| eventstats count AS source_scan_count"),
                spl.index("| eval adm_keep=if(nat_source_match=1,1,0)"),
            )
            self.assertIn("| fields - _raw", spl)
            self.assertNotRegex(spl, r"\b(join|append|multisearch)\b")

            rows = _poll_search(
                spl, self.earliest, self.latest, min_rows=total_matched + 1
            )
            records = [r for r in rows if r.get("kind") == "supplemental_record"]
            completions = [
                r for r in rows if r.get("kind") == "supplemental_completion"
            ]
            self.assertEqual(len(completions), 1)
            self.assertEqual(len(records), total_matched, f"{source}: {records!r}")
            self.assertEqual(len(rows), len(records) + 1, f"{source}: {rows!r}")
            completion = completions[0]
            self.assertEqual(int(completion["returned_count"]), len(records))
            self.assertEqual(int(completion["input_count"]), len(records))
            self.assertGreaterEqual(
                int(completion["source_scan_count"]), int(completion["input_count"])
            )
            self.assertEqual(int(completion["source_scan_capped"]), 0)
            parsed = [r for r in records if str(r.get("nat_parse_ok")) == "1"]
            self.assertEqual(len(parsed), valid_count, f"{source}: {records!r}")
            for row in records:
                self.assertNotIn("_raw", row)
                self.assertNotIn("src_user", row)
                self.assertNotIn("http_url", row)
                self.assertNotEqual(row.get("nat_msg_id"), "713228")
                self.assertNotEqual(row.get("nat_msg_id"), "0100032001")
                self.assertNotEqual(row.get("nat_msg_id"), "01070417")

        # Scanned events that fail the projected match must still be counted,
        # including when nothing matches and only the sentinel carries the count.
        scan_host = f"pan-scan-{self.token}"
        lab._hec_post(
            (
                json.dumps(
                    {
                        "time": event_time,
                        "host": scan_host,
                        "source": "pan:system",
                        "sourcetype": "pan:system",
                        "index": LAB_INDEX,
                        "event": json.dumps(
                            {
                                "generated_time": "x",
                                "subtype": "general",
                                "eventid": "nat-pool-exhausted",
                            }
                        ),
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        scan_config = {
            **event_config,
            "authorities": [scan_host],
            "mappings": [
                {
                    "observer_kind": "nat_gateway",
                    "observer": scan_host,
                    "scope": "prod",
                    "cluster": "",
                    "mapping_status": "verified",
                }
            ],
        }
        scan_spl = _build_nat_spl("pan_session", scan_config, selection)
        deadline = time.monotonic() + 30
        while True:
            scan_rows = lab.search(scan_spl, self.earliest, self.latest)
            done = [r for r in scan_rows if r.get("kind") == "supplemental_completion"]
            if (done and int(done[0]["source_scan_count"]) >= 1) or (
                time.monotonic() >= deadline
            ):
                break
            time.sleep(1.5)
        self.assertEqual(len(scan_rows), 1, scan_rows)
        self.assertEqual(scan_rows[0]["kind"], "supplemental_completion")
        self.assertEqual(int(scan_rows[0]["source_scan_count"]), 1)
        self.assertEqual(int(scan_rows[0]["input_count"]), 0)
        self.assertEqual(int(scan_rows[0]["returned_count"]), 0)

        mstats_config = {
            **event_config,
            "indexes": [METRICS_INDEX],
            "authorities": [self.snmp_host],
        }
        mstats_spl = _build_nat_spl("sc4snmp_session", mstats_config, selection)
        self.assertIn(
            'latest("sc4snmp.CISCO-FIREWALL-MIB.cfwConnectionStatValue")', mstats_spl
        )
        self.assertIn("| sort 0 - cfw_connections | head 65", mstats_spl)
        self.assertNotIn("span=", mstats_spl)
        mrows = _poll_search(mstats_spl, self.earliest, self.latest + 180, min_rows=1)
        self.assertGreaterEqual(len(mrows), 1, f"{mstats_spl}\n{mrows!r}")
        self.assertEqual(mrows[0].get("host"), self.snmp_host)
        self.assertNotIn("_raw", mrows[0])


if __name__ == "__main__":
    unittest.main()
