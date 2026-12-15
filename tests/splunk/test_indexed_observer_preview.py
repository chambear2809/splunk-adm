"""Qualify the installed handler against an indexed assignment and raw attestation."""

import json
import os
import secrets
import time
import unittest

import lab

APP = "/servicesNS/nobody/splunk_adm"


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk")
class IndexedObserverPreviewTest(unittest.TestCase):
    def test_indexed_assignment_matches_only_the_bound_telemetry(self):
        key = "inv" + secrets.token_hex(6)
        now = int(time.time()) - 1
        for macro, value in {
            "adm_index_observer_inventory": "index=netflow",
            "adm_observer_inventory_schema_qualified": "1",
        }.items():
            path = APP + "/configs/conf-macros/" + macro
            prior = lab._json("GET", path)["entry"][0]["content"]["definition"]
            self.addCleanup(lab._json, "POST", path, {"definition": prior})
            lab._json("POST", path, {"definition": value})
        # Explicit grants and raw events are disposable fixtures.
        lab.search(
            f'| makeresults | eval _key="{key}", authority="{key}", producer="inventory", observer_kind="exporter", scope="{key}", mapping_status="verified", inventory_source="{key}-assignment", inventory_index="netflow", telemetry_source="{key}-raw", telemetry_index="netflow", telemetry_issuer="netops", telemetry_observer_kind="exporter" | fields - _time | outputlookup append=true key_field=_key adm_inventory_authorities'
        )
        self.addCleanup(
            lambda: lab._mgmt(
                "DELETE",
                APP + "/storage/collections/data/adm_inventory_authorities/" + key,
            ).close()
        )
        # Native KV extraction in the lab parses the same flat schema an upstream TA supplies.
        common = {"index": "netflow", "time": now}
        records = [
            {
                **common,
                "sourcetype": "adm:observer_inventory",
                "source": key + "-assignment",
                "event": f"schema_version=1 authority={key} producer=inventory assignment_id=one revision=1 observer_kind=exporter observer=router-one scope={key} valid_from={now - 60} evidence_at={now} snapshot_at={now} snapshot_id=one snapshot_complete=1",
            },
            {
                **common,
                "sourcetype": "atlas:test:telemetry",
                "source": key + "-raw",
                "event": f"issuer=netops scope={key} observer_kind=exporter observer=router-one observed_at={now}",
            },
        ]
        lab._hec_post("\n".join(json.dumps(row) for row in records).encode())
        end = time.monotonic() + 40
        while True:
            with lab._mgmt("POST", APP + "/adm/inventory-reconciliation") as response:
                result = json.load(response)
            match = [
                d for d in result["decisions"] if d["assignment"]["authority"] == key
            ]
            if match and match[0]["action"] == "verify":
                break
            if time.monotonic() >= end:
                self.fail("Bound assignment was not verified in installed preview")
            time.sleep(1)
        self.assertFalse(result["automatic"])
        self.assertLessEqual(match[0]["verified_until"], now + 900)
