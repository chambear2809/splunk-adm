import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "splunk_app/splunk_adm/bin/adm_inventory_lib/reconcile.py"
SPEC = importlib.util.spec_from_file_location("inventory_reconcile_app", MODULE)
assert SPEC and SPEC.loader
app = importlib.util.module_from_spec(SPEC)
with patch.dict(sys.modules, {SPEC.name: app}):
    SPEC.loader.exec_module(app)


def record(**changes):
    value = {
        "schema_version": 1,
        "authority": "provisioning",
        "producer": "inventory-1",
        "assignment_id": "assign-1",
        "revision": 1,
        "observer_kind": "exporter",
        "observer": "198.51.100.10",
        "scope": "CV",
        "valid_from": 100,
        "evidence_at": 190,
        "snapshot_id": "snapshot-1",
        "snapshot_at": 195,
        "snapshot_complete": True,
        "removed": False,
    }
    value.update(changes)
    return value


class InventoryAppReconciliationTests(unittest.TestCase):
    def test_authority_and_telemetry_are_required_for_verify(self):
        result = app.preview(
            [record()],
            authorities=["provisioning"],
            now=200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 195)],
        )
        self.assertEqual(result[0]["action"], "verify")

    def test_stale_telemetry_holds_assignment(self):
        result = app.preview(
            [record()],
            authorities=["provisioning"],
            now=1200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 100)],
            max_age_seconds=100,
        )
        self.assertEqual(result[0]["reason"], "fresh_telemetry_missing")

    def test_wrong_scope_and_future_input_never_verify(self):
        other = [("provisioning", "elsewhere", "exporter", "198.51.100.10", 195)]
        for row in (record(), record(valid_to=199), record(snapshot_at=300)):
            decisions = app.preview(
                [row], authorities=["provisioning"], now=200, telemetry=other
            )
            self.assertEqual(decisions[0]["action"], "hold")

    def test_renewal_is_bounded_by_the_older_piece_of_evidence(self):
        decisions = app.preview(
            [record(valid_to=300)],
            authorities=["provisioning"],
            now=200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 195)],
            max_age_seconds=20,
        )
        self.assertEqual(decisions[0]["verified_until"], 210)

    def test_unknown_fields_fail_closed(self):
        with self.assertRaises(app.InventoryError):
            app.preview([record(untrusted="x")], authorities=["provisioning"], now=200)

    def test_incomplete_snapshot_never_verifies(self):
        decisions = app.preview(
            [record(snapshot_complete=False)],
            authorities=["provisioning"],
            now=200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 195)],
        )
        self.assertEqual(decisions[0]["action"], "hold")
        self.assertEqual(decisions[0]["reason"], "incomplete_inventory_snapshot")


if __name__ == "__main__":
    unittest.main()
