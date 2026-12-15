import unittest

from tools.atlas_inventory_reconciler import InventoryError, reconcile_inventory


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
        "evidence_at": 110,
        "snapshot_id": "snapshot-1",
        "snapshot_at": 120,
        "snapshot_complete": True,
        "removed": False,
    }
    value.update(changes)
    return value


class InventoryReconcilerTest(unittest.TestCase):
    def test_preview_and_automatic_mode_share_evaluator(self):
        args = {
            "records": [record()],
            "authorities": ["provisioning"],
            "now": 200,
            "telemetry": [("provisioning", "CV", "exporter", "198.51.100.10", 190)],
        }
        preview = reconcile_inventory(**args)
        automatic = reconcile_inventory(**args, automatic=True)
        self.assertEqual(preview["decisions"], automatic["decisions"])
        self.assertEqual([d.action for d in automatic["apply"]], ["verify"])

    def test_replay_is_idempotent_and_stale_evidence_holds(self):
        args = {
            "records": [record()],
            "authorities": ["provisioning"],
            "now": 200,
            "telemetry": [("provisioning", "CV", "exporter", "198.51.100.10", 190)],
            "max_age_seconds": 50,
        }
        first = reconcile_inventory(**args)["decisions"][0]
        second = reconcile_inventory(**args)["decisions"][0]
        self.assertEqual(first.idempotency_key, second.idempotency_key)
        self.assertEqual(first.action, "hold")

    def test_conflicting_authorities_are_held(self):
        left = record()
        right = record(
            authority="fabric",
            assignment_id="assign-fabric",
            scope="other",
        )
        result = reconcile_inventory(
            [left, right],
            authorities=["provisioning", "fabric"],
            now=200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 190)],
        )
        self.assertEqual(
            {decision.action for decision in result["decisions"]}, {"conflict"}
        )

    def test_duplicate_revision_conflict_is_not_applied(self):
        result = reconcile_inventory(
            [record(scope="CV"), record(scope="other")],
            authorities=["provisioning"],
            now=200,
            telemetry=[("provisioning", "CV", "exporter", "198.51.100.10", 190)],
            automatic=True,
        )
        self.assertEqual(result["apply"], [])
        self.assertTrue(all(d.action == "conflict" for d in result["decisions"]))

    def test_removed_requires_explicit_end(self):
        with self.assertRaises(InventoryError):
            reconcile_inventory(
                [record(removed=True)], authorities=["provisioning"], now=200
            )


if __name__ == "__main__":
    unittest.main()
