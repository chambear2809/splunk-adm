from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "splunk_app/splunk_adm/bin"))
from adm_inventory_lib import journal  # noqa: E402
from adm_kv_lib.ledger import Conflict, RecordLedger  # noqa: E402


def assignment(**changes):
    row = {
        "schema_version": 1,
        "authority": "provisioning",
        "producer": "inventory-1",
        "assignment_id": "a-1",
        "revision": 1,
        "observer_kind": "exporter",
        "observer": "198.51.100.10",
        "scope": "CV",
        "valid_from": 100,
        "evidence_at": 190,
        "snapshot_id": "snap-1",
        "snapshot_at": 195,
        "snapshot_complete": True,
        "removed": False,
    }
    row.update(changes)
    return row


class FakeSearch:
    def __init__(self, rows=None, telemetry=None, grants=None):
        self.rows = [assignment()] if rows is None else rows
        self.telemetry = (
            [("provisioning", "CV", "exporter", "198.51.100.10", 195)]
            if telemetry is None
            else telemetry
        )
        self._grants = grants or [
            {
                "authority": "provisioning",
                "producer": "inventory-1",
                "scope": "CV",
                "observer_kind": "exporter",
            }
        ]
        self.manual = []
        self.grant_reads = 0
        self.now = 200

    def grants(self):
        self.grant_reads += 1
        return list(self._grants)

    def preview_inputs(self, *, grants):
        return list(self.rows), list(self.telemetry), False, self.now

    def macro(self, name):
        return "900"

    def request(self, method, path, *, query=None):
        return list(self.manual)


class MemoryStore:
    def __init__(self):
        self.rows = {}

    def query(self, query, *, limit, sort=None, fields=None):
        def matches(row):
            return all(
                (key in row and row[key] == value)
                if not isinstance(value, dict)
                else (
                    key in row
                    and ("$exists" in value and (key in row) == value["$exists"])
                )
                for key, value in query.items()
            )

        rows = [row.copy() for row in self.rows.values() if matches(row)]
        if sort:
            field, _, direction = sort.partition(":")
            rows.sort(key=lambda row: row.get(field, 0), reverse=direction == "-1")
        return rows[:limit]

    def scan(self, limit):
        return [row.copy() for row in list(self.rows.values())[:limit]]

    def get(self, key):
        return self.rows.get(key)

    def insert(self, document):
        if document["_key"] in self.rows:
            raise RuntimeError("duplicate")
        self.rows[document["_key"]] = document.copy()

    def delete(self, key):
        self.rows.pop(key, None)


class InventoryJournalTests(unittest.TestCase):
    def test_record_ledger_rejects_competing_writes(self):
        ledger = RecordLedger(MemoryStore(), "inventory", max_records=16)
        first = ledger.write({"state": "one"}, None, "request-one")
        self.assertIsInstance(first["committedRevision"], str)
        with self.assertRaises(Conflict):
            ledger.write({"state": "two"}, None, "request-two")

    def test_replay_without_schema_version_is_normalized(self):
        source = FakeSearch(rows=[])
        old_assignment = assignment()
        old_assignment.pop("schema_version")
        prior = {
            "grant_revision": journal.digest(source.grants()),
            "decisions": [
                {
                    "assignment": old_assignment,
                }
            ],
        }
        state, _ = journal.evaluate(source, prior)
        self.assertTrue(state["decisions"])

    def test_grant_change_during_evaluation_is_refused(self):
        source = FakeSearch()
        original = source.grants

        def changed():
            value = original()
            if source.grant_reads > 1:
                value[0] = {**value[0], "scope": "other"}
            return value

        source.grants = changed
        with self.assertRaisesRegex(journal.InventoryError, "grants changed"):
            journal.evaluate(source)

    def test_manual_mapping_change_immediately_before_publish_is_refused(self):
        source = FakeSearch()
        reads = 0

        def request(method, path, *, query=None):
            nonlocal reads
            reads += 1
            return (
                []
                if reads == 1
                else [
                    {
                        "mapping_status": "verified",
                        "observer_kind": "exporter",
                        "observer": "198.51.100.10",
                        "scope": "other",
                    }
                ]
            )

        source.request = request
        with self.assertRaisesRegex(journal.InventoryError, "decisions changed"):
            journal.evaluate(source)

    def test_partial_or_stale_inputs_never_publish_verification(self):
        source = FakeSearch(telemetry=[])
        state, _ = journal.evaluate(source)
        self.assertEqual(state["decisions"][0]["action"], "hold")
        source.preview_inputs = lambda **kwargs: (list(source.rows), [], True, 200)
        with self.assertRaisesRegex(journal.InventoryError, "Incomplete evidence"):
            journal.evaluate(source)

    def test_fleet_exception_is_grouped_and_idempotent(self):
        source = FakeSearch(telemetry=[])
        first, now = journal.evaluate(source)
        self.assertEqual(len(first["exceptions"]), 1)
        issue = first["exceptions"][0]
        self.assertEqual(issue["issue"], "absent_telemetry")
        self.assertEqual(issue["status"], "open")
        second, _ = journal.evaluate(source, first)
        self.assertEqual(second["exceptions"][0]["issue_key"], issue["issue_key"])
        self.assertEqual(second["exceptions"][0]["first_seen"], now)

    def test_exception_resolution_preserves_verified_interval(self):
        source = FakeSearch()
        verified, _ = journal.evaluate(source)
        source.telemetry = []
        held, _ = journal.evaluate(source, verified)
        self.assertEqual(held["decisions"][0]["action"], "hold")
        self.assertEqual(held["decisions"][0]["last_verified_until"], 1090)
        source.telemetry = [("provisioning", "CV", "exporter", "198.51.100.10", 200)]
        recovered, _ = journal.evaluate(source, held)
        self.assertEqual(recovered["decisions"][0]["action"], "verify")
        self.assertEqual(recovered["exceptions"][0]["status"], "resolved")
        source.now = 300
        repeated, _ = journal.evaluate(source, recovered)
        self.assertEqual(repeated, recovered)

    def test_open_exception_is_idempotent_when_evaluation_time_moves(self):
        source = FakeSearch(telemetry=[])
        first, _ = journal.evaluate(source)
        source.now = 300
        second, _ = journal.evaluate(source, first)
        self.assertEqual(second["exceptions"], first["exceptions"])


if __name__ == "__main__":
    unittest.main()
