import unittest
from unittest.mock import patch
from types import ModuleType

from pathlib import Path
import sys

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "splunk_app/splunk_adm/bin")
)
from adm_inventory_lib.search import InventoryError, SplunkInventorySearch  # noqa: E402


class FakeSearch(SplunkInventorySearch):
    def __init__(self):
        super().__init__("token")
        self.queries = []

    def macro(self, name):
        return {
            "adm_index_observer_inventory": "index=inventory_prod",
            "adm_observer_inventory_schema_qualified": "1",
        }[name]

    def grants(self):
        return [
            {
                "authority": "provisioning",
                "producer": "inventory-1",
                "observer_kind": "exporter",
                "scope": "CV",
                "inventory_source": "provisioning:assignment",
                "inventory_index": "inventory_prod",
                "telemetry_source": "netflow:raw",
                "telemetry_index": "netflow_prod",
                "telemetry_issuer": "exporter-feed-1",
                "telemetry_observer_kind": "exporter",
            }
        ]

    def _search(self, query, *, earliest, latest):
        self.queries.append(query)
        if "inventory_prod" in query:
            return (
                [
                    {
                        "index": "inventory_prod",
                        "source": "provisioning:assignment",
                        "schema_version": "1",
                        "authority": "provisioning",
                        "producer": "inventory-1",
                        "assignment_id": "a1",
                        "revision": "1",
                        "observer_kind": "exporter",
                        "observer": "198.51.100.10",
                        "scope": "CV",
                        "valid_from": "100",
                        "evidence_at": "190",
                        "snapshot_id": "s1",
                        "snapshot_at": "195",
                        "snapshot_complete": "1",
                        "removed": "0",
                    }
                ],
                False,
            )
        return (
            [
                {
                    "index": "netflow_prod",
                    "source": "netflow:raw",
                    "issuer": "exporter-feed-1",
                    "observer": "198.51.100.10",
                    "observer_kind": "exporter",
                    "scope": "CV",
                    "observed_at": "195",
                }
            ],
            False,
        )


class InventorySearchTest(unittest.TestCase):
    def test_http_transport_uses_postargs_and_accepts_list_collection_rows(self):
        class Response:
            status = 200

        calls = []

        def simple_request(path, **kwargs):
            calls.append((path, kwargs))
            return Response(), '[{"authority":"provisioning"}]'

        splunk = ModuleType("splunk")
        rest = ModuleType("splunk.rest")
        rest.simpleRequest = simple_request
        splunk.rest = rest
        with patch.dict("sys.modules", {"splunk": splunk, "splunk.rest": rest}):
            result = SplunkInventorySearch("token").request(
                "POST", "/services/search/jobs", body={"search": "| makeresults"}
            )
        self.assertEqual(result, [{"authority": "provisioning"}])
        self.assertEqual(calls[0][1]["postargs"], {"search": "| makeresults"})
        self.assertNotIn("jsonargs", calls[0][1])

    def test_reads_configured_sources_and_builds_fixed_queries(self):
        search = FakeSearch()
        rows, telemetry, capped, now = search.preview_inputs(scope="CV", now=200)
        self.assertEqual(rows[0]["authority"], "provisioning")
        self.assertEqual(
            telemetry, [("provisioning", "CV", "exporter", "198.51.100.10", 195.0)]
        )
        self.assertFalse(capped)
        self.assertEqual(now, 200)
        self.assertEqual(len(search.queries), 2)
        self.assertTrue(
            all(
                "inventory_prod" in query or "netflow_prod" in query
                for query in search.queries
            )
        )

    def test_rejects_unqualified_index_selector(self):
        search = FakeSearch()
        search.macro = lambda name: (
            "index=*" if name == "adm_index_observer_inventory" else "1"
        )
        with self.assertRaises(InventoryError):
            search.preview_inputs(scope="CV", now=200)


if __name__ == "__main__":
    unittest.main()
