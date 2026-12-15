"""Verify builder admission against an installed search head and its local macros."""

import os
import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

import lab

sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "splunk_app/splunk_adm/bin")
)
from adm_prepare_sources import SplunkPreparationClient  # noqa: E402
from adm_preparation_lib.bootstrap import PreparationError, validate_grant  # noqa: E402


class InstalledClient(SplunkPreparationClient):
    def request(self, method, path, body=None, query=None):
        args = {
            key: value for key, value in (query or {}).items() if key != "output_mode"
        }
        if args:
            path += "?" + urlencode(args)
        if method == "DELETE":
            with lab._mgmt(method, path):
                return {}
        return lab._json(method, path, body)


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk")
class PreparationActivationTest(unittest.TestCase):
    def test_service_binding_grant_and_probe(self):
        name = "ADM - Service binding"
        client = InstalledClient("")
        rows = client.saved_searches([name])

        def grant(indexes):
            return validate_grant(
                {
                    "input_indexes": indexes,
                    "output_index": "adm_summary",
                    "builders": [name],
                    "budget": 1,
                    "qualified": True,
                    "required_fields": ["index", "sourcetype"],
                }
            )

        with self.assertRaises(PreparationError):
            client.validate_builder_selectors(rows, grant(["netflow"]))
        client.validate_builder_selectors(rows, grant(["otel_traces"]))
        # Both outcomes are valid for an empty or already seeded disposable lab.
        # The preflight must run to completion through the installed job API.
        self.assertIsInstance(client.probe(name, 15), bool)
