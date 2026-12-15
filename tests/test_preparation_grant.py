import unittest
from pathlib import Path
import sys
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "splunk_app/splunk_adm/bin"))

from adm_settings_lib.rest import SplunkStore  # noqa: E402


class PreparationGrantTest(unittest.TestCase):
    def store(self, content):
        store = object.__new__(SplunkStore)
        store.request = Mock(return_value={"entry": [{"content": content}]})
        return store

    def test_valid_grant_is_normalized(self):
        grant = self.store(
            {
                "enabled": "1",
                "indexes": "customer_netflow, cisco_dc",
                "jobs": "ADM - Conversation rollup",
                "server_seconds": "20",
                "max_jobs": "2",
                "output_index": "adm_summary",
            }
        ).preparation_grant()
        self.assertEqual(
            grant,
            {
                "enabled": True,
                "indexes": ["customer_netflow", "cisco_dc"],
                "jobs": ["ADM - Conversation rollup"],
                "serverSeconds": 20,
                "maxJobs": 2,
            },
        )

    def test_invalid_selector_fails_closed(self):
        grant = self.store(
            {
                "enabled": "1",
                "indexes": "*",
                "jobs": "ADM - Conversation rollup",
                "server_seconds": "20",
                "max_jobs": "2",
            }
        ).preparation_grant()
        self.assertFalse(grant["enabled"])
        self.assertEqual(grant["indexes"], [])

    def test_invalid_enabled_grants_fail_closed(self):
        for changes in (
            {"jobs": "ADM - Not shipped"},
            {"max_jobs": "1.5"},
            {"max_jobs": True},
            {"indexes": "customer_netflow,customer_netflow"},
            {"indexes": "customer_netflow", "output_index": "customer_netflow"},
        ):
            value = {
                "enabled": "1",
                "indexes": "customer_netflow",
                "jobs": "ADM - Conversation rollup",
                "server_seconds": "20",
                "max_jobs": "2",
                "output_index": "adm_summary",
            }
            value.update(changes)
            grant = self.store(value).preparation_grant()
            self.assertFalse(grant["enabled"])
            self.assertEqual(grant["indexes"], [])


if __name__ == "__main__":
    unittest.main()
