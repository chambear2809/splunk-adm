"""Exercise positive and revoked grant previews with native Splunk SPL."""

import os
import secrets
import time
import unittest

import lab


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk")
class DependencyGrantPreviewTest(unittest.TestCase):
    def test_candidate_requires_a_matching_grant_and_never_enables_delivery(self):
        key = "grant" + secrets.token_hex(6)
        path = "/servicesNS/nobody/splunk_adm/storage/collections/data/adm_dependency_alert_grant/"

        def write(enabled):
            lab.search(
                f'| makeresults | eval _key="{key}", grant_id="{key}", scope="{key}", environment="prod", index_name="adm_summary", contract_version=1, enabled={enabled}, destination_id="test", max_age_seconds=3600 | fields - _time | outputlookup append=true key_field=_key adm_dependency_alert_grant'
            )

        try:
            write(1)
            lab.search(
                f'| makeresults | eval scope="{key}", adm_record="conversation", environment="prod", contract_version=1 | collect index=adm_summary source="adm:conversation"'
            )

            def read():
                rows = lab.search(
                    f'| `adm_dependency_alert_evaluation` | where grant_id="{key}"',
                    "-15m",
                    "now",
                )
                self.assertEqual(len(rows), 1)
                self.assertEqual(str(rows[0]["delivery_enabled"]), "0")
                return str(rows[0]["delivery_candidate"])

            deadline = time.monotonic() + 40
            while read() != "1" and time.monotonic() < deadline:
                time.sleep(1)
            self.assertEqual(read(), "1")
            write(0)
            self.assertEqual(read(), "0")
        finally:
            with lab._mgmt("DELETE", path + key):
                pass
