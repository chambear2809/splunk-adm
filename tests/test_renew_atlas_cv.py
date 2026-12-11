import json
import unittest
from unittest.mock import Mock, patch

from tools import renew_atlas_cv as renewal


class TestRenewalRunner(unittest.TestCase):
    now = 1_796_961_000

    def source_rows(self):
        return [
            {
                "family": family,
                "authority": authority,
                "count": "3",
                "newest": str(self.now - 21),
            }
            for family, authorities in renewal.SOURCES.items()
            for authority in authorities
        ]

    def test_requires_fresh_and_exclusive_sources(self):
        rows = self.source_rows()
        renewal.verify_sources(rows, self.now)
        for bad_rows in (
            rows[:-1],
            rows + [rows[0]],
            [{**rows[0], "newest": self.now - 4000}, *rows[1:]],
        ):
            with (
                self.subTest(bad_rows=bad_rows),
                self.assertRaises(renewal.RenewalRefused),
            ):
                renewal.verify_sources(bad_rows, self.now)

    def test_drift_aborts_before_any_configuration_read(self):
        splunk = Mock()
        splunk.search_sources.return_value = self.source_rows()[:-1]
        with self.assertRaises(renewal.RenewalRefused):
            renewal.renew(splunk, now=self.now, apply=True)
        splunk.get_observers.assert_not_called()
        splunk.request.assert_not_called()

    def test_scope_readback_precedes_profile_write(self):
        original = {"_key": "apic", "valid_end": self.now + 100, "_user": "nobody"}
        row = {**original, "valid_end": self.now + 200}
        payload = {key: value for key, value in row.items() if key != "_user"}
        active = {
            "_key": "active",
            "configuration": '{"profiles":[{"id":"managed","validUntil":100}]}',
        }
        amended = {"profiles": [{"id": "managed", "validUntil": 200}]}
        splunk = Mock()
        splunk.search_sources.return_value = self.source_rows()
        splunk.get_observers.return_value = [original]
        splunk.request.side_effect = [
            active,
            active,
            original,
            None,
            row,
            active,
            None,
            {**active, "configuration": json.dumps(amended)},
        ]
        with patch.object(renewal, "plan_renewal", return_value=([row], amended)):
            renewal.renew(splunk, now=self.now, apply=True)
        calls = splunk.request.call_args_list
        self.assertEqual(calls[3].kwargs, {"document": payload})
        self.assertEqual(calls[4].args, (renewal.OBSERVERS + "/apic",))
        self.assertEqual(calls[6].args, (renewal.PROFILES,))

    def test_wrong_role_refuses_even_when_username_matches(self):
        splunk = renewal.Splunk("synthetic.test.value")
        context = {
            "username": renewal.IDENTITY,
            "roles": ["user"],
            "capabilities": ["search"],
        }
        with patch.object(
            splunk, "request", return_value={"entry": [{"content": context}]}
        ):
            with self.assertRaises(renewal.RenewalRefused):
                splunk.check_identity()
