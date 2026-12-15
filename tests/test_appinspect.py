import json
import tempfile
import unittest
from pathlib import Path

from tools.check_appinspect import KNOWN_RESULTS, check_report
from tools.check_release import _check_address_literals


class AppInspectReportTests(unittest.TestCase):
    def write_report(self, value):
        handle = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        json.dump(value, handle)
        handle.close()
        return Path(handle.name)

    def test_known_results_match_pinned_appinspect_status_types(self):
        self.assertEqual(
            KNOWN_RESULTS,
            {
                "error",
                "failure",
                "future_failure",
                "skipped",
                "not_applicable",
                "warning",
                "success",
            },
        )

    def test_accepts_success_warning_and_not_applicable_results(self):
        path = self.write_report(
            {
                "reports": [
                    {
                        "groups": [
                            {
                                "checks": [
                                    {"result": "success"},
                                    {"result": "warning"},
                                    {"result": "not_applicable"},
                                ]
                            }
                        ]
                    }
                ]
            }
        )
        self.assertEqual(check_report(path), [])

    def test_finds_nested_failure_and_error_results(self):
        path = self.write_report(
            {
                "reports": [
                    {
                        "groups": [
                            {
                                "checks": [
                                    {
                                        "name": "bad",
                                        "result": "failure",
                                        "messages": [{"result": "error"}],
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        )
        failures = check_report(path)
        self.assertEqual(len(failures), 2)
        self.assertTrue(any("failure" in item for item in failures))
        self.assertTrue(any("error" in item for item in failures))

    def policy_report(self):
        approved = json.loads(
            (Path(__file__).parents[1] / "tools/appinspect-warnings.json").read_text()
        )
        return {
            "reports": [
                {
                    "app_package_id": "splunk_adm",
                    "run_parameters": {
                        "appinspect_version": "4.4.0",
                        "included_tags": [
                            "private_classic",
                            "private_victoria",
                            "cloud",
                        ],
                        "checks": [],
                        "excluded_tags": [],
                    },
                    "groups": [
                        {
                            "checks": [
                                {
                                    "name": name,
                                    "result": "warning",
                                    "messages": [
                                        {"result": "warning", "message": text}
                                        for text in messages
                                    ],
                                }
                                for name, messages in approved.items()
                            ]
                            + [
                                {"name": f"other_{i}", "result": "success"}
                                for i in range(251 - len(approved))
                            ]
                        }
                    ],
                }
            ]
        }

    def test_reviewed_details_only(self):
        report = self.policy_report()
        checks = report["reports"][0]["groups"][0]["checks"]
        process = next(c for c in checks if c["name"] == "check_for_possible_threading")
        warnings = process["messages"]
        warnings[0]["message"] += " Line Number: 900"

        def validate():
            return check_report(self.write_report(report), enforce_policy=True)

        self.assertEqual(validate(), [])
        for text in (
            warnings[0]["message"],
            "Suppressed 16 warning messages",
            "new subprocess site",
        ):
            warnings.append({"result": "warning", "message": text})
            self.assertTrue(validate())
            warnings.pop()
        checks.append({"name": "new_check", "result": "warning", "messages": []})
        self.assertTrue(validate())
        checks.pop()
        process["result"] = "skipped"
        self.assertTrue(validate())
        checks.remove(process)
        self.assertTrue(validate())

    def test_rejects_partial_scans_and_future_failures(self):
        report = self.policy_report()
        app = report["reports"][0]
        app["run_parameters"]["included_tags"].remove("cloud")
        self.assertTrue(check_report(self.write_report(report), enforce_policy=True))
        app["summary"] = {"future_failure": 1}
        self.assertTrue(check_report(self.write_report(report)))

    def test_package_addresses_are_limited_by_path_and_count(self):
        path = "splunk_adm/bin/adm_platform_lib/version.py"
        _check_address_literals({path: b"10.6.0.5", "oid": b"1.3.6.1.2.1"})
        for file, data in [
            (path, b"10.6.0.5 10.6.0.5"),
            ("new.js", b"10.6.0.5"),
            ("range.md", b"10.42.7.1..6"),
            ("config", b"host=10.42.7.1:443"),
        ]:
            with self.assertRaisesRegex(ValueError, "unreviewed IPv4"):
                _check_address_literals({file: data})

    def test_rejects_empty_report(self):
        path = self.write_report({})
        with self.assertRaisesRegex(ValueError, "no reports"):
            check_report(path)

    def test_rejects_report_without_checks(self):
        path = self.write_report({"reports": [{"groups": []}]})
        with self.assertRaisesRegex(ValueError, "no checks"):
            check_report(path)

    def test_rejects_unknown_check_result(self):
        path = self.write_report(
            {"reports": [{"groups": [{"checks": [{"result": "mystery"}]}]}]}
        )
        with self.assertRaisesRegex(ValueError, "unknown result"):
            check_report(path)

    def test_rejects_nonzero_summary_even_when_checks_pass(self):
        report = {
            "summary": {"error": 1},
            "reports": [{"groups": [{"checks": [{"result": "success"}]}]}],
        }
        failures = check_report(self.write_report(report))
        self.assertTrue(any("error" in item for item in failures))


if __name__ == "__main__":
    unittest.main()
