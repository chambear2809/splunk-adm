"""Version-floor probes for settings, cases, and recovery gates."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "splunk_app/splunk_adm/bin"
sys.path.insert(0, str(BIN))
sys.path.insert(0, str(BIN / "lib"))
from adm_platform_lib.version import (  # noqa: E402
    MINIMUM_VERSION,
    QUALIFIED_VERSIONS,
    meets_version_floor,
    parse_version,
)


class VersionFloorTest(unittest.TestCase):
    def test_parse_pads_short_versions(self):
        self.assertEqual(parse_version("10.6"), (10, 6, 0))
        self.assertEqual(parse_version("10.6.0"), (10, 6, 0))
        self.assertEqual(parse_version("10.6.0.5"), (10, 6, 0, 5))
        self.assertEqual(parse_version("10.6.1.1"), (10, 6, 1, 1))

    def test_parse_rejects_malformed(self):
        for value in (
            None,
            10.6,
            "",
            "10.6.",
            "10.6.x",
            "10.6.0.5-beta",
            "10.6.0.5\n",
            "10.6.\u0660",
            "9.4.3 extra",
        ):
            with self.subTest(value=value):
                self.assertIsNone(parse_version(value))

    def test_floor_admits_10_6_and_later_patches(self):
        for value in (
            "10.6",
            "10.6.0",
            "10.6.0.5",
            "10.6.0.6",
            "10.6.1",
            "10.6.1.1",
            "10.6.2.3",
            "10.7.0",
        ):
            with self.subTest(value=value):
                self.assertTrue(meets_version_floor(value))

    def test_floor_refuses_below_10_6(self):
        for value in ("10.5.9", "9.4.3", "10.5.0", "9.4"):
            with self.subTest(value=value):
                self.assertFalse(meets_version_floor(value))

    def test_settings_and_recovery_share_the_qualified_set(self):
        from adm_recovery_lib.core import QUALIFIED_VERSIONS as recovery
        from adm_settings_lib.rest import QUALIFIED_VERSIONS as settings

        self.assertEqual(QUALIFIED_VERSIONS, recovery)
        self.assertEqual(QUALIFIED_VERSIONS, settings)
        self.assertEqual(MINIMUM_VERSION, (10, 6, 0))
        for version in QUALIFIED_VERSIONS:
            self.assertTrue(meets_version_floor(version))


if __name__ == "__main__":
    unittest.main()
