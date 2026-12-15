"""Multi-tenant summary snapshots and overlay template."""

import configparser
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "splunk_app/splunk_adm"
OVERLAY = ROOT / "docs/operators/templates/multi-tenant.local.meta"


def _conf(relative: str) -> configparser.RawConfigParser:
    parser = configparser.RawConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string((APP / relative).read_text(encoding="utf-8").replace("\\\n", ""))
    return parser


class TenantSnapshotsTest(unittest.TestCase):
    def test_snapshot_searches_ship_disabled_owner_dispatch(self):
        searches = _conf("default/savedsearches.conf")
        for name, source in (
            ("ADM - Catalog snapshot", "adm:catalog_snapshot"),
            ("ADM - Scope snapshot", "adm:scope_snapshot"),
            ("ADM - Identity snapshot", "adm:identity_snapshot"),
        ):
            with self.subTest(name=name):
                stanza = searches[name]
                self.assertEqual(stanza.get("disabled"), "1")
                self.assertEqual(stanza.get("dispatchAs"), "owner")
                self.assertIn(source, stanza.get("search", ""))
                self.assertIn("collect index=", stanza.get("search", ""))

    def test_snapshot_macros_and_tenant_isolation_default_off(self):
        macros = _conf("default/macros.conf")
        self.assertEqual(macros.get("adm_tenant_isolation", "definition"), "0")
        self.assertEqual(macros.get("adm_tenant_isolation", "iseval"), "1")
        self.assertIn(
            'source="adm:catalog_snapshot"',
            macros.get("adm_catalog_snapshot_read", "definition"),
        )
        self.assertIn(
            'source="adm:scope_snapshot"',
            macros.get("adm_scope_snapshot_read", "definition"),
        )
        self.assertIn(
            'source="adm:identity_snapshot"',
            macros.get("adm_identity_snapshot_read", "definition"),
        )
        self.assertIn(
            "`adm_identity_snapshot_read`",
            macros.get("adm_find_from_summary(1)", "definition"),
        )
        self.assertIn(
            'source="adm:conversation"',
            macros.get("adm_graph_from_summary(4)", "definition"),
        )

    def test_default_identity_requires_verified_mapping_before_and_after_publish(self):
        publisher = _conf("default/savedsearches.conf").get(
            "ADM - Identity snapshot", "search"
        )
        reader = _conf("default/macros.conf").get(
            "adm_identity_snapshot_read", "definition"
        )
        guard = 'scope!="default" OR tonumber(scope_mapping_verified)=1'
        self.assertLess(publisher.index(guard), publisher.index("eventstats count"))
        self.assertIn("fields address scope scope_mapping_verified", publisher)
        self.assertIn(guard, reader)

    def test_overlay_restricts_derived_kv_to_administrators(self):
        self.assertTrue(OVERLAY.is_file())
        text = OVERLAY.read_text(encoding="utf-8")
        self.assertIn("read : [ admin, sc_admin ]", text)
        access = [line for line in text.splitlines() if line.startswith("access")]
        self.assertTrue(access)
        self.assertTrue(all("adm_viewer" not in line for line in access))
        for collection in (
            "adm_observer_scope",
            "adm_ip_identity",
            "adm_app_catalog",
            "adm_service_workload",
        ):
            self.assertIn(f"[collections/{collection}]", text)


if __name__ == "__main__":
    unittest.main()
