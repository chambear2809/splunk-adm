"""Scope lookup schema and ACL regressions, without a Splunk server."""

import configparser
from pathlib import Path
import re
import unittest


APP = Path(__file__).resolve().parents[1] / "splunk_app/splunk_adm"


class ScopeConfigTest(unittest.TestCase):
    def test_scope_uses_kv_with_existing_field_names(self):
        collections = configparser.RawConfigParser()
        collections.read(APP / "default/collections.conf")
        scope = collections["adm_observer_scope"]
        self.assertEqual(
            {key.removeprefix("field.") for key in scope if key.startswith("field.")},
            {
                "observer_kind",
                "observer",
                "scope",
                "cluster",
                "mapping_status",
                "account_id",
                "region",
                "vpc_id",
                "subscription_id",
                "gcp_project_id",
                "transit_resource_id",
                "organization_id",
                "realm",
                "apm_mms_id",
                "detector_ids",
                "controller_origin",
                "observability_origin",
                "te_account_group_id",
                "te_stream_account_id",
                "te_alert_account_id",
                "te_organization_id",
                "te_families",
                "te_bindings",
                "te_path_sources",
                "thousandeyes_origin",
                "ao_project_id",
                "agent_obs_origin",
                "valid_from",
                "valid_end",
            },
        )
        self.assertTrue(scope.getboolean("replicate"))
        transforms = configparser.RawConfigParser()
        transforms.read(APP / "default/transforms.conf")
        definition = transforms["adm_observer_scope"]
        self.assertEqual(definition["external_type"], "kvstore")
        self.assertEqual(definition["collection"], "adm_observer_scope")
        self.assertEqual(
            {field.strip() for field in definition["fields_list"].split(",")},
            {
                "_key",
                "observer_kind",
                "observer",
                "scope",
                "cluster",
                "mapping_status",
                "account_id",
                "region",
                "vpc_id",
                "subscription_id",
                "gcp_project_id",
                "transit_resource_id",
                "organization_id",
                "realm",
                "apm_mms_id",
                "detector_ids",
                "controller_origin",
                "observability_origin",
                "te_account_group_id",
                "te_stream_account_id",
                "te_alert_account_id",
                "te_organization_id",
                "te_families",
                "te_bindings",
                "te_path_sources",
                "thousandeyes_origin",
                "ao_project_id",
                "agent_obs_origin",
                "valid_from",
                "valid_end",
            },
        )
        self.assertNotIn("mapping_status", definition["fields_list"].split(","))
        self.assertNotIn("filename", definition)
        self.assertNotIn("check_permission", definition)
        for name in ("adm_recovery_state", "adm_recovery_audit"):
            self.assertTrue(transforms[name].getboolean("check_permission"))

    def test_scope_collection_and_lookup_explicitly_restrict_writes(self):
        metadata = (APP / "metadata/default.meta").read_text()
        for name in ("collections/adm_observer_scope", "transforms/adm_observer_scope"):
            match = re.search(
                r"(?m)^\[" + re.escape(name) + r"\]\naccess = ([^\n]+)", metadata
            )
            self.assertIsNotNone(match)
            self.assertEqual(
                match[1],
                "read : [ adm_investigate, adm_viewer, admin, sc_admin ], write : [ admin, sc_admin ]",
            )

    def test_agents_view_and_profiles_explicitly_restrict_writes(self):
        metadata = (APP / "metadata/default.meta").read_text()
        for name in ("views/agents", "collections/adm_agent_profiles"):
            match = re.search(
                r"(?ms)^\["
                + re.escape(name)
                + r"\]\naccess = ([^\n]+)\nexport = none\n",
                metadata,
            )
            self.assertIsNotNone(match)
            self.assertEqual(
                match[1],
                "read : [ adm_investigate, adm_viewer, admin, sc_admin ], write : [ admin, sc_admin ]",
            )

    def test_multi_tenant_overlay_is_opt_in_and_restricts_kv(self):
        overlay = (
            APP.parents[1] / "docs/operators/templates/multi-tenant.local.meta"
        ).read_text()
        metadata = (APP / "metadata/default.meta").read_text()
        self.assertIn("read : [ admin, sc_admin ]", overlay)
        self.assertIn(
            "[collections/adm_observer_scope]\n"
            "access = read : [ adm_investigate, adm_viewer, admin, sc_admin ], "
            "write : [ admin, sc_admin ]",
            metadata.replace("\r\n", "\n"),
        )

    def test_migration_is_disabled_unscheduled_and_owner_dispatched(self):
        saved = configparser.RawConfigParser()
        saved.read(APP / "default/savedsearches.conf")
        migration = saved["ADM - Migrate observer scope"]
        self.assertTrue(migration.getboolean("disabled"))
        self.assertFalse(migration.getboolean("enableSched"))
        self.assertEqual(migration["dispatchAs"], "owner")
        self.assertNotIn("cron_schedule", migration)
