"""Keep configuration replication decisions explicit and reviewable."""

import configparser
import unittest
from pathlib import Path


APP = Path(__file__).parents[1] / "splunk_app/splunk_adm"
DEFAULT = APP / "default"

ADM_CONFIGS = {
    "adm_aci_bindings.conf",
    "adm_aci_poll.conf",
    "adm_baselines.conf",
    "adm_dependency_watch.conf",
    "adm_identity.conf",
    "adm_investigations.conf",
    "adm_logging.conf",
    "adm_recovery.conf",
    "adm_settings.conf",
}

# Keep this list in the same order and naming used in collections.conf. A new
# collection must receive an explicit data replication decision in review.
INDEXER_LOOKUPS = {"adm_observer_scope", "adm_network_source_scope"}
DEFAULT_OFF = {
    "adm_deployment_settings",
    "adm_multicast_profiles",
    "adm_protocol_profiles",
    "adm_agent_profiles",
    "adm_network_client_history",
    "adm_cilium_cluster_settings",
    "adm_ip_identity",
    "adm_service_workload",
    "adm_interfaces",
    "adm_service_backends",
    "adm_service_routes",
    "adm_aci_policy",
    "adm_recovery_state",
    "adm_recovery_audit",
    "adm_app_catalog",
    "adm_app_catalog_v2",
    "adm_identity_snapshot_head",
    "adm_inventory_authorities",
    "adm_preparation_claims",
    "adm_dependency_alert_grant",
}
EXPLICIT_OFF = {
    "adm_saved_views",
    "adm_business_ownership",
    "adm_change_assertions",
    "adm_inventory_decisions",
}


class ConfigurationReplicationTests(unittest.TestCase):
    def test_no_cluster_override_and_adm_policy_inventory(self):
        standard = {
            "alert_actions.conf",
            "app.conf",
            "authorize.conf",
            "collections.conf",
            "commands.conf",
            "macros.conf",
            "props.conf",
            "restmap.conf",
            "savedsearches.conf",
            "transforms.conf",
            "web.conf",
        }
        self.assertEqual(
            {p.name for p in DEFAULT.glob("*.conf")}, ADM_CONFIGS | standard
        )
        self.assertFalse(list(APP.rglob("server.conf")))

    def test_collection_indexer_replication_policy(self):
        parser = configparser.RawConfigParser()
        parser.read(DEFAULT / "collections.conf")
        actual = {name: parser[name].get("replicate") for name in parser.sections()}
        expected = {name: None for name in DEFAULT_OFF}
        expected.update(dict.fromkeys(INDEXER_LOOKUPS, "true"))
        expected.update(dict.fromkeys(EXPLICIT_OFF, "false"))
        self.assertEqual(actual, expected)

    def test_member_gate_remains_disabled_by_default(self):
        settings = configparser.RawConfigParser()
        settings.read(DEFAULT / "adm_settings.conf")
        self.assertEqual(settings["persistence"]["write_mode"], "disabled")
        self.assertEqual(settings["persistence"]["platform"], "unqualified")


if __name__ == "__main__":
    unittest.main()
