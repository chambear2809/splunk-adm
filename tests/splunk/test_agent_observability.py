"""Qualify Agent Observability macros, ACLs, and fail-closed schema gates."""

from __future__ import annotations

import os
import time
import unittest

import lab

APP = "splunk_adm"


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab")
class AgentObservabilityRuntimeTest(unittest.TestCase):
    def test_schema_gate_is_fail_closed(self):
        now = int(time.time())
        rows = lab.search(
            "| rest /servicesNS/nobody/splunk_adm/configs/conf-macros/"
            "adm_agent_obs_schema_qualified | table definition",
            now - 60,
            now,
        )
        self.assertEqual(rows[0]["definition"].strip(), "0")

    def test_index_macro_stays_unconfigured_until_qualified(self):
        now = int(time.time())
        rows = lab.search(
            "| rest /servicesNS/nobody/splunk_adm/configs/conf-macros/"
            "adm_index_agent_obs | table definition",
            now - 60,
            now,
        )
        self.assertIn("unconfigured_optional", rows[0]["definition"])

    def test_agents_view_is_installed(self):
        now = int(time.time())
        rows = lab.search(
            f"| rest /servicesNS/nobody/{APP}/data/ui/views/agents | table title",
            now - 60,
            now,
        )
        self.assertTrue(rows)
        self.assertEqual(rows[0]["title"], "agents")

    def test_agent_profiles_collection_exists(self):
        now = int(time.time())
        rows = lab.search(
            "| rest /servicesNS/nobody/splunk_adm/storage/collections/config/"
            "adm_agent_profiles | table title",
            now - 60,
            now,
        )
        self.assertTrue(rows)
