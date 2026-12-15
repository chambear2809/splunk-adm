"""Contract checks for sanitized Cisco Validated NetClaw observations."""

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/cv-observations/netclaw_lookup.ndjson"
METADATA = ROOT / "fixtures/cv-observations/live_metadata.json"


class CvObservationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = [json.loads(line) for line in FIXTURE.read_text().splitlines()]
        cls.metadata = json.loads(METADATA.read_text())

    def test_fixture_has_tool_result_and_bidirectional_hubble(self):
        kinds = {row["observation_type"] for row in self.rows}
        self.assertIn("agent_span", kinds)
        self.assertIn("agent_result", kinds)
        flows = [row for row in self.rows if row["observation_type"] == "hubble_flow"]
        self.assertEqual({row["direction"] for row in flows}, {"forward", "reply"})
        self.assertEqual({row["verdict"] for row in flows}, {"FORWARDED"})

    def test_matching_ports_do_not_prove_translation(self):
        flows = [row for row in self.rows if row["observation_type"] == "hubble_flow"]
        netflow = [row for row in self.rows if row["observation_type"] == "netflow"]
        for direction in ("forward", "reply"):
            hubble = next(row for row in flows if row["direction"] == direction)
            exported = next(row for row in netflow if row["direction"] == direction)
            for field in ("source_port", "destination_port"):
                self.assertEqual(hubble[field], exported[field])
            endpoint, peer = ("source_ip", "destination_ip")
            if direction == "reply":
                endpoint, peer = peer, endpoint
            self.assertEqual(hubble[peer], exported[peer])
            self.assertNotEqual(hubble[endpoint], exported[endpoint])
            for observation in (hubble, exported):
                self.assertNotIn("trace_id", observation)

    def test_tool_follows_the_model_selection(self):
        selection, tool, result = self.rows[:3]
        self.assertEqual(selection["operation"], "select_tool")
        self.assertEqual(tool["parent_span_id"], selection["span_id"])
        self.assertEqual(tool["operation"], "execute_tool")
        self.assertEqual(tool["span_id"], result["span_id"])
        self.assertEqual(tool["trace_id"], selection["trace_id"])

    def test_nat_gap_is_explicit_and_fixture_is_sanitized(self):
        gaps = [
            row for row in self.rows if row["observation_type"] == "correlation_gap"
        ]
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0]["nat_status"], "not_collected")
        raw = FIXTURE.read_text()
        self.assertNotIn("10.110.", raw)
        self.assertNotIn("10.245.", raw)
        self.assertNotRegex(raw, r"(?i)(password|token|secret|authorization)")

    def test_live_metadata_shape_is_recorded_without_payloads(self):
        metadata = self.metadata
        self.assertEqual(metadata["cilium"]["daemonset_ready_agents"], 5)
        self.assertIn("hubble-export-fieldmask", metadata["cilium"]["config_keys"])
        self.assertIn(
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            metadata["netclaw"]["telemetry_environment_names"],
        )
        self.assertFalse(metadata["raw_records_retained"])
        cilium = metadata["cilium"]
        self.assertTrue(cilium["hubble_enabled"])
        self.assertIn("netclaw", cilium["allowlist_mentions"])
        self.assertTrue(
            set(cilium["observed_flow_fields"]) <= set(cilium["export_field_mask"])
        )
        self.assertTrue(
            {"IP", "l4", "source", "destination", "is_reply"}
            <= set(cilium["observed_flow_fields"])
        )


if __name__ == "__main__":
    unittest.main()
