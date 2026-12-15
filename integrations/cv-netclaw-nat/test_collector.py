import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "nat_collector", Path(__file__).with_name("run-node-collector.py")
)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)
collector.NODE = "10.110.96.3"

POD = {"pod_name": "netclaw-a-b", "pod_uid": "11111111-1111-1111-1111-111111111111"}
LINE = "[1796831859.448548] [NEW] ipv4     2 tcp 6 120 SYN_SENT src=10.245.2.194 dst=10.110.7.110 sport=38024 dport=443 [UNREPLIED] src=10.110.7.110 dst=10.110.96.3 sport=443 dport=50000"
PODS = {"10.245.2.194": POD}


class CollectorTest(unittest.TestCase):
    def test_shipper_requires_destination_and_token_from_the_same_secret(self):
        manifest = Path(__file__).with_name("shipper.yaml").read_text()
        self.assertIn("https://${env:ATLAS_HEC_HOST}/services/collector", manifest)
        for key in ("host", "token"):
            self.assertIn(
                f"- name: ATLAS_HEC_{key.upper()}\n"
                "              valueFrom:\n"
                "                secretKeyRef:\n"
                "                  name: atlas-splunk-cloud-hec\n"
                f"                  key: {key}\n",
                manifest,
            )
        self.assertNotIn("optional: true", manifest)
        self.assertIn("insecure_skip_verify: false", manifest)

    def test_translated_port_uses_reply(self):
        event = collector.envelope(LINE, PODS, now=1796831859.5)
        self.assertEqual(event["source_port"], 38024)
        self.assertEqual(event["translated_source_port"], 50000)
        self.assertEqual(event["pod_uid"], POD["pod_uid"])

    def test_rejects_malformed_records(self):
        cases = [
            LINE.replace("[NEW]", "[UPDATE]"),
            LINE.replace("[1796831859.448548]", ""),
            LINE + " src=1.1.1.1 dst=2.2.2.2 sport=1 dport=2",
            LINE.replace("sport=38024", "sport=0"),
            LINE.replace("dst=10.110.96.3", "dst=10.110.96.4"),
        ]
        for line in cases:
            with self.subTest(line=line):
                self.assertIsNone(collector.envelope(line, PODS, now=1796831859.5))
        self.assertIsNone(collector.envelope(LINE, PODS, now=1796831866))
        self.assertIsNone(collector.envelope(LINE, {}, now=1796831859.5))

    def test_duplicate_kubelet_ip_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            logs, kube = root / "logs", root / "kube"
            logs.mkdir()
            kube.mkdir()
            for name, uid in [
                ("netclaw-a-b", POD["pod_uid"]),
                ("netclaw-c-d", "22222222-2222-2222-2222-222222222222"),
            ]:
                (logs / f"netclaw_{name}_{uid}").mkdir()
                (kube / uid).mkdir()
                (kube / uid / "etc-hosts").write_text(f"10.245.2.194 {name}\n")
            self.assertEqual(collector.pod_records(logs, kube), {})
            (kube / "22222222-2222-2222-2222-222222222222" / "etc-hosts").unlink()
            self.assertEqual(collector.pod_records(logs, kube), PODS)

    def test_requires_running_container_with_matching_pod_labels(self):
        with patch.object(
            collector.subprocess, "check_output", side_effect=["a\nb\n", "c\nb\n"]
        ):
            self.assertTrue(collector.running_pod(POD))
        with patch.object(
            collector.subprocess, "check_output", side_effect=["a\n", "b\n"]
        ):
            self.assertFalse(collector.running_pod(POD))
        with patch.object(collector.subprocess, "check_output", side_effect=OSError):
            self.assertFalse(collector.running_pod(POD))


if __name__ == "__main__":
    unittest.main()
