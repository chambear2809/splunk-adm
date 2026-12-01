"""Scheduled Agent Observability capture/queue recovery behavior."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from tools import capture_agent_obs as scheduled
from tools import export_agent_obs as exporter
from tools import hec_delivery


CONFIG = {
    "observer": "ao-scheduled-test",
    "organization_id": "org-test",
    "ao_project_id": "prj_lab",
    "scope": "prod",
    "cluster": "cluster-a",
    "environment": "production",
    "api_origin": "https://api.agent-obs.example",
    "timeout_seconds": 30,
}


class Interrupted(BaseException):
    """Simulate process death without turning it into an ordinary API failure."""


class Queue:
    def __init__(self):
        self.calls = []
        self.status = SimpleNamespace(
            pending_captures=0,
            pending_records=0,
            used_bytes=0,
            capacity_captures=10_000,
            capacity_records=1_000_000,
            capacity_bytes=1_073_741_824,
        )

    def spool_status(self, _path):
        return self.status

    def enqueue_capture(self, path, spool, *, source_id):
        self.calls.append(source_id)
        spool.mkdir(mode=0o700, parents=True, exist_ok=True)
        event = json.loads(path.read_text().splitlines()[-1])["event"]
        target = spool / (event["capture_id"] + ".ndjson")
        duplicate = target.exists()
        if not duplicate:
            shutil.copyfile(path, target)
        return SimpleNamespace(
            record_count=len(path.read_text().splitlines()), duplicate=duplicate
        )


class ScheduledAgentObsCaptureTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state, self.spool = self.root / "state", self.root / "spool"
        self.queue = Queue()
        self.captures = []

    def capture(self, request, output, *, token):
        self.assertEqual(token, "test-environment-token")
        self.captures.append((request.start, request.end))
        events = exporter.render_events(
            request,
            [],
            captured_at=4000,
            capture_id=f"capture-{int(request.start)}-{int(request.end)}",
        )
        exporter.publish_atomic(output, exporter.render_hec_ndjson(request, events))

    def run_capture(self, **options):
        arguments = {
            "now": 3301,
            "lag_seconds": 0,
            "token": "test-environment-token",
            "delivery": self.queue,
            "capture": self.capture,
        }
        arguments.update(options)
        return scheduled.run_once(CONFIG, self.state, self.spool, **arguments)

    def test_repeat_schedule_is_idle_then_catches_up_one_contiguous_window(self):
        first = self.run_capture()
        self.assertEqual(first["status"], "captured_to_queue")
        self.assertFalse(first["searchable"])
        self.assertEqual(self.captures, [(3000, 3300)])
        self.assertEqual(self.queue.calls, ["agent_obs"])
        self.assertEqual(self.run_capture()["status"], "idle")

    def test_actual_common_queue_owns_private_capture_after_handoff(self):
        result = self.run_capture(delivery=hec_delivery)
        self.assertFalse(result["searchable"])
        status = hec_delivery.spool_status(self.spool)
        self.assertEqual((status.pending_captures, status.pending_records), (1, 1))
        self.assertFalse((self.state / "pending.ndjson").exists())

    def test_new_capture_requires_token(self):
        with self.assertRaisesRegex(scheduled.CaptureStateError, "SPLUNK_AO_API_KEY"):
            self.run_capture(token="")

    def test_read_config_rejects_group_or_world_writable_file(self):
        cfg = self.root / "agent-obs.json"
        cfg.write_text(json.dumps({"schema_version": 1, **CONFIG}))
        cfg.chmod(0o664)
        with self.assertRaisesRegex(scheduled.CaptureStateError, "unsafe"):
            scheduled.read_config(cfg)
        cfg.chmod(0o600)
        parsed = scheduled.read_config(cfg)
        self.assertEqual(parsed["ao_project_id"], "prj_lab")

    def test_cap_exceeded_surfaces_actionable_state_error(self):
        def capped_capture(_request, _output, *, token):
            raise exporter.ExportCapExceededError("export exceeds the metric row cap")

        with self.assertRaisesRegex(scheduled.CaptureStateError, "Export cap exceeded"):
            self.run_capture(capture=capped_capture)

    def test_crash_after_pending_write_recovers_without_recapturing(self):
        class CrashQueue(Queue):
            def enqueue_capture(self, path, spool, *, source_id):
                raise Interrupted("simulated process death")

        with self.assertRaises(Interrupted):
            self.run_capture(delivery=CrashQueue())
        self.assertTrue((self.state / "pending.ndjson").exists())
        recovered = self.run_capture()
        self.assertEqual(recovered["status"], "recovered_to_queue")
        self.assertEqual(len(self.captures), 1)


if __name__ == "__main__":
    unittest.main()
