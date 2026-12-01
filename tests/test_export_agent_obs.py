"""Unit tests for redacted Splunk Agent Observability export."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request

from tools import export_agent_obs as export


def request(**changes) -> export.ExportRequest:
    values = {
        "observer": "ao-observer-prod",
        "organization_id": "org-demo-01",
        "ao_project_id": "prj_incident_triage",
        "scope": "prod-east",
        "cluster": "eks-prod-east",
        "environment": "production",
        "api_origin": "https://api.agent-obs.example",
        "start": 1_792_763_000.0,
        "end": 1_792_763_300.0,
        "timeout_seconds": 2,
    }
    values.update(changes)
    return export.ExportRequest(**values)


class FakeOpener:
    def __init__(self, body: bytes, *, status: int = 200):
        self.body = body
        self.status = status
        self.opened: list[Request] = []

    def open(self, http_request, timeout=None):
        self.opened.append(http_request)
        if self.status >= 400:
            raise HTTPError(
                "https://api.agent-obs.example/v2/projects/x/export_records",
                self.status,
                "error",
                hdrs=None,
                fp=None,
            )

        class Response:
            def __init__(self, payload: bytes):
                self.payload = payload

            def read(self, _n: int) -> bytes:
                return self.payload

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        return Response(self.body)


class ExportAgentObsTests(unittest.TestCase):
    def test_request_rejects_http_origin_and_credentials(self):
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            request(api_origin="http://api.agent-obs.example").validate()
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            request(api_origin="https://user:pass@api.agent-obs.example").validate()
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            request(api_origin="https://").validate()
        with self.assertRaisesRegex(ValueError, "ao_project_id"):
            request(ao_project_id="prj/../../admin").validate()

    def test_redact_strips_prompt_and_tool_payloads(self):
        rows = export.records_from_export(
            {
                "records": [
                    {
                        "agent_name": "incident-triage-agent",
                        "score": 0.91,
                        "gen_ai.input.messages": "secret prompt",
                        "tool_arguments": {"ticket": "INC-1"},
                        "prompt": "never index",
                    }
                ]
            }
        )
        self.assertEqual(rows[0]["agent_name"], "incident-triage-agent")
        self.assertEqual(rows[0]["score"], 0.91)
        self.assertNotIn("prompt", rows[0])
        self.assertNotIn("gen_ai.input.messages", rows[0])
        self.assertNotIn("tool_arguments", rows[0])

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate JSON keys"):
            json.loads('{"score":1,"score":2}', object_pairs_hook=export._unique)

    def test_hec_ndjson_ends_with_completion_and_redacted_source(self):
        events = export.render_events(
            request(),
            [{"agent_name": "incident-triage-agent", "score": 0.4}],
            captured_at=1_792_763_300,
            capture_id="cap-1",
        )
        rendered = export.render_hec_ndjson(request(), events)
        lines = [json.loads(line) for line in rendered.strip().splitlines()]
        self.assertEqual(lines[-1]["event"]["event_type"], "export_completion")
        self.assertEqual(lines[0]["sourcetype"], "atlas:agent_obs")
        self.assertEqual(lines[0]["source"], "atlas:agent_obs/export")
        self.assertNotIn("prompt", json.dumps(lines))

    def test_publish_atomic_refuses_overwrite_and_sets_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.ndjson"
            export.publish_atomic(path, '{"ok":true}\n')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                export.publish_atomic(path, '{"again":true}\n')

    def test_fetch_parses_multiline_jsonl(self):
        opener = FakeOpener(
            b'{"score":1,"agent_name":"a"}\n{"score":2,"agent_name":"b"}\n'
        )
        payload = export.fetch_export(
            request(),
            "env-token",
            opener_factory=lambda: opener,
        )
        self.assertEqual(len(payload), 2)
        self.assertEqual(payload[1]["score"], 2)

    def test_fetch_posts_redacted_metrics_only_contract(self):
        opener = FakeOpener(json.dumps({"records": [{"score": 1}]}).encode())
        payload = export.fetch_export(
            request(),
            "env-token",
            opener_factory=lambda: opener,
        )
        self.assertEqual(payload["records"][0]["score"], 1)
        posted = opener.opened[0]
        body = json.loads(posted.data.decode())
        self.assertTrue(body["redact"])
        self.assertTrue(body["export_computed_metrics_only"])
        headers = {key.lower(): value for key, value in posted.header_items()}
        self.assertIn("bearer env-token", headers.get("authorization", "").lower())

    def test_run_export_writes_complete_capture(self):
        opener = FakeOpener(
            json.dumps(
                {
                    "records": [
                        {
                            "agent_name": "incident-triage-agent",
                            "evaluator": "groundedness",
                            "score": 0.82,
                            "input_tokens": 1200,
                        }
                    ]
                }
            ).encode()
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "ao.ndjson"
            events = export.run_export(
                request(),
                output,
                token="env-token",
                opener_factory=lambda: opener,
                captured_at=1_792_763_300,
                capture_id="cap-live",
            )
            self.assertEqual(events[-1]["event_type"], "export_completion")
            self.assertTrue(output.exists())

    def test_rejects_path_traversal_dotdot_and_non_record_payloads(self):
        with self.assertRaisesRegex(ValueError, "ao_project_id"):
            request(ao_project_id="prj..admin").validate()
        with self.assertRaisesRegex(ValueError, "records"):
            export.records_from_export({"error": "upstream failure"})
        with self.assertRaisesRegex(ValueError, "no allowed metric fields"):
            export.records_from_export({"records": [{"prompt": "secret"}]})
        with self.assertRaises(export.ExportCapExceededError):
            export.records_from_export(
                {
                    "records": [
                        {"score": i} for i in range(export.MAX_METRIC_RECORDS + 1)
                    ]
                }
            )

    def test_fetch_rejects_empty_body_and_non_200_status(self):
        with self.assertRaisesRegex(ValueError, "empty response"):
            export.fetch_export(
                request(), "env-token", opener_factory=lambda: FakeOpener(b"")
            )
        opener_204 = FakeOpener(b"")
        orig_open = opener_204.open

        def open_204(req, timeout=None):
            resp = orig_open(req, timeout=timeout)
            resp.status = 204
            return resp

        opener_204.open = open_204
        with self.assertRaisesRegex(ValueError, "HTTP 204"):
            export.fetch_export(
                request(), "env-token", opener_factory=lambda: opener_204
            )


if __name__ == "__main__":
    unittest.main()
