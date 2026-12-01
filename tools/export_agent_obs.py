#!/usr/bin/env python3
"""Export one complete, redacted Splunk Agent Observability capture as HEC NDJSON.

Tokens are read only from SPLUNK_AO_API_KEY or SPLUNK_AO_O11Y_TOKEN. This tool
never sends events to Splunk; completed HEC envelopes require hec_delivery.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
from typing import Any, Callable, Iterable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)
import uuid

SCHEMA = "application_atlas.agent_obs.v1"
SOURCETYPE = "atlas:agent_obs"
MAX_WINDOW_SECONDS = 86_400
MAX_METRIC_RECORDS = 63
MAX_OUTPUT_BYTES = 1_048_576
MAX_HEC_LINE_BYTES = 65_535
MAX_RESPONSE_BYTES = 1_048_576
DEFAULT_TIMEOUT_SECONDS = 30
FORBIDDEN_PAYLOAD_KEYS = frozenset(
    {
        "input",
        "output",
        "messages",
        "prompt",
        "completion",
        "system_instructions",
        "tool_arguments",
        "tool_result",
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "gen_ai.tool.call.arguments",
        "gen_ai.tool.call.result",
        "gen_ai.retrieval.query.text",
        "gen_ai.retrieval.documents",
    }
)
ALLOWED_METRIC_KEYS = frozenset(
    {
        "agent_name",
        "operation",
        "provider",
        "model",
        "tool_name",
        "evaluator",
        "score",
        "guardrail",
        "verdict",
        "input_tokens",
        "output_tokens",
        "estimated_cost_usd",
        "error_count",
        "session_count",
        "trace_count",
        "p95_ms",
    }
)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


@dataclass(frozen=True)
class ExportRequest:
    observer: str
    organization_id: str
    ao_project_id: str
    scope: str
    cluster: str
    environment: str
    api_origin: str
    start: float
    end: float
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS

    def validate(self) -> None:
        for name in ("observer", "organization_id", "scope"):
            _safe_identifier(getattr(self, name), name)
        _safe_project_id(self.ao_project_id)
        if self.observer != self.observer.lower():
            raise ValueError("observer must be a lowercase ingestion identity")
        _safe_dimension(self.cluster, "cluster")
        _safe_dimension(self.environment, "environment")
        origin = urlsplit(self.api_origin)
        if (
            origin.scheme != "https"
            or not origin.hostname
            or origin.username
            or origin.password
            or origin.query
            or origin.fragment
            or origin.path not in ("", "/")
        ):
            raise ValueError(
                "api_origin must be an HTTPS origin without path or credentials"
            )
        if (
            isinstance(self.start, bool)
            or not isinstance(self.start, (int, float))
            or isinstance(self.end, bool)
            or not isinstance(self.end, (int, float))
            or not math.isfinite(self.start)
            or not math.isfinite(self.end)
            or self.start < 0
            or self.end <= self.start
            or self.end - self.start > MAX_WINDOW_SECONDS
        ):
            raise ValueError("window must be an integer interval no longer than 24h")
        if not 1 <= self.timeout_seconds <= 300:
            raise ValueError("timeout must be between 1 and 300 seconds")


def _safe_identifier(value: str, name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,254}", value
    ):
        raise ValueError(f"{name} is not a safe identifier")


class ExportCapExceededError(ValueError):
    """Raised when an AO export exceeds the bounded record or byte cap."""


def _safe_project_id(value: str) -> None:
    if (
        not isinstance(value, str)
        or ".." in value
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value)
    ):
        raise ValueError("ao_project_id is not a safe identifier")


def _safe_dimension(value: str, name: str) -> None:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value
    ):
        raise ValueError(f"{name} must be a safe dimension value")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON keys are unsupported.")
        result[key] = value
    return result


def _redact_record(row: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in row.items():
        if key in FORBIDDEN_PAYLOAD_KEYS or key.lower() in FORBIDDEN_PAYLOAD_KEYS:
            continue
        if key in ALLOWED_METRIC_KEYS or key in {
            "agent_name",
            "service.name",
            "k8s.cluster.name",
            "k8s.namespace.name",
        }:
            if isinstance(value, bool) or value is None:
                out[key] = value
            elif isinstance(value, (int, float)) and math.isfinite(value):
                out[key] = value
            elif isinstance(value, str) and len(value) <= 255:
                out[key] = value
    return out


def records_from_export(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        if "records" in payload:
            rows = payload["records"]
        elif "metrics" in payload:
            rows = payload["metrics"]
        else:
            raise ValueError(
                "Agent Observability export object must contain 'records' or 'metrics'."
            )
    elif isinstance(payload, list):
        rows = payload
    else:
        raise ValueError("Agent Observability export payload is unsupported.")
    if not isinstance(rows, list):
        raise ValueError("Agent Observability export rows must be a list.")
    if len(rows) > MAX_METRIC_RECORDS:
        raise ExportCapExceededError(
            f"export exceeds the metric row cap ({MAX_METRIC_RECORDS})"
        )
    cleaned: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("export row must be an object")
        redacted = _redact_record(row)
        if not redacted:
            raise ValueError("export row contains no allowed metric fields")
        cleaned.append(redacted)
    return cleaned


def render_events(
    request: ExportRequest,
    rows: Iterable[Mapping[str, Any]],
    *,
    captured_at: int,
    capture_id: str,
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for row in rows:
        record_id = hashlib.sha256(
            json.dumps(
                {"capture_id": capture_id, "row": dict(sorted(row.items()))},
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        events.append(
            {
                "schema": SCHEMA,
                "event_type": "agent_metric",
                "capture_id": capture_id,
                "record_id": record_id,
                "captured_at": captured_at,
                "observer_id": request.observer,
                "organization_id": request.organization_id,
                "ao_project_id": request.ao_project_id,
                "scope": request.scope,
                "cluster": request.cluster,
                "environment": request.environment,
                "capture_window_start": int(request.start),
                "capture_window_end": int(request.end),
                **row,
            }
        )
    metric_count = len(events)
    events.append(
        {
            "schema": SCHEMA,
            "event_type": "export_completion",
            "capture_id": capture_id,
            "captured_at": captured_at,
            "observer_id": request.observer,
            "organization_id": request.organization_id,
            "ao_project_id": request.ao_project_id,
            "scope": request.scope,
            "cluster": request.cluster,
            "environment": request.environment,
            "capture_window_start": int(request.start),
            "capture_window_end": int(request.end),
            "expected_record_count": metric_count,
            "signals_with_data": metric_count,
        }
    )
    return events


def render_hec_ndjson(
    request: ExportRequest, events: Iterable[Mapping[str, Any]]
) -> str:
    capture = list(events)
    if not capture or len(capture) > MAX_METRIC_RECORDS + 1:
        raise ValueError("capture has no completion event or exceeds its row cap")
    if capture[-1].get("event_type") != "export_completion":
        raise ValueError("completion event must be the final row")
    capture_id = capture[-1].get("capture_id")
    if not isinstance(capture_id, str) or any(
        event.get("capture_id") != capture_id for event in capture
    ):
        raise ValueError("capture IDs do not agree")
    lines = []
    for event in capture:
        envelope = {
            "time": event["captured_at"],
            "host": request.observer,
            "source": "atlas:agent_obs/export",
            "sourcetype": SOURCETYPE,
            "event": event,
        }
        line = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        if len(line.encode("utf-8")) > MAX_HEC_LINE_BYTES:
            raise ValueError("one HEC event exceeds the app's record-size boundary")
        lines.append(line)
    rendered = "\n".join(lines) + "\n"
    if len(rendered.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise ValueError("completed export exceeds the output byte cap")
    return rendered


def publish_atomic(path: Path, rendered: str) -> None:
    path = path.expanduser()
    if path.is_symlink():
        raise ValueError("refusing to write through a symbolic link")
    path = path.resolve()
    if path.exists():
        raise FileExistsError("refusing to overwrite an existing export file")
    if not path.parent.is_dir():
        raise FileNotFoundError("export directory must already exist")
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".partial",
            delete=False,
        ) as handle:
            temporary_name = handle.name
            os.fchmod(handle.fileno(), 0o600)
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary_name, path)
        os.unlink(temporary_name)
        temporary_name = None
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary_name and os.path.exists(temporary_name):
            os.unlink(temporary_name)


def fetch_export(
    request: ExportRequest,
    token: str,
    *,
    opener_factory: Callable[[], Any] | None = None,
) -> Any:
    url = f"{request.api_origin.rstrip('/')}/v2/projects/{request.ao_project_id}/export_records"
    body = json.dumps(
        {
            "root_type": "trace",
            "redact": True,
            "export_computed_metrics_only": True,
            "export_format": "jsonl",
            "filters": [
                {
                    "type": "date",
                    "column_id": "created_at",
                    "gte": datetime.fromtimestamp(
                        request.start, tz=timezone.utc
                    ).isoformat(),
                    "lte": datetime.fromtimestamp(
                        request.end, tz=timezone.utc
                    ).isoformat(),
                }
            ],
        },
        separators=(",", ":"),
    ).encode()
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    opener = opener_factory() if opener_factory else _default_opener()
    http_request = Request(url, data=body, headers=headers, method="POST")
    try:
        with opener.open(http_request, timeout=request.timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise ValueError(
                    f"Agent Observability export returned HTTP {status}; expected 200."
                )
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as exc:
        raise ValueError("Agent Observability export failed.") from exc
    except URLError as exc:
        raise ValueError("Agent Observability export is unreachable.") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ExportCapExceededError("export response exceeds the byte cap")
    text = raw.decode("utf-8")
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("Agent Observability export returned an empty response.")
    if len(lines) > 1:
        return [json.loads(line, object_pairs_hook=_unique) for line in lines]
    return json.loads(lines[0], object_pairs_hook=_unique)


def _default_opener() -> Any:
    context = ssl.create_default_context()
    return build_opener(
        ProxyHandler({}),
        _NoRedirect(),
        HTTPSHandler(context=context),
    )


def run_export(
    request: ExportRequest,
    output: Path,
    *,
    token: str,
    opener_factory: Callable[[], Any] | None = None,
    captured_at: int | None = None,
    capture_id: str | None = None,
) -> list[dict[str, Any]]:
    request.validate()
    if not token:
        raise ValueError("SPLUNK_AO_API_KEY is required")
    payload = fetch_export(request, token, opener_factory=opener_factory)
    rows = records_from_export(payload)
    stamp = captured_at if captured_at is not None else int(request.end)
    cid = capture_id or str(uuid.uuid4())
    events = render_events(request, rows, captured_at=stamp, capture_id=cid)
    publish_atomic(output, render_hec_ndjson(request, events))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observer", required=True)
    parser.add_argument("--organization-id", required=True)
    parser.add_argument("--ao-project-id", required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--api-origin", required=True)
    parser.add_argument("--start", required=True)
    parser.add_argument("--end", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    args = parser.parse_args(argv)
    token = (
        os.environ.get("SPLUNK_AO_API_KEY")
        or os.environ.get("SPLUNK_AO_O11Y_TOKEN")
        or ""
    )
    start_dt = datetime.fromisoformat(args.start.replace("Z", "+00:00"))
    end_dt = datetime.fromisoformat(args.end.replace("Z", "+00:00"))
    if start_dt.tzinfo is None or end_dt.tzinfo is None:
        raise ValueError(
            "--start and --end must include an explicit timezone (e.g. Z)."
        )
    start = start_dt.timestamp()
    end = end_dt.timestamp()
    request = ExportRequest(
        observer=args.observer,
        organization_id=args.organization_id,
        ao_project_id=args.ao_project_id,
        scope=args.scope,
        cluster=args.cluster,
        environment=args.environment,
        api_origin=args.api_origin,
        start=start,
        end=end,
        timeout_seconds=args.timeout_seconds,
    )
    run_export(request, Path(args.output), token=token)
    return 0


if __name__ == "__main__":
    sys.exit(main())
