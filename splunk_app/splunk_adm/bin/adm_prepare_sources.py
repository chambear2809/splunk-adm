#!/usr/bin/env python3
"""Opt-in native alert action for bounded first-use source preparation."""

from __future__ import annotations

import configparser
import json
from pathlib import Path
import re
import sys
import time
from urllib.parse import quote, urlencode
from functools import cached_property

BIN = Path(__file__).resolve().parent
sys.path.insert(0, str(BIN))
from adm_preparation_lib.bootstrap import (  # noqa: E402
    PreparationError,
    parse_preparation_config,
    validate_grant,
)
from adm_settings_lib.rest import SplunkStore, content  # noqa: E402
from adm_kv_lib.ledger import digest  # noqa: E402
from adm_kv_lib.store import SplunkCollectionStore  # noqa: E402
from adm_log_lib import log_outcome  # noqa: E402

HANDLER = "adm_prepare_sources"
MAX_INPUT_BYTES = 128 * 1024
APP = "/servicesNS/nobody/splunk_adm"
# Each read-only preflight uses the same normalized source as its writer.
PROBES = {
    "ADM - Identity builder": "| `adm_identity_observations` | where isnotnull(ip) AND isnotnull(entity_id)",
    "ADM - Identity snapshot": "| inputlookup strict=true adm_ip_identity | where isnotnull(ip) AND isnotnull(scope) AND isnotnull(valid_from)",
    "ADM - Service binding": "search `adm_index_traces` `adm_traces_sourcetype` | where isnotnull('service.name') AND isnotnull('k8s.pod.uid')",
    "ADM - Interface inventory": 'search `adm_index_dcn` sourcetype="cisco:dc:nexus9k" component="nxneighbor" | where isnotnull(\'Row_info.ifindex\')',
    "ADM - Network client history builder": "| `adm_network_client_history_observations` | where isnotnull(event_fingerprint)",
    "ADM - Conversation rollup": '| `adm_flows` | where adm_kind="conv" AND isnotnull(adm_src_ip) AND isnotnull(adm_dest_ip)',
    "ADM - Conversation rollup v2": '| `adm_flows_v2` | where adm_kind="conv" AND isnotnull(adm_src_ip) AND isnotnull(adm_dest_ip)',
    "ADM - Traffic observation rollup v2": "search `adm_flows_netflow_v2` | where isnotnull(adm_src_ip) AND isnotnull(adm_dest_ip)",
}
MACRO = re.compile(r"`(adm_[A-Za-z0-9_]+)")


def packaged_config(name):
    parser = configparser.RawConfigParser(strict=False)
    parser.read_string((BIN.parent / "default" / name).read_text().replace("\\\n", ""))
    return parser


def normalized(value):
    return " ".join(value.split())


class SplunkPreparationClient:
    def __init__(self, token):
        self.token = token

    def request(self, method, path, body=None, query=None, *, json_body=False):
        import splunk.rest

        if query:
            path += "?" + urlencode(query)
        kwargs = {
            "sessionKey": self.token,
            "method": method,
            "rawResult": True,
            "raiseAllErrors": False,
        }
        if body is not None:
            kwargs["jsonargs" if json_body else "postargs"] = (
                json.dumps(body) if json_body else body
            )
        response, data = splunk.rest.simpleRequest(path, **kwargs)
        if int(response.status) >= 300:
            raise PreparationError("Splunk preparation request failed")
        return json.loads(data) if data else {}

    def saved_searches(self, names):
        rows = []
        for name in names:
            result = self.request(
                "GET",
                APP + "/saved/searches/" + quote(name, safe=""),
                query={"output_mode": "json"},
            )
            entries = result.get("entry") if isinstance(result, dict) else None
            content = (
                entries[0].get("content")
                if isinstance(entries, list) and len(entries) == 1
                else None
            )
            if not isinstance(content, dict):
                raise PreparationError("Builder definition is unavailable")
            rows.append(
                {
                    "name": name,
                    "disabled": content.get("disabled"),
                    "search": content.get("search", ""),
                    "actions": content.get("actions", ""),
                    "scheduled": content.get(
                        "is_scheduled", content.get("enableSched")
                    ),
                }
            )
        return rows

    @cached_property
    def definitions(self):
        result = self.request(
            "GET",
            APP + "/configs/conf-macros",
            query={"output_mode": "json", "count": 2001},
        )
        entries = result.get("entry", [])
        if len(entries) > 2000 or int(result.get("paging", {}).get("total", -1)) != len(
            entries
        ):
            raise PreparationError("Incomplete macro definitions")
        return {entry["name"]: entry["content"].get("definition") for entry in entries}

    def validate_builder_selectors(self, rows, grant):
        packaged = packaged_config("macros.conf")
        searches = packaged_config("savedsearches.conf")
        for row in rows:
            name = row["name"]
            query = row["search"]
            if (
                name not in PROBES
                or normalized(query) != normalized(searches[name]["search"])
                or row.get("actions")
            ):
                raise PreparationError("Builder differs from the reviewed saved search")
            if name in {
                "ADM - Conversation rollup",
                "ADM - Conversation rollup v2",
                "ADM - Traffic observation rollup v2",
            }:
                expected = "2" if name.endswith(" v2") else "1"
                if self.definitions.get("adm_data_contract_version") != expected:
                    raise PreparationError("Builder differs from the active contract")
            seen = set()
            pending = list(MACRO.findall(query + " " + PROBES[name]))
            while pending:
                base = pending.pop()
                if base in seen:
                    continue
                seen.add(base)
                names = [key for key in packaged if key.split("(")[0] == base]
                if not names:
                    raise PreparationError("Unrecognized builder macro")
                for key in names:
                    effective = self.definitions.get(key)
                    if not isinstance(effective, str):
                        raise PreparationError("Builder macro is unavailable")
                    if key.startswith("adm_index_"):
                        selectors = effective.split(" OR ")
                        if any(
                            item not in {"index=" + idx for idx in grant.input_indexes}
                            for item in selectors
                        ):
                            raise PreparationError(
                                "Builder reads beyond the granted indexes"
                            )
                    elif key in {"adm_summary_index_name", "adm_summary_index_v2_name"}:
                        if effective != grant.output_index:
                            raise PreparationError(
                                "Builder writes beyond the output grant"
                            )
                    else:
                        if normalized(effective) != normalized(
                            packaged[key]["definition"]
                        ):
                            raise PreparationError(
                                "Builder contains an unqualified macro override"
                            )
                        pending.extend(MACRO.findall(effective))

    def probe(self, name, seconds):
        query = PROBES[name] + " | head 1 | stats count AS matches"
        job = self.request(
            "POST",
            APP + "/search/jobs",
            {
                "search": query,
                "exec_mode": "blocking",
                "output_mode": "json",
                "max_time": seconds,
                "max_count": 2,
                "earliest_time": "-24h",
                "latest_time": "now",
            },
        )
        sid = quote(job["sid"], safe="")
        path = "/services/search/jobs/" + sid
        try:
            state = content(self.request("GET", path, query={"output_mode": "json"}))
            if state.get("dispatchState") != "DONE" or any(
                str(state.get(k, "0")).lower() in {"1", "true"}
                for k in ("isFinalized", "isFailed", "isZombie", "isTruncated")
            ):
                raise PreparationError("Source probe did not complete")
            result = self.request(
                "GET", path + "/results", query={"output_mode": "json", "count": 2}
            )
            for messages in (state.get("messages", []), result.get("messages", [])):
                if any(
                    not isinstance(m, dict) or m.get("type") not in {"INFO", "DEBUG"}
                    for m in messages
                ):
                    raise PreparationError("Incomplete source probe")
            rows = result.get("results", [])
            if len(rows) != 1 or str(rows[0].get("matches")) not in {"0", "1"}:
                raise PreparationError("Source probe has no verifiable result")
            return str(rows[0]["matches"]) == "1"
        finally:
            self.request("DELETE", path)

    def enable(self, name):
        self.request(
            "POST", APP + "/saved/searches/" + quote(name, safe=""), {"disabled": "0"}
        )
        rows = self.saved_searches([name])
        if str(rows[0]["disabled"]).lower() not in {"0", "false"}:
            raise PreparationError("Builder enable was not confirmed")


def installation_grant(settings):
    row = content(
        settings.request(
            "GET",
            APP + "/configs/conf-adm_settings/preparation",
            query={"output_mode": "json"},
        )
    )
    parsed = parse_preparation_config(row)
    if not parsed["enabled"]:
        raise PreparationError("Preparation is disabled")
    return validate_grant(
        {
            "input_indexes": parsed["indexes"],
            "output_index": parsed["output_index"],
            "builders": parsed["jobs"],
            "budget": parsed["max_jobs"],
            "qualified": True,
        }
    ), parsed["server_seconds"]


def activate(token):
    settings = SplunkStore(token)
    namespace = settings.persistence()
    grant, seconds = installation_grant(settings)
    client = SplunkPreparationClient(token)
    store = SplunkCollectionStore(token, "adm_preparation_claims")
    jobs = client.saved_searches(grant.builders)
    client.validate_builder_selectors(jobs, grant)
    planned = []
    for job in jobs:
        name = job["name"]
        key = digest(name)
        if store.get(digest([key, "done"])):
            continue
        pending = store.get(key)
        if str(job["disabled"]).lower() in {"0", "false"}:
            if pending:
                store.insert({"_key": digest([key, "done"]), "job": name})
            continue
        if str(job["scheduled"]).lower() not in {"1", "true"}:
            continue
        if not client.probe(name, seconds):
            continue
        if (
            installation_grant(settings) != (grant, seconds)
            or settings.persistence() != namespace
        ):
            raise PreparationError("Installation grant changed")
        fresh = SplunkPreparationClient(token)
        current = fresh.saved_searches([name])
        fresh.validate_builder_selectors(current, grant)
        if not pending:
            store.insert(
                {
                    "_key": key,
                    "job": name,
                    "input_indexes": ",".join(grant.input_indexes),
                    "output_index": grant.output_index,
                }
            )
        if not store.get(digest([key, "done"])):
            fresh.enable(name)
            store.insert({"_key": digest([key, "done"]), "job": name})
        planned.append(name)
    return planned


def main(*, stdin=None, stdout=None):
    started = time.monotonic()
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        raw = stdin.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise PreparationError("Oversized payload")
        payload = json.loads(raw)
        token = payload.get("session_key")
        if (
            payload.get("app") != "splunk_adm"
            or payload.get("search_name") != "ADM - Source preparation bootstrap"
            or not isinstance(token, str)
            or not token
        ):
            raise PreparationError("Invalid scheduled action context")
        jobs = activate(token)
        stdout.write(json.dumps({"status": "prepared", "jobs": jobs}) + "\n")
        log_outcome(HANDLER, started=started, code="prepared", exit_code=0)
        return 0
    except Exception as exc:
        stdout.write(
            json.dumps({"status": "refused", "error_type": type(exc).__name__}) + "\n"
        )
        log_outcome(HANDLER, started=started, code="refused", error=exc, exit_code=1)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
