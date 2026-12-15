"""Caller-token Splunk searches for authoritative inventory preview."""

from __future__ import annotations

from collections import defaultdict

import json
import re
import time
from urllib.parse import quote, urlencode

from .reconcile import InventoryError

APP = "/servicesNS/nobody/splunk_adm"
INDEX_RE = re.compile(
    r"^index=[a-z][a-z0-9_-]{0,79}(?: OR index=[a-z][a-z0-9_-]{0,79})*$"
)
MAX_ROWS = 10001
MAX_WAIT = 30
MAX_LOOKBACK = 86400


def _literal(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,252}", value
    ):
        raise InventoryError("Inventory grant value is invalid")
    return value


class SplunkInventorySearch:
    def __init__(self, token):
        self.token = token

    def request(self, method, path, *, body=None, query=None):
        import splunk.rest

        if query:
            path += "?" + urlencode(query)
        kwargs = dict(
            sessionKey=self.token,
            method=method,
            rawResult=True,
            raiseAllErrors=False,
        )
        if body is not None:
            kwargs["postargs"] = body
        response, data = splunk.rest.simpleRequest(
            path,
            **kwargs,
        )
        status = int(response.status)
        if status >= 300:
            raise InventoryError("Configured inventory search is inaccessible")
        if not data:
            return {}
        payload = json.loads(data)
        if not isinstance(payload, (dict, list)):
            raise InventoryError("Configured inventory search returned malformed data")
        return payload

    def macro(self, name):
        result = self.request(
            "GET",
            APP + "/configs/conf-macros/" + name,
            query={"output_mode": "json"},
        )
        entries = result.get("entry")
        content = (
            entries[0].get("content")
            if isinstance(entries, list) and len(entries) == 1
            else None
        )
        definition = content.get("definition") if isinstance(content, dict) else None
        if not isinstance(definition, str):
            raise InventoryError("Inventory index grant is unavailable")
        return definition.strip()

    def grants(self):
        result = self.request(
            "GET",
            APP + "/storage/collections/data/adm_inventory_authorities",
            query={"limit": 257, "sort": "_key:1"},
        )
        if not isinstance(result, list) or len(result) > 256:
            raise InventoryError("Inventory authority grant is capped")
        required = {
            "authority",
            "producer",
            "observer_kind",
            "scope",
            "mapping_status",
            "inventory_source",
            "inventory_index",
            "telemetry_source",
            "telemetry_index",
            "telemetry_issuer",
            "telemetry_observer_kind",
        }
        grants = []
        for row in result:
            if not isinstance(row, dict) or not required.issubset(row):
                raise InventoryError("Inventory authority grant is malformed")
            if row["mapping_status"] != "verified":
                continue
            grant = {key: _literal(row[key]) for key in required - {"mapping_status"}}
            for field in ("telemetry_index", "inventory_index"):
                if not re.fullmatch(r"[a-z][a-z0-9_-]{0,79}", grant[field]):
                    raise InventoryError("Grant requires a literal index")
            if grant["telemetry_observer_kind"] != grant["observer_kind"]:
                raise InventoryError("Telemetry must attest the granted observer kind")
            grants.append(grant)
        if not grants:
            raise InventoryError("No verified inventory authority grant is configured")
        return grants

    def _search(self, query, *, earliest, latest):
        created = self.request(
            "POST",
            APP + "/search/jobs",
            body={
                "search": query,
                "exec_mode": "normal",
                "output_mode": "json",
                "max_count": MAX_ROWS,
                "max_time": MAX_WAIT,
                "auto_cancel": MAX_WAIT,
                "earliest_time": str(earliest),
                "latest_time": str(latest),
            },
        )
        sid = created.get("sid") if isinstance(created, dict) else None
        if not isinstance(sid, str) or not sid:
            raise InventoryError("Inventory search did not return a job")
        sid = quote(sid, safe="")
        deadline = time.monotonic() + MAX_WAIT
        while time.monotonic() < deadline:
            state = self.request(
                "GET", "/services/search/jobs/" + sid, query={"output_mode": "json"}
            )
            entries = state.get("entry")
            content = (
                entries[0].get("content", {})
                if isinstance(entries, list) and entries
                else {}
            )
            messages = content.get("messages", [])
            if self._has_error_messages(messages):
                raise InventoryError("Configured inventory search reported an error")
            if content.get("dispatchState") == "DONE":
                result = self.request(
                    "GET",
                    "/services/search/jobs/" + sid + "/results",
                    query={"output_mode": "json", "count": MAX_ROWS},
                )
                rows = result.get("results")
                if not isinstance(rows, list):
                    raise InventoryError("Inventory search returned malformed rows")
                result_messages = result.get("messages", [])
                if self._has_error_messages(result_messages):
                    raise InventoryError(
                        "Configured inventory result reported an error"
                    )
                truncated = len(rows) >= MAX_ROWS or any(
                    str(content.get(key, "0")).lower() in {"1", "true"}
                    for key in (
                        "resultIsTruncated",
                        "isFinalized",
                        "isFailed",
                        "isZombie",
                    )
                )
                return rows, truncated
            if content.get("dispatchState") == "FAILED":
                raise InventoryError("Configured inventory search failed")
            time.sleep(0.1)
        try:
            self.request(
                "POST",
                "/services/search/jobs/" + sid + "/control",
                body={"action": "cancel"},
            )
        except InventoryError:
            pass
        raise InventoryError("Configured inventory search timed out")

    @staticmethod
    def _has_error_messages(messages):
        if not messages:
            return False
        if isinstance(messages, str):
            return True
        if not isinstance(messages, list):
            return True
        return any(
            not isinstance(message, dict)
            or str(message.get("type", "")).upper() not in {"INFO", "DEBUG"}
            for message in messages
        )

    @staticmethod
    def _index_selector(value, *, bare=False):
        if bare and re.fullmatch(r"[a-z][a-z0-9_-]{0,79}", value):
            value = "index=" + value
        if not INDEX_RE.fullmatch(value):
            raise InventoryError("Configured index is not a literal index selector")
        return value

    def preview_inputs(self, *, scope=None, now=None, grants=None):
        index = self.macro("adm_index_observer_inventory")
        self._index_selector(index)
        qualified = self.macro("adm_observer_inventory_schema_qualified")
        if qualified != "1":
            raise InventoryError("Inventory schema is not qualified")
        grants = self.grants() if grants is None else grants
        if scope is not None:
            scope = _literal(scope)
            if not any(grant["scope"] == scope for grant in grants):
                raise InventoryError(
                    "No verified inventory authority grant matches the scope"
                )
        # Keep every verified grant in the query even for a scoped preview. A
        # second authority in another scope must remain visible to the
        # reconciler so an observer collision cannot be hidden by the UI scope.
        configured_indexes = set(
            index.split("=", 1)[1] for index in index.split(" OR ")
        )
        if any(grant["inventory_index"] not in configured_indexes for grant in grants):
            raise InventoryError("Inventory grant exceeds approved indexes")
        inventory_predicate = " OR ".join(
            f'(index={grant["inventory_index"]} source="{grant["inventory_source"]}" authority="{grant["authority"]}" producer="{grant["producer"]}" observer_kind="{grant["observer_kind"]}" scope="{grant["scope"]}")'
            for grant in grants
            if grant["inventory_index"] in configured_indexes
        )
        if not inventory_predicate:
            raise InventoryError("No inventory grant has an allowed configured index")
        now = time.time() if now is None else float(now)
        earliest = max(0, now - MAX_LOOKBACK)
        latest = now + 60
        inventory_query = f"search ({inventory_predicate}) sourcetype=adm:observer_inventory schema_version=1 | head {MAX_ROWS} | fields index source schema_version authority producer assignment_id revision observer_kind observer scope valid_from valid_to evidence_at snapshot_id snapshot_at snapshot_complete removed | fields - _*"
        rows, capped = self._search(inventory_query, earliest=earliest, latest=latest)
        allowed_rows = {
            (
                grant["inventory_index"],
                grant["inventory_source"],
                grant["authority"],
                grant["producer"],
                grant["observer_kind"],
                grant["scope"],
            )
            for grant in grants
        }
        for row in rows:
            if (
                not isinstance(row, dict)
                or (
                    row.get("index"),
                    row.get("source"),
                    row.get("authority"),
                    str(row.get("producer", "")),
                    str(row.get("observer_kind", "")),
                    str(row.get("scope", "")),
                )
                not in allowed_rows
            ):
                raise InventoryError(
                    "Inventory search returned an untrusted authority or scope"
                )
        rows = [
            {key: value for key, value in row.items() if key not in {"index", "source"}}
            for row in rows
        ]
        telemetry_predicate = " OR ".join(
            f'(index={grant["telemetry_index"]} source="{grant["telemetry_source"]}" issuer="{grant["telemetry_issuer"]}" scope="{grant["scope"]}" observer_kind="{grant["telemetry_observer_kind"]}")'
            for grant in grants
        )
        telemetry_query = (
            f"search ({telemetry_predicate}) | stats max(observed_at) AS observed_at "
            f"by index source issuer scope observer_kind observer | head {MAX_ROWS}"
        )
        telemetry_rows, telemetry_capped = self._search(
            telemetry_query, earliest=earliest, latest=latest
        )
        telemetry = []
        subjects = defaultdict(set)
        for grant in grants:
            key = tuple(
                grant[key]
                for key in (
                    "telemetry_index",
                    "telemetry_source",
                    "telemetry_issuer",
                    "scope",
                    "telemetry_observer_kind",
                )
            )
            subjects[key].add(grant["authority"])
        for row in telemetry_rows:
            if not isinstance(row, dict):
                raise InventoryError("Malformed telemetry evidence")
            key = tuple(
                row.get(field)
                for field in ("index", "source", "issuer", "scope", "observer_kind")
            )
            if key not in subjects or len(subjects[key]) != 1:
                raise InventoryError("Ambiguous or untrusted telemetry source")
            telemetry.append(
                (
                    next(iter(subjects[key])),
                    row["scope"],
                    row["observer_kind"],
                    _literal(row.get("observer")),
                    float(row["observed_at"]),
                )
            )
        return rows, telemetry, capped or telemetry_capped, now
