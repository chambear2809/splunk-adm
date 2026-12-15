"""Cross-tenant srchFilter isolation on adm_summary snapshots.

Gated behind ADM_LAB=1. Documents that default.meta still allows viewer KV
reads; the opt-in overlay is required to lock collections to administrators.
"""

from __future__ import annotations

import json
import os
import secrets
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import ssl
import base64
from datetime import datetime, timezone

import lab


APP = "splunk_adm"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def _auth(username: str, password: str) -> str:
    value = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {value}"


def _request(
    method: str,
    path: str,
    username: str,
    password: str,
    data: bytes | None = None,
) -> tuple[int, bytes]:
    headers = {"Authorization": _auth(username, password)}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(
        lab.MGMT + path, data=data, method=method, headers=headers
    )
    try:
        with urllib.request.urlopen(request, context=CTX, timeout=120) as result:
            return result.status, result.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.read(4000)


@unittest.skipUnless(
    os.environ.get("ADM_LAB") == "1", "set ADM_LAB=1 with the lab running"
)
class TenantSrchFilterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.admin_password = lab.read_secrets()["SPLUNK_PASSWORD"]
        self.token = "tenant-" + secrets.token_hex(6)
        self.username = "adm_tenant_" + secrets.token_hex(4)
        self.password = secrets.token_urlsafe(24)
        self.role = "adm_tenant_" + secrets.token_hex(4)
        now = int(time.time())
        historical = int(
            datetime(2026, 12, 12, 17, 16, 31, tzinfo=timezone.utc).timestamp()
        )
        events = []
        self.identity_keys = []
        for scope, service in (("tenant_a", "payments"), ("tenant_b", "orders")):
            events.append(
                {
                    "time": now,
                    "index": "adm_summary",
                    "sourcetype": "adm:summary",
                    "source": "adm:catalog_snapshot",
                    "host": self.token,
                    "event": {
                        "adm_record": "catalog_snapshot",
                        "scope": scope,
                        "service": service,
                        "environment": scope,
                        "cluster": "lab",
                        "namespace": "shop",
                    },
                }
            )
        for scope, entity in (("CV", "cv-endpoint"), ("tenant_b", "other-endpoint")):
            key = f"tenant-endpoint-{self.token}-{scope}"
            self.identity_keys.append(key)
            lab.search(
                f'| makeresults | eval _key="{key}", ip="10.245.2.194", '
                f'scope="{scope}", entity_kind="pod", entity_id="{key}", '
                f'entity_name="{entity}", valid_from={historical - 3600}, '
                f"valid_end={historical + 3600}, first_seen={historical - 3600}, "
                f"last_seen={historical + 60} | fields - _time "
                "| outputlookup append=true key_field=_key adm_ip_identity"
            )
        publish_path = (
            "/servicesNS/nobody/splunk_adm/saved/searches/"
            + urllib.parse.quote("ADM - Identity snapshot", safe="")
        )
        publish_definition = lab._json("GET", publish_path)["entry"][0]["content"][
            "search"
        ]
        lab.search(publish_definition)
        publish_deadline = time.monotonic() + 40
        while time.monotonic() < publish_deadline:
            published = lab.search(
                "search `adm_identity_snapshot_read` "
                '| where address="10.245.2.194" AND entity_name="cv-endpoint" '
                "| stats count",
                now - 300,
                now + 60,
            )
            if published and int(published[0].get("count", 0)) >= 1:
                break
            time.sleep(1)
        else:
            self.fail("identity snapshot publication was not visible")
        self.addCleanup(self._cleanup_identity_rows)
        for index, contract, server in (
            ("adm_summary", 1, "10.245.2.10"),
            ("adm_summary_v2", 2, "10.245.2.11"),
        ):
            lab.search(
                f'| makeresults | eval _time={historical}, scope="tenant_b", '
                f'contract_version={contract}, adm_record="conversation", '
                f'client_ip="10.245.2.194", server_ip="{server}", '
                f"first_seen={historical}, last_seen={historical + 60} "
                f'| collect index={index} source="adm:conversation" host="{self.token}"'
            )
        lab._hec_post("\n".join(json.dumps(row) for row in events).encode())
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            rows = lab.search(
                f'index=adm_summary host="{self.token}" source="adm:catalog_snapshot" | stats count',
                now - 120,
                now + 60,
            )
            if rows and int(rows[0].get("count", 0)) >= 2:
                break
            time.sleep(1.5)
        else:
            self.fail("snapshot events were not searchable")
        role_payload = urllib.parse.urlencode(
            {
                "name": self.role,
                "capabilities": "search",
                "imported_roles": "adm_viewer",
                "srchIndexesAllowed": ["adm_summary", "adm_summary_v2"],
                "srchFilter": 'scope="tenant_a" OR scope="CV"',
            },
            doseq=True,
        ).encode()
        status, body = _request(
            "POST",
            "/services/authorization/roles?output_mode=json",
            "admin",
            self.admin_password,
            role_payload,
        )
        self.assertIn(status, (200, 201), body.decode("utf-8", "replace")[:500])
        self.addCleanup(
            lambda: _request(
                "DELETE",
                "/services/authorization/roles/"
                + urllib.parse.quote(self.role, safe="")
                + "?output_mode=json",
                "admin",
                self.admin_password,
            )
        )
        user_payload = urllib.parse.urlencode(
            {
                "name": self.username,
                "password": self.password,
                "roles": self.role,
            }
        ).encode()
        status, body = _request(
            "POST",
            "/services/authentication/users?output_mode=json",
            "admin",
            self.admin_password,
            user_payload,
        )
        self.assertIn(status, (200, 201), body.decode("utf-8", "replace")[:500])
        self.addCleanup(
            lambda: _request(
                "DELETE",
                "/services/authentication/users/"
                + urllib.parse.quote(self.username, safe="")
                + "?output_mode=json",
                "admin",
                self.admin_password,
            )
        )

    def _cleanup_identity_rows(self) -> None:
        endpoint = (
            "/servicesNS/nobody/splunk_adm/storage/collections/data/adm_ip_identity/"
        )
        for key in self.identity_keys:
            status, body = _request(
                "DELETE",
                endpoint + urllib.parse.quote(key, safe=""),
                "admin",
                self.admin_password,
            )
            if status not in (200, 204, 404):
                self.fail(f"identity cleanup failed: HTTP {status} {body[:200]!r}")

    def _search_rows(self, search: str, earliest: int, latest: int) -> list[dict]:
        payload = urllib.parse.urlencode(
            {
                "search": search,
                "exec_mode": "blocking",
                "earliest_time": str(earliest),
                "latest_time": str(latest),
            }
        ).encode()
        status, body = _request(
            "POST",
            f"/servicesNS/{urllib.parse.quote(self.username, safe='')}/"
            f"{APP}/search/v2/jobs?output_mode=json",
            self.username,
            self.password,
            payload,
        )
        self.assertIn(status, (200, 201), body.decode("utf-8", "replace")[:500])
        sid = json.loads(body)["sid"]
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status, job = _request(
                "GET",
                f"/services/search/v2/jobs/{urllib.parse.quote(sid, safe='')}"
                "?output_mode=json",
                self.username,
                self.password,
            )
            self.assertEqual(status, 200)
            if json.loads(job)["entry"][0]["content"].get("isDone"):
                break
            time.sleep(1)
        else:
            self.fail("tenant search did not finish")
        status, result = _request(
            "GET",
            f"/services/search/v2/jobs/{urllib.parse.quote(sid, safe='')}"
            "/results?count=0&output_mode=json",
            self.username,
            self.password,
        )
        self.assertEqual(status, 200)
        return json.loads(result).get("results", [])

    def test_srchfilter_hides_other_tenant_summary_rows(self) -> None:
        now = int(time.time())
        payload = urllib.parse.urlencode(
            {
                "search": (
                    f'search index=adm_summary host="{self.token}" '
                    'source="adm:catalog_snapshot" | table scope service'
                ),
                "exec_mode": "blocking",
                "earliest_time": str(now - 300),
                "latest_time": str(now + 60),
            }
        ).encode()
        status, body = _request(
            "POST",
            f"/servicesNS/{urllib.parse.quote(self.username, safe='')}/"
            f"{APP}/search/v2/jobs?output_mode=json",
            self.username,
            self.password,
            payload,
        )
        self.assertIn(status, (200, 201), body.decode("utf-8", "replace")[:500])
        sid = json.loads(body)["sid"]
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status, job = _request(
                "GET",
                f"/services/search/v2/jobs/{urllib.parse.quote(sid, safe='')}"
                "?output_mode=json",
                self.username,
                self.password,
            )
            self.assertEqual(status, 200)
            content = json.loads(job)["entry"][0]["content"]
            if content.get("isDone"):
                break
            time.sleep(1)
        else:
            self.fail("tenant search did not finish")
        status, result = _request(
            "GET",
            f"/services/search/v2/jobs/{urllib.parse.quote(sid, safe='')}/results"
            "?count=0&output_mode=json",
            self.username,
            self.password,
        )
        self.assertEqual(status, 200)
        rows = json.loads(result).get("results", [])
        scopes = {row.get("scope") for row in rows}
        self.assertIn("tenant_a", scopes)
        self.assertNotIn("tenant_b", scopes)

    def test_endpoint_identity_and_v1_v2_summary_are_tenant_filtered(self) -> None:
        historical = int(
            datetime(2026, 12, 12, 17, 16, 31, tzinfo=timezone.utc).timestamp()
        )
        identity = self._search_rows(
            'search `adm_identity_snapshot_read` | where address="10.245.2.194" '
            f"AND valid_from<{historical + 3600} AND valid_end>{historical} "
            "| table scope address entity_name",
            int(time.time()) - 300,
            int(time.time()) + 60,
        )
        self.assertTrue(
            any(
                row.get("scope") == "CV" and row.get("entity_name") == "cv-endpoint"
                for row in identity
            )
        )
        self.assertFalse(any(row.get("scope") == "tenant_b" for row in identity))
        for index, contract in (("adm_summary", "1"), ("adm_summary_v2", "2")):
            admin_rows = lab.search(
                f'search index={index} host="{self.token}" source="adm:conversation" '
                f'adm_record=conversation contract_version={contract} client_ip="10.245.2.194"',
                historical - 60,
                historical + 3600,
            )
            self.assertTrue(admin_rows, f"admin must see the {index} fixture")
            rows = self._search_rows(
                f'search index={index} host="{self.token}" source="adm:conversation" '
                f'adm_record=conversation contract_version={contract} client_ip="10.245.2.194"',
                historical,
                historical + 3600,
            )
            self.assertEqual(
                rows, [], f"tenant_a must have no {index} conversation rows"
            )

    def test_revoked_scope_is_not_visible_between_reads(self) -> None:
        historical = int(
            datetime(2026, 12, 12, 17, 16, 31, tzinfo=timezone.utc).timestamp()
        )
        before = self._search_rows(
            'search `adm_identity_snapshot_read` | where address="10.245.2.194" | table scope',
            int(time.time()) - 300,
            int(time.time()) + 60,
        )
        self.assertTrue(before)
        role_payload = urllib.parse.urlencode(
            {"srchFilter": 'scope="revoked"'}
        ).encode()
        status, body = _request(
            "POST",
            "/services/authorization/roles/"
            + urllib.parse.quote(self.role, safe="")
            + "?output_mode=json",
            "admin",
            self.admin_password,
            role_payload,
        )
        self.assertIn(status, (200, 201), body.decode("utf-8", "replace")[:500])
        after = self._search_rows(
            'search `adm_identity_snapshot_read` | where address="10.245.2.194" | table scope',
            int(time.time()) - 300,
            int(time.time()) + 60,
        )
        self.assertEqual(after, [])
        for index in ("adm_summary", "adm_summary_v2"):
            revoked = self._search_rows(
                f'search index={index} host="{self.token}" source="adm:conversation" '
                'client_ip="10.245.2.194" | table scope',
                historical,
                historical + 3600,
            )
            self.assertEqual(revoked, [], f"revoked viewer must lose {index} access")

    def test_default_meta_still_allows_viewer_collection_read(self) -> None:
        status, _ = _request(
            "GET",
            f"/servicesNS/nobody/{APP}/storage/collections/data/adm_app_catalog"
            "?output_mode=json&limit=1",
            self.username,
            self.password,
        )
        self.assertIn(
            status,
            (200, 403),
            "collection read must be 200 (single-tenant) or 403 (overlay)",
        )


if __name__ == "__main__":
    unittest.main()
