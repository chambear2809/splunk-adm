"""Exercise actual identity snapshot publication, replacement and removal."""

import os
import secrets
import time
import unittest
from urllib.parse import quote

import lab


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk")
class IdentitySnapshotPublicationTest(unittest.TestCase):
    def test_address_reuse_and_reassignment(self):
        token = secrets.token_hex(6)
        scope = "snapshot_" + token
        address = "192.0.2.194"
        keys = [token + str(i) for i in range(2)]
        endpoint = (
            "/servicesNS/nobody/splunk_adm/storage/collections/data/adm_ip_identity"
        )

        def write(key, start, end, network):
            lab.search(
                f'| makeresults | eval _key="{key}", ip="{address}", '
                f'scope="{network}", entity_kind="pod", entity_id="{key}", '
                f'entity_name="{key}", valid_from={start}, valid_end={end}, '
                f"first_seen={start}, last_seen={end} "
                "| fields - _time | outputlookup append=true key_field=_key adm_ip_identity"
            )

        def publish():
            path = "/servicesNS/nobody/splunk_adm/saved/searches/" + quote(
                "ADM - Identity snapshot", safe=""
            )
            definition = lab._json("GET", path)["entry"][0]["content"]["search"]
            lab.search(definition)

        def check(expected):
            until = time.monotonic() + 40
            while True:
                rows = lab.search(
                    f'`adm_identity_snapshot_read` | where address="{address}" '
                    f'AND (scope="{scope}" OR scope="{scope}_new") '
                    "| table scope identity_key valid_from valid_end",
                    "-15m",
                    "now",
                )
                actual = {
                    (
                        r["scope"],
                        r["identity_key"],
                        int(r["valid_from"]),
                        int(r["valid_end"]),
                    )
                    for r in rows
                }
                if actual == expected or time.monotonic() >= until:
                    self.assertEqual(actual, expected)
                    return
                time.sleep(1)

        remaining = set(keys)
        try:
            write(keys[0], 10, 20, scope)
            write(keys[1], 20, 30, scope)
            publish()
            check({(scope, keys[0], 10, 20), (scope, keys[1], 20, 30)})
            write(keys[0], 10, 18, scope + "_new")
            with lab._mgmt("DELETE", endpoint + "/" + keys[1]):
                pass
            remaining.discard(keys[1])
            publish()
            check({(scope + "_new", keys[0], 10, 18)})
        finally:
            for key in remaining:
                try:
                    with lab._mgmt("DELETE", endpoint + "/" + key):
                        pass
                except lab.LabError as exc:
                    if not str(exc).startswith("HTTP 404 "):
                        raise
