import base64
import json
import tempfile
import unittest
from pathlib import Path

from tools import rotate_atlas_cv_token as rotation

NOW = 1_000_000
OLD_ID = "1" * 64
NEW_ID = "2" * 64
ORPHAN_ID = "3" * 64
AUDIENCE = rotation.AUDIENCE_PREFIX + "rotation-" + OLD_ID[:24]


def jwt(token_id, audience, expires):
    claims = {
        "sub": rotation.IDENTITY,
        "aud": audience,
        "exp": expires,
        "jti": token_id,
    }
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return "eyJhbGciOiJIUzI1NiJ9." + payload + ".signature"


class TokenAPI:
    def __init__(self, test, token):
        self.test = test
        self.token = token

    def request(self, path, *, parameters=None, form=None):
        self.test.requests.append((self.token, path, parameters, form))
        if path == rotation.CONTEXT:
            if self.token in self.test.disabled:
                raise rotation.RenewalRefused("Splunk API returned HTTP 401.")
            info = {
                "username": rotation.IDENTITY,
                "roles": [rotation.IDENTITY],
                "capabilities": ["search", "edit_tokens_own"],
            }
            return {"entry": [{"content": info}]}
        if path == rotation.TOKENS and form is None:
            rows = [
                {
                    "name": ORPHAN_ID,
                    "content": {"claims": {"sub": rotation.IDENTITY, "aud": AUDIENCE}},
                }
            ]
            return {"entry": rows, "paging": {"total": len(rows)}}
        if path == rotation.TOKENS:
            if form["audience"] != AUDIENCE:
                raise AssertionError("Unexpected mint audience")
            return {"entry": [{"content": {"id": NEW_ID, "token": self.test.new}}]}
        if path == rotation.TOKENS + "/" + rotation.IDENTITY:
            if form["id"] == OLD_ID:
                assert self.test.active.read_text() == self.test.new
                if self.test.fail_retire:
                    raise rotation.RenewalRefused("Simulated revocation failure.")
                self.test.disabled.add(self.test.old)
            return {}
        raise AssertionError("Unexpected API endpoint")


class RotationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.active = Path(temp.name) / "active.cred"
        self.old = jwt(OLD_ID, rotation.AUDIENCE_PREFIX + "initial", NOW + 20 * 86400)
        self.new = jwt(NEW_ID, AUDIENCE, NOW + 90 * 86400)
        self.active.write_text(self.old)
        self.disabled = set()
        self.requests = []
        self.fail_retire = False
        self.probed = []

    def rotate(self, preflight=None, now=NOW):
        rotation.rotate(
            self.active,
            now=now,
            api_factory=lambda token: TokenAPI(self, token),
            reader=Path.read_text,
            writer=lambda token, path: path.write_text(token),
            preflight=preflight
            or (lambda api, **kwargs: self.probed.append(api.token)),
        )

    def test_not_due_checks_role_without_minting(self):
        self.active.write_text(
            jwt(OLD_ID, rotation.AUDIENCE_PREFIX + "initial", NOW + 30 * 86400)
        )
        self.rotate()
        self.assertEqual([request[1] for request in self.requests], [rotation.CONTEXT])

    def test_swap_after_probe_and_retire_after_swap(self):
        self.rotate()
        self.assertEqual(self.active.read_text(), self.new)
        self.assertEqual(self.probed, [self.new])
        self.assertIn(self.old, self.disabled)
        self.assertEqual(
            [p.name for p in self.active.parent.glob("*.previous.cred")], []
        )
        own_mutations = [
            form["id"]
            for _, path, _, form in self.requests
            if path.endswith("/" + rotation.IDENTITY)
        ]
        self.assertEqual(own_mutations, [ORPHAN_ID, OLD_ID])

    def test_preflight_failure_leaves_current_and_reuses_staged_token(self):
        def fail(*args, **kwargs):
            raise rotation.RenewalRefused("Simulated Atlas read failure.")

        with self.assertRaises(rotation.RenewalRefused):
            self.rotate(fail)
        self.assertEqual(self.active.read_text(), self.old)
        self.assertFalse(self.disabled)
        self.rotate()
        self.assertEqual(
            sum(
                path == rotation.TOKENS and form is not None
                for _, path, _, form in self.requests
            ),
            1,
        )
        self.assertIn(self.old, self.disabled)

    def test_resumes_revoke_after_swap_without_minting_again(self):
        self.fail_retire = True
        with self.assertRaises(rotation.RenewalRefused):
            self.rotate()
        self.assertEqual(self.active.read_text(), self.new)
        self.assertFalse(self.disabled)
        self.fail_retire = False
        self.rotate()
        self.assertEqual(
            sum(
                path == rotation.TOKENS and form is not None
                for _, path, _, form in self.requests
            ),
            1,
        )
        self.assertIn(self.old, self.disabled)

    def test_can_recover_with_staged_successor_after_old_token_expires(self):
        def fail(*args, **kwargs):
            raise rotation.RenewalRefused("Simulated Atlas read failure.")

        with self.assertRaises(rotation.RenewalRefused):
            self.rotate(fail)
        self.disabled.add(self.old)
        self.rotate(now=NOW + 21 * 86400)
        self.assertEqual(self.active.read_text(), self.new)
