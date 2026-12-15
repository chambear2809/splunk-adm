import importlib.util
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
APP_BIN = ROOT / "splunk_app/splunk_adm/bin"


def load_handler():
    application = types.ModuleType("splunk.persistconn.application")
    application.PersistentServerConnectionApplication = object
    stubs = {
        "splunk": types.ModuleType("splunk"),
        "splunk.persistconn": types.ModuleType("splunk.persistconn"),
        "splunk.persistconn.application": application,
    }
    with patch.dict(sys.modules, stubs):
        spec = importlib.util.spec_from_file_location(
            "inventory_reconciliation_handler",
            APP_BIN / "adm_inventory_reconciliation.py",
        )
        module = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(module)
    return module


class FakeSearch:
    def __init__(self, _token, capabilities=()):
        self.capabilities = capabilities

    def request(self, *_args, **_kwargs):
        return {"capabilities": list(self.capabilities)}


class FakeLedger:
    def __init__(self, *_args, **_kwargs):
        pass

    def read(self):
        return {"payload": {"state": {}}}


class InventoryHandlerTests(unittest.TestCase):
    def setUp(self):
        self.module = load_handler()
        self.handler = self.module.InventoryReconciliationHandler(None, None)
        self.state = {
            "grant_revision": "grant",
            "decisions": [{"assignment": {"scope": "CV"}, "action": "verify"}],
            "exceptions": [],
        }

    def _patch_runtime(self, capabilities=()):
        search = FakeSearch("token", capabilities)
        return patch.multiple(
            self.module,
            SplunkInventorySearch=lambda token: search,
            RecordLedger=FakeLedger,
            SplunkCollectionStore=lambda *_args: object(),
            evaluate=lambda *_args: (self.state, 200),
        )

    def test_rejects_submitted_rows(self):
        request = {
            "session": {"authtoken": "token"},
            "payload": {"records": [{"scope": "CV"}]},
        }
        result = self.handler.handle(json.dumps(request))
        self.assertEqual(result["status"], 400)

    def test_scope_projection_requires_admin_and_is_filtered(self):
        request = {
            "session": {"authtoken": "token"},
            "payload": {"scope": "CV"},
        }
        with self._patch_runtime():
            denied = self.handler.handle(json.dumps(request))
        self.assertEqual(denied["status"], 400)
        with self._patch_runtime(("admin_all_objects",)):
            allowed = self.handler.handle(json.dumps(request))
        self.assertEqual(allowed["status"], 200)
        self.assertEqual(
            allowed["payload"]["decisions"][0]["assignment"]["scope"], "CV"
        )


if __name__ == "__main__":
    unittest.main()
