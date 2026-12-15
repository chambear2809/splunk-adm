import unittest
import configparser
from pathlib import Path
import sys
from unittest.mock import Mock, patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "splunk_app/splunk_adm/bin")
)

from adm_preparation_lib.bootstrap import PreparationError, validate_grant
import adm_prepare_sources as action
from adm_prepare_sources import SplunkPreparationClient


class PreparationBootstrapTest(unittest.TestCase):
    def grant(self, **changes):
        value = {
            "input_indexes": ["netflow_prod"],
            "output_index": "adm_summary",
            "builders": ["ADM - Identity builder", "ADM - Conversation rollup"],
            "budget": 2,
            "qualified": True,
            "required_fields": ["scope", "observer"],
        }
        value.update(changes)
        return validate_grant(value)

    def test_requires_qualification_and_literal_indexes(self):
        with self.assertRaises(PreparationError):
            self.grant(qualified=False)
        with self.assertRaises(PreparationError):
            self.grant(input_indexes=["index=*"])
        with self.assertRaises(PreparationError):
            self.grant(builders=["ADM - Identity prune"])
        with self.assertRaises(PreparationError):
            self.grant(budget=1.5)
        with self.assertRaises(PreparationError):
            self.grant(budget=True)
        with self.assertRaises(PreparationError):
            self.grant(output_index="netflow_prod")

    def test_claim_once_and_manual_disable_are_respected(self):
        name = "ADM - Service binding"
        grant = self.grant(builders=[name])
        rows = [{"name": name, "disabled": True, "scheduled": "1"}]
        client = Mock()
        client.saved_searches.return_value = rows
        client.probe.return_value = True
        client.enable.side_effect = [PreparationError("write failed"), None]
        claims = {}
        store = Mock()
        store.get.side_effect = claims.get

        def insert(row):
            self.assertNotIn(row["_key"], claims)
            claims[row["_key"]] = row

        store.insert.side_effect = insert
        with (
            patch.object(action, "SplunkStore"),
            patch.object(action, "installation_grant", return_value=(grant, 15)),
            patch.object(action, "SplunkPreparationClient", return_value=client),
            patch.object(action, "SplunkCollectionStore", return_value=store),
        ):
            with self.assertRaises(PreparationError):
                action.activate("session")
            self.assertEqual(action.activate("session"), [name])
            self.assertEqual(action.activate("session"), [])
            self.assertEqual(client.enable.call_count, 2)

    def test_budget_bounds_activation(self):
        with self.assertRaises(PreparationError):
            self.grant(budget=1)

    def test_real_shipped_conversation_builder_has_bounded_macro_and_output(self):
        app = Path(__file__).resolve().parents[1] / "splunk_app/splunk_adm"
        searches = configparser.RawConfigParser(strict=False)
        searches.read_string(
            (app / "default/savedsearches.conf").read_text().replace("\\\n", "")
        )
        macros = configparser.RawConfigParser(strict=False)
        macros.read_string(
            (app / "default/macros.conf").read_text().replace("\\\n", "")
        )
        stanza = searches["ADM - Conversation rollup"]
        row = {
            "name": "ADM - Conversation rollup",
            "disabled": "1",
            "search": stanza["search"],
        }

        client = SplunkPreparationClient("token")
        client.definitions = {
            name: macros[name]["definition"] for name in macros.sections()
        }
        grant = self.grant(
            builders=["ADM - Conversation rollup"],
            input_indexes=[
                "netflow",
                "cisco_dc",
                "cisco_secure_fw",
                "cilium_hubble",
                "cisco_isovalent",
            ],
        )
        client.validate_builder_selectors([row], grant)
        with self.assertRaises(PreparationError):
            client.validate_builder_selectors(
                [row], self.grant(input_indexes=["netflow"])
            )
        client.definitions["adm_index_netflow"] = "index=*"
        with self.assertRaises(PreparationError):
            client.validate_builder_selectors([row], grant)

    def test_enable_requires_readback_confirmation(self):
        class Client(SplunkPreparationClient):
            def __init__(self, disabled):
                super().__init__("token")
                self.disabled = disabled
                self.calls = []

            def request(self, method, path, body=None, query=None, **kwargs):
                self.calls.append((method, path, body, kwargs))
                if method == "POST":
                    return {}
                return {"entry": [{"content": {"disabled": self.disabled}}]}

        good = Client(False)
        good.enable("ADM - Identity builder")
        self.assertEqual(good.calls[0][3].get("json_body"), None)
        with self.assertRaises(PreparationError):
            Client(True).enable("ADM - Identity builder")


if __name__ == "__main__":
    unittest.main()
