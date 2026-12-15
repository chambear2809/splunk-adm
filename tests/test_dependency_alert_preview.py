import configparser
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "splunk_app/splunk_adm"


class DependencyAlertPreviewTest(unittest.TestCase):
    def test_preview_uses_installed_grant_and_non_delivery(self):
        macros = configparser.RawConfigParser(strict=False)
        macros.optionxform = str
        macros.read_string(
            (APP / "default/macros.conf").read_text().replace("\\\n", "")
        )
        stanza = macros["adm_dependency_alert_evaluation"]
        self.assertIn(
            "inputlookup strict=true adm_dependency_alert_grant", stanza["definition"]
        )
        self.assertIn("where grant_row=1", stanza["definition"])
        self.assertIn(
            "grant_scope grant_environment grant_contract", stanza["definition"]
        )
        self.assertIn("active_contract", stanza["definition"])
        self.assertIn("latest_seen < now()-grant_max_age", stanza["definition"])
        self.assertIn("delivery_enabled=0", stanza["definition"])
        self.assertIn(
            'delivery_candidate=if(grant_state="eligible",1,0)', stanza["definition"]
        )
        self.assertIn("grant_id_count==1", stanza["definition"])
        self.assertIn("grant_index", stanza["definition"])
        self.assertIn("adm_index_summary_v2", stanza["definition"])

        searches = configparser.RawConfigParser(strict=False)
        searches.optionxform = str
        searches.read_string(
            (APP / "default/savedsearches.conf").read_text().replace("\\\n", "")
        )
        alert = searches["ADM - Dependency alert grant preview"]
        self.assertEqual(alert["disabled"], "1")
        self.assertEqual(alert["enableSched"], "0")
        self.assertEqual(alert["action.webhook"], "0")
        collections = (APP / "default/collections.conf").read_text()
        self.assertIn("[adm_dependency_alert_grant]", collections)


if __name__ == "__main__":
    unittest.main()
