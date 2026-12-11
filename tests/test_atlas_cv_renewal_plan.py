import unittest

from tools.atlas_cv_renewal_plan import (
    CV_APIC,
    CV_CLUSTER,
    CV_EXPORTERS,
    EXPECTED_PROFILES,
    HORIZON_SECONDS,
    RenewalRefused,
    plan_renewal,
    verify_profiles,
    verify_source_mappings,
)

NOW = 1_000_000


def observers(end=NOW + 100):
    return [
        {
            "_key": "cluster",
            "observer_kind": "cluster",
            "observer": CV_CLUSTER,
            "scope": "CV",
            "mapping_status": "mapped",
            "cluster": "K8-Fabrix-AI",
            "valid_from": NOW - 10,
            "valid_end": end,
        },
        {
            "_key": "apic",
            "observer_kind": "apic",
            "observer": CV_APIC,
            "scope": "CV",
            "mapping_status": "mapped",
            "cluster": "K8-Fabrix-AI",
            "valid_from": NOW - 10,
            "valid_end": end,
        },
        {
            "_key": "unrelated",
            "observer_kind": "cluster",
            "observer": "other",
            "scope": "OTHER",
            "valid_from": NOW - 10,
            "valid_end": NOW + 99999999,
        },
    ] + [
        {
            "_key": ip,
            "observer_kind": "exporter",
            "observer": ip,
            "scope": "CV",
            "mapping_status": "mapped",
        }
        for ip in CV_EXPORTERS
    ]


def config(end=NOW + 100):
    return {
        "version": 1,
        "profiles": [
            {"id": key, **value, "validFrom": NOW - 10, "validUntil": end}
            for key, value in EXPECTED_PROFILES.items()
        ],
    }


class RenewalTests(unittest.TestCase):
    def test_accepts_exact_readback(self):
        verify_source_mappings(observers(), now=NOW)
        verify_profiles(config()["profiles"], now=NOW)

    def test_requires_freshness(self):
        with self.assertRaises(RenewalRefused):
            plan_renewal(observers(), config(), now=NOW, sources_verified=False)

    def test_only_extends_temporal_fields_and_preserves_unrelated(self):
        changed, updated = plan_renewal(
            observers(), config(), now=NOW, sources_verified=True
        )
        self.assertEqual(len(changed), 2)
        self.assertEqual(len(updated["profiles"]), 8)
        self.assertEqual(changed[0]["valid_from"], NOW - 10)
        self.assertEqual(updated["profiles"][0]["validFrom"], NOW - 10)
        self.assertEqual(updated["profiles"][0]["validUntil"], NOW + HORIZON_SECONDS)

    def test_rejects_profile_mutation_and_missing_exporter(self):
        bad = config()
        bad["profiles"][0]["index"] = "other"
        with self.assertRaises(RenewalRefused):
            plan_renewal(observers(), bad, now=NOW, sources_verified=True)
        with self.assertRaises(RenewalRefused):
            plan_renewal(observers()[:-1], config(), now=NOW, sources_verified=True)

    def test_far_future_is_noop(self):
        far = NOW + HORIZON_SECONDS + 1
        changed, updated = plan_renewal(
            observers(far), config(far), now=NOW, sources_verified=True
        )
        self.assertEqual((changed, updated), ([], None))


if __name__ == "__main__":
    unittest.main()
