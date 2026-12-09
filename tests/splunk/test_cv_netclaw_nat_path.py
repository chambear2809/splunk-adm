"""Exercise the installed CV NAT reader with in-memory events and registrations.

No fixture is indexed and no shared lookup is changed. Set ADM_LAB=1 to use
an installed local lab. ADM_CV_NAT_SEARCH_HELPER may point at a local protected
Cloud search helper for read-only qualification of the installed macros.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
READER = ROOT / "integrations/cv-netclaw-nat/auto_path.spl"
SRC = "10.245.2.194"
DST = "10.110.7.110"
START = 1796831846
END = 1796831876
T = 1796831859
POD = "netclaw-849c86b4fd-lj48l"


def spl_string(value):
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def events():
    nat = dict(
        capture_id="cv-netclaw-conntrack-" + "a" * 24,
        scope="CV",
        protocol="tcp",
        producer="atlas:cv:netclaw:conntrack",
        src=SRC,
        dst=DST,
        pod_name=POD,
        pod_uid="779e1cdd-55ea-4cc0-8509-216c5bc60f5f",
        source_port=38024,
        destination_port=443,
        translated_source_ip="10.110.96.3",
        translated_source_port=41000,
        translated_destination_ip=DST,
        translated_destination_port=443,
        start=T,
    )

    def hubble(reply):
        source, dest = (DST, SRC) if reply else (SRC, DST)
        sport, dport = (443, 38024) if reply else (38024, 443)
        return {
            "flow": {
                "IP": {"source": source, "destination": dest},
                "l4": {"TCP": {"source_port": sport, "destination_port": dport}},
                "source": {"namespace": "netclaw", "pod_name": POD}
                if not reply
                else {},
                "destination": {"namespace": "netclaw", "pod_name": POD}
                if reply
                else {},
                "verdict": "FORWARDED",
                "node_name": "K8-Fabrix-AI/appd-k8-1",
                "time": "2026-12-09T15:57:39.100Z"
                if reply
                else "2026-12-09T15:57:39.000Z",
            }
        }

    def flow(exporter, reply):
        return dict(
            src_ip=DST if reply else "10.110.96.3",
            dest_ip="10.110.96.3" if reply else DST,
            src_port=443 if reply else 41000,
            dest_port=41000 if reply else 443,
            protoid=6,
            tcp_flags=18 if reply else 2,
            exporter_ip=exporter,
            observation_domain_id="0" if reply else "1",
            input_snmpidx="7" if reply else "369098753",
            output_snmpidx="9" if reply else "0",
            ingress_vlan="341",
            timestamp="2026-12-09T15:57:39.000Z",
            endtime="2026-12-09T15:57:39.100Z",
        )

    return [
        ("nat", nat),
        ("hubble", hubble(False)),
        ("hubble", hubble(True)),
        ("export", flow("10.110.253.11", True)),
        ("export", flow("10.110.5.2", False)),
    ]


def registries():
    observer = [
        dict(
            observer_kind="cluster",
            observer="k8-fabrix-ai",
            scope="CV",
            mapping_status="mapped",
            valid_from=START - 100,
            valid_end=END + 100,
        )
    ]
    sources = [
        dict(
            source_authority=ip,
            observation_domain_id=domain,
            profile=profile,
            cluster="K8-Fabrix-AI",
            scope="CV",
            mapping_status="mapped",
            valid_from=START - 100,
            valid_end=END + 100,
            source="stream_ipfix",
            domain_kind="exporter",
            observation_domain_present="1",
            duplicate_count="1",
        )
        for ip, domain, profile in [
            ("10.110.253.11", "0", "vmware_vds_ipfix"),
            ("10.110.5.2", "1", "aci_leaf_netflow"),
        ]
    ]
    return observer, sources


def generate(rows, observer, sources, scope="CV"):
    def row_query(row, n, kind=None):
        raw = json.dumps(row, separators=(",", ":"))
        sourcetype = {
            "nat": "atlas:netclaw:conntrack",
            "hubble": "cilium:hubble:flow",
            "export": "stream:netflow",
        }.get(kind, "fixture:registration")
        return (
            "| makeresults | eval _raw="
            + spl_string(raw)
            + " | spath"
            + " | eval sourcetype="
            + spl_string(sourcetype)
            + ', index="fixture", _bkt="fixture", _cd="'
            + str(n)
            + '", _indextime='
            + str(END)
            + (
                ' | eval cluster_dummy="K8-Fabrix-AI" | rename cluster_dummy AS k8s.cluster.name'
                if kind == "hubble"
                else ""
            )
        )

    def batch(items):
        if not items:
            return "| makeresults | where 1=0"
        return row_query(items[0][1], 1, items[0][0]) + " ".join(
            " | append [ " + row_query(row, n, kind) + " ]"
            for n, (kind, row) in enumerate(items[1:], 2)
        )

    event_spl = batch(rows)
    observer_spl = batch([(None, r) for r in observer])
    source_spl = batch([(None, r) for r in sources])
    text = READER.read_text(encoding="utf-8")
    text = event_spl + "\n| eval kind=" + text.split("\n| eval kind=", 1)[1]
    text = text.replace(
        '| inputlookup append=true adm_observer_scope WHERE observer_kind="cluster" AND observer="k8-fabrix-ai"',
        "| append [ " + observer_spl + " ]",
    )
    text = text.replace(
        "| inputlookup append=true adm_network_source_scope",
        "| append [ " + source_spl + " ]",
    )
    return text.replace("$src$", SRC).replace("$dst$", DST).replace("$scope$", scope)


@unittest.skipUnless(
    os.environ.get("ADM_LAB") == "1" or os.environ.get("ADM_CV_NAT_SEARCH_HELPER"),
    "requires an installed Splunk lab or explicit read-only Cloud search helper",
)
class CvNatReaderRuntimeTest(unittest.TestCase):
    def query(self, rows, observer, sources, scope="CV"):
        spl = generate(rows, observer, sources, scope)
        helper = os.environ.get("ADM_CV_NAT_SEARCH_HELPER")
        if helper:
            result = subprocess.run(
                [sys.executable, helper, str(START), str(END)],
                input=spl,
                text=True,
                capture_output=True,
                check=True,
                cwd=ROOT,
                timeout=90,
            )
            response = json.loads(result.stdout)
            self.assertFalse(
                [
                    m
                    for m in response.get("messages", [])
                    if m.get("type") in ("ERROR", "FATAL", "WARN")
                ],
                response,
            )
            return response.get("results", [])
        sys.path.insert(0, str(ROOT / "tests/splunk"))
        import lab

        return lab.search(spl, str(START), str(END))

    def test_synthetic_source_matrix(self):
        base = events()
        observer, sources = registries()
        cases = []
        cases.append(("remapped SNAT", base, observer, sources, "CV", True))
        cases.append(
            (
                "duplicate delivery of same NAT observation",
                base + [copy.deepcopy(base[0])],
                observer,
                sources,
                "CV",
                True,
            )
        )
        cases.append(
            (
                "missing ESXi observation",
                base[:3] + base[4:],
                observer,
                sources,
                "CV",
                False,
            )
        )
        wrong_node = copy.deepcopy(base)
        wrong_node[1][1]["flow"]["node_name"] = "K8-Fabrix-AI/other"
        cases.append(("wrong Hubble node", wrong_node, observer, sources, "CV", False))
        other = copy.deepcopy(base)
        other[0][1]["capture_id"] = "cv-netclaw-conntrack-" + "b" * 24
        cases.append(
            ("ambiguous NAT", base + [other[0]], observer, sources, "CV", False)
        )
        cases.append(
            (
                "missing Hubble reply",
                base[:2] + base[3:],
                observer,
                sources,
                "CV",
                False,
            )
        )
        cases.append(("wrong routing scope", base, observer, sources, "other", False))
        wrong = copy.deepcopy(base)
        wrong[3][1]["dest_port"] = 41001
        cases.append(
            ("different translated socket", wrong, observer, sources, "CV", False)
        )
        cases.append(
            ("missing ACI observation", base[:-1], observer, sources, "CV", False)
        )
        wrong_sources = copy.deepcopy(sources)
        wrong_sources[1]["profile"] = "other"
        cases.append(
            ("wrong exporter profile", base, observer, wrong_sources, "CV", False)
        )
        expired = copy.deepcopy(sources)
        expired[1]["valid_end"] = START - 1
        cases.append(("expired exporter", base, observer, expired, "CV", False))
        duplicate_sources = sources + [copy.deepcopy(sources[1])]
        cases.append(
            (
                "duplicate exporter registration",
                base,
                observer,
                duplicate_sources,
                "CV",
                False,
            )
        )
        bad_source = copy.deepcopy(sources)
        bad_source[1]["source"] = "unrelated"
        cases.append(
            ("wrong registered source", base, observer, bad_source, "CV", False)
        )
        bad_observer = copy.deepcopy(observer)
        bad_observer[0]["valid_end"] = START - 1
        cases.append(("expired cluster", base, bad_observer, sources, "CV", False))
        cases.append(
            ("duplicate cluster", base, observer + observer, sources, "CV", False)
        )
        wrong = copy.deepcopy(base)
        wrong[1][1]["flow"]["verdict"] = "DROPPED"
        cases.append(("non-forwarded Hubble", wrong, observer, sources, "CV", False))
        wrong = copy.deepcopy(base)
        wrong[1][1]["flow"]["source"]["namespace"] = "other"
        cases.append(("wrong pod namespace", wrong, observer, sources, "CV", False))
        wrong = copy.deepcopy(base)
        wrong[4][1]["timestamp"] = "2026-12-09T15:57:36.100Z"
        wrong[4][1]["endtime"] = "2026-12-09T15:57:36.900Z"
        cases.append(("within clock allowance", wrong, observer, sources, "CV", True))
        outside = copy.deepcopy(base)
        outside[4][1]["timestamp"] = "2026-12-09T15:57:35.100Z"
        outside[4][1]["endtime"] = "2026-12-09T15:57:35.900Z"
        cases.append(
            ("outside clock allowance", outside, observer, sources, "CV", False)
        )
        wrong = copy.deepcopy(base)
        wrong[4][1]["tcp_flags"] = 16
        cases.append(("flow missing SYN", wrong, observer, sources, "CV", False))
        for label, rows, obs, srcs, scope, expected in cases:
            with self.subTest(label=label):
                result = self.query(rows, obs, srcs, scope)
                self.assertEqual(bool(result), expected, result)
                if expected:
                    envelope = json.loads(result[0]["_raw"])
                    self.assertEqual(envelope["source_port"], 38024)
                    self.assertEqual(
                        {segment["id"] for segment in envelope["segments"]},
                        {"hubble", "nat", "esxi", "aci"},
                    )
                    nat = next(
                        segment
                        for segment in envelope["segments"]
                        if segment["id"] == "nat"
                    )
                    self.assertIn("41000", nat["hops"][0]["detail"])
                    aci = next(
                        segment
                        for segment in envelope["segments"]
                        if segment["id"] == "aci"
                    )
                    if label == "within clock allowance":
                        self.assertEqual(aci["hops"][0]["evidence"], "inferred")
                    else:
                        self.assertEqual(aci["hops"][0]["evidence"], "observed")
