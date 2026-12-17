"""Exercise production protocol lens SPL and KV Store ACLs in the Splunk lab."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid

import lab

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL_FIXTURES = ROOT / "fixtures/protocols"
NAMESPACE = "/servicesNS/nobody/splunk_adm"
COLLECTION = f"{NAMESPACE}/storage/collections/data/adm_protocol_profiles"

FRONTEND_SPL_RUNNER = """
import { createServer } from 'vite';
import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const vite = await createServer({
  configFile: false, appType: 'custom', logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});
try {
  if (input.kind === 'drops_nd') {
    const { buildDropsNdSearch } = await vite.ssrLoadModule('/frontend/src/protocols/lenses/drops/adapter.ts');
    console.log(JSON.stringify(buildDropsNdSearch(input.options)));
  } else if (input.kind === 'dns_hubble') {
    const { buildDnsOpsSearch } = await vite.ssrLoadModule('/frontend/src/protocols/lenses/dns_ops/adapter.ts');
    console.log(JSON.stringify(buildDnsOpsSearch(input.options)));
  } else if (input.kind === 'discovery') {
    const { discoverProtocols } = await vite.ssrLoadModule('/frontend/src/protocols/shared/discovery.ts');
    const probes = [];
    const client = { search: async ({search}) => {
      probes.push(search);
      return {rows: probes.length === 1 ? input.options.sources : [], warnings: [], errors: []};
    }};
    await discoverProtocols(client, input.options, new AbortController().signal);
    console.log(JSON.stringify(probes));
  } else if (input.kind === 'call') {
    const mod = await vite.ssrLoadModule(input.module);
    console.log(JSON.stringify(mod[input.fn](...input.args)));
  } else {
    throw new Error(`Unsupported kind: ${input.kind}`);
  }
} finally {
  await vite.close();
}
"""


def _build_spl(kind: str, options: dict) -> str | list[str]:
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps({"kind": kind, "options": options}),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend SPL builder failed ({completed.returncode}): {completed.stderr}"
        )
    return json.loads(completed.stdout)


def _call_builder(module: str, fn: str, *args):
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", FRONTEND_SPL_RUNNER],
        cwd=ROOT,
        input=json.dumps(
            {"kind": "call", "module": module, "fn": fn, "args": list(args)}
        ),
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Frontend SPL builder failed ({completed.returncode}): {completed.stderr}"
        )
    return json.loads(completed.stdout)


def _poll_search(
    spl: str,
    earliest: int,
    latest: int,
    min_rows: int,
    timeout: float = 30.0,
) -> list[dict]:
    deadline = time.monotonic() + timeout
    rows: list[dict] = []
    while True:
        rows = lab.search(spl, earliest, latest)
        if len(rows) >= min_rows or time.monotonic() >= deadline:
            return rows
        time.sleep(1.5)


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab")
class ProtocolLensesRuntimeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        deadline = time.monotonic() + 90
        while True:
            try:
                with lab._mgmt("GET", COLLECTION):
                    return
            except lab.LabError as error:
                if (
                    "KV Store is initializing" not in str(error)
                    or time.monotonic() >= deadline
                ):
                    raise
                time.sleep(1)

    def setUp(self):
        self.token = uuid.uuid4().hex[:10]
        self.latest = int(time.time()) + 10
        self.earliest = self.latest - 300

    def test_protocol_discovery_uses_event_agent_multicast_and_metric_evidence(self):
        observed = self.earliest + 60
        sources = [
            (
                "otel_traces",
                "otel:traces",
                {"attributes": {"gen_ai.agent.name": "lab-agent"}},
            ),
            ("netflow", "stream:netflow", {"dest_ip": "239.1.1.1"}),
            ("netflow", "stream:igmp", {"type": 22}),
        ]
        self._hec(
            [
                {
                    "index": index,
                    "sourcetype": source,
                    "event": event,
                    "time": observed,
                    "host": self.token,
                }
                for index, source, event in sources
            ]
        )
        lab.ingest_metrics(
            "netmetrics",
            [
                {
                    "time": observed,
                    "host": self.token,
                    "fields": {"metric_name:ntp.offset": 3.0, "site": "lab"},
                }
            ],
        )
        inventory, activity, metrics = _build_spl(
            "discovery",
            {
                "earliest": self.earliest,
                "latest": self.latest,
                "scope": "lab",
                "profiles": [
                    {
                        "scope": "lab",
                        "index": index,
                        "validFrom": self.earliest,
                        "validUntil": self.latest,
                    }
                    for index in ["netflow", "netmetrics"]
                ],
                "sources": [
                    {"index": index, "sourcetype": st, "count": 1}
                    for index, st, _ in sources
                ],
            },
        )
        for query, field, expected in [
            (inventory, "sourcetype", {"otel:traces", "stream:netflow", "stream:igmp"}),
            (activity, "sourcetype", {"otel:traces", "stream:netflow"}),
            (metrics, "metric_name", {"ntp.offset"}),
        ]:
            with self.subTest(field=field, command=query.split(" count")[0][:12]):
                deadline = time.monotonic() + 30
                while True:
                    rows = lab.search(query, self.earliest, self.latest)
                    found = {row[field] for row in rows if int(row["count"]) > 0}
                    if expected <= found or time.monotonic() >= deadline:
                        break
                    time.sleep(1)
                self.assertLessEqual(expected, found)

    def test_drops_nd_brace_field_search_returns_only_drop_rows(self):
        """Confirm Splunk executes unquoted stats{}.dropPktCount>0 pre-head filter."""
        nd_host = f"nd-lab-{self.token}"
        fixture_lines = (
            (PROTOCOL_FIXTURES / "drops" / "nd_aci_drops.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        envelopes: list[dict] = []
        offset = 0
        for line in fixture_lines:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec.get("sourcetype") != "cisco:dc:nd:flows":
                continue
            event = dict(rec["event"])
            event["nd_host"] = nd_host
            envelopes.append(
                {
                    "time": self.earliest + 60 + offset,
                    "host": nd_host,
                    "source": "flows",
                    "sourcetype": "cisco:dc:nd:flows",
                    "index": "cisco_dc",
                    "event": event,
                }
            )
            offset += 10
        # Add a zero-drop ND flow row that MUST be filtered out before | head.
        envelopes.append(
            {
                "time": self.earliest + 100,
                "host": nd_host,
                "source": "flows",
                "sourcetype": "cisco:dc:nd:flows",
                "index": "cisco_dc",
                "event": {
                    "flowId": f"999000-{self.token}",
                    "ts": "2026-10-07T11:54:00.000Z",
                    "srcIp": "10.42.0.88",
                    "dstIp": "10.42.0.89",
                    "srcPort": 44300,
                    "dstPort": 443,
                    "protocolName": "TCP",
                    "stats": [
                        {
                            "nodeNames": ["leaf-101"],
                            "ingressVif": ["eth1/11"],
                            "egressVif": ["eth1/12"],
                            "ingressByteCount": 1500,
                            "egressByteCount": 1500,
                            "ingressPktCount": 10,
                            "egressPktCount": 10,
                            "dropPktCount": 0,
                            "dropReasons": [],
                        }
                    ],
                    "nd_host": nd_host,
                    "fabricName": "dc1-vxlan",
                },
            }
        )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        # Wait until all 3 ingested events (2 drop rows + 1 zero-drop row) are searchable
        # so the assertion below proves pre-head filtering rather than indexing lag.
        raw_check = (
            f'search index="cisco_dc" sourcetype="cisco:dc:nd:flows" nd_host="{nd_host}"'
            " | head 10 | table flowId"
        )
        ingested = _poll_search(raw_check, self.earliest, self.latest, min_rows=3)
        self.assertEqual(
            len(ingested),
            3,
            f"Expected all 3 synthetic ND flow events indexed, got {ingested!r}",
        )

        spl = _build_spl(
            "drops_nd",
            {
                "index": "cisco_dc",
                "filter": {"device": nd_host},
                "maxRows": 256,
            },
        )
        self.assertIn("stats{}.dropPktCount>0", spl)
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=2)
        self.assertEqual(len(rows), 2, f"Expected 2 ND drop rows, got {rows!r}")
        src_ips = {row.get("srcIp") for row in rows}
        self.assertEqual(src_ips, {"10.42.0.20", "10.42.0.25"})
        self.assertNotIn("10.42.0.88", src_ips)

    def test_dns_ops_hubble_search_returns_l7_dns_fields(self):
        """Confirm production Hubble DNS SPL extracts flow.l7.dns.* fields in Splunk."""
        hubble_host = f"hubble-lab-{self.token}"
        fixture_lines = (
            (PROTOCOL_FIXTURES / "dns_ops" / "hubble_dns.ndjson")
            .read_text(encoding="utf-8")
            .splitlines()
        )
        envelopes: list[dict] = []
        for idx, line in enumerate(fixture_lines):
            if not line.strip():
                continue
            rec = json.loads(line)
            event = dict(rec)
            event.pop("_time", None)
            event["host"] = hubble_host
            envelopes.append(
                {
                    "time": self.earliest + 40 + idx * 10,
                    "host": hubble_host,
                    "source": "hubble",
                    "sourcetype": "cilium:hubble:flow",
                    "index": "cilium_hubble",
                    "event": event,
                }
            )
        payload = ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        lab._hec_post(payload)

        spl = _build_spl(
            "dns_hubble",
            {
                "index": "cilium_hubble",
                "sourcetype": "cilium:hubble:flow",
                "filter": {"device": hubble_host},
                "maxRows": 256,
            },
        )
        self.assertIn('sourcetype="cilium:hubble:flow"', spl)
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=4)
        self.assertEqual(len(rows), 4, f"Expected 4 Hubble DNS rows, got {rows!r}")
        queries = {row.get("query") or row.get("flow.l7.dns.query") for row in rows}
        self.assertIn("orders.prod.svc.cluster.local.", queries)
        self.assertIn("legacy-db.corp.internal.", queries)
        self.assertIn("missing.prod.svc.cluster.local.", queries)

    def _hec(self, envelopes: list[dict]) -> None:
        lab._hec_post(
            ("\n".join(json.dumps(e) for e in envelopes) + "\n").encode("utf-8")
        )

    def test_drops_nd_attributes_drop_to_the_stats_entry_that_dropped(self):
        nd_host = f"nd-multi-{self.token}"
        self._hec(
            [
                {
                    "time": self.earliest + 60,
                    "host": nd_host,
                    "source": "flows",
                    "sourcetype": "cisco:dc:nd:flows",
                    "index": "cisco_dc",
                    "event": {
                        "flowId": f"multi-{self.token}",
                        "srcIp": "10.42.0.31",
                        "dstIp": "10.42.0.32",
                        "protocolName": "TCP",
                        "nd_host": nd_host,
                        "stats": [
                            {
                                "nodeNames": ["leaf-101"],
                                "dropPktCount": 0,
                                "dropReasons": [],
                            },
                            {
                                "nodeNames": ["leaf-102"],
                                "dropPktCount": 12,
                                "dropReasons": ["ACL_DROP"],
                            },
                            {
                                "nodeNames": ["leaf-103"],
                                "dropPktCount": 0,
                                "dropReasons": ["none", "POLICY_DROP"],
                            },
                            {
                                "nodeNames": ["leaf-104"],
                                "dropPktCount": 0,
                                "dropReasons": ["none"],
                            },
                        ],
                    },
                }
            ]
        )
        spl = _build_spl(
            "drops_nd",
            {"index": "cisco_dc", "filter": {"device": nd_host}, "maxRows": 256},
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0].get("node"), ["leaf-102", "leaf-103"], rows)

    def test_qos_nd_pushdown_matches_ipv4_mapped_ipv6_endpoints(self):
        nd_host = f"nd-mapped-{self.token}"
        self._hec(
            [
                {
                    "time": self.earliest + 60,
                    "host": nd_host,
                    "source": "flows",
                    "sourcetype": "cisco:dc:nd:flows",
                    "index": "cisco_dc",
                    "event": {
                        "flowId": f"mapped-{self.token}",
                        "srcIp": "0:0:0:0:0:FFFF:0A2A:0014",
                        "dstIp": "0:0:0:0:0:FFFF:0A2A:0028",
                        "protocolName": "TCP",
                        "nd_host": nd_host,
                        "stats": [{"nodeNames": ["leaf-101"], "dropPktCount": 0}],
                    },
                }
            ]
        )
        spl = _call_builder(
            "/frontend/src/protocols/lenses/qos_icmp/adapter.ts",
            "buildQosIcmpSearch",
            {
                "index": "cisco_dc",
                "sourcetype": "cisco:dc:nd:flows",
                "filter": {"src": "10.42.0.20", "device": nd_host},
                "maxRows": 256,
            },
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, f"{spl}\n{rows!r}")

    def test_lb_f5_pushdown_matches_route_domain_suffix(self):
        host = f"bigip-{self.token}"
        self._hec(
            [
                {
                    "time": self.earliest + 60,
                    "host": host,
                    "source": "hsl",
                    "sourcetype": "f5:bigip:ltm:http:irule",
                    "index": "netflow",
                    "event": (
                        "src_ip=198.51.100.7 vip=10.1.1.5%2 node=10.2.2.9%2 "
                        "node_port=8080 http_status=200 pool=web_pool"
                    ),
                }
            ]
        )
        spl = _call_builder(
            "/frontend/src/protocols/lenses/lb_health/adapter.ts",
            "buildLbHealthSearch",
            {
                "index": "netflow",
                "target": "f5_ltm",
                "filter": {"dst": "10.1.1.5", "device": host},
                "maxRows": 256,
            },
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, f"{spl}\n{rows!r}")

    def test_enterprise_l7_rtcp_fraction_lost_becomes_percent(self):
        self._hec(
            [
                {
                    "time": self.earliest + 60,
                    "host": f"streamfwd-{self.token}",
                    "source": "stream:rtcp",
                    "sourcetype": "stream:rtcp",
                    "index": "netflow",
                    "event": {
                        "src_ip": "198.51.100.77",
                        "dest_ip": "198.51.100.78",
                        "rr_fcnlost": 64,
                        "rr_jitter": 160,
                    },
                }
            ]
        )
        spl = _call_builder(
            "/frontend/src/protocols/lenses/enterprise_l7/adapter.ts",
            "buildEnterpriseL7Search",
            {
                "index": "netflow",
                "sourcetypes": ["stream:rtcp"],
                "filter": {"src": "198.51.100.77"},
                "maxRows": 256,
            },
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, f"{spl}\n{rows!r}")
        self.assertEqual(float(rows[0]["packet_loss_pct"]), 25.0, rows)

    def test_syslog_raw_terms_and_case_insensitive_categories(self):
        host = f"leaf-{self.token}"
        events = [
            "%L2FM-4-L2FM_MAC_MOVE: Mac 0011.2233.4455 in vlan 10 has moved from Eth1/1 to Eth1/2",
            "%L2FM-4-L2FM_MAC_MOVE: Mac 00aa.bbcc.ddee in vlan 10 has moved from Eth1/1 to Eth1/2",
            "%ETHPORT-5-IF_UP: Interface Ethernet1/3 is up in mode access 0011.2233.4455",
        ]
        self._hec(
            [
                {
                    "time": self.earliest + 60 + i,
                    "host": host,
                    "source": "sc4s",
                    "sourcetype": "cisco:ios",
                    "index": "cisco_dc",
                    "event": text,
                }
                for i, text in enumerate(events)
            ]
        )
        spl = _call_builder(
            "/frontend/src/protocols/shared/adapters/nxosSyslog.ts",
            "buildSyslogStateSearch",
            {
                "index": "cisco_dc",
                "device": host,
                "sourcetypes": ["cisco:ios"],
                "categories": ["l2fm"],
                "rawTerms": ["0011.2233.4455", "00:11:22:33:44:55"],
                "maxRows": 256,
            },
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=1)
        self.assertEqual(len(rows), 1, f"{spl}\n{rows!r}")
        self.assertEqual(rows[0].get("mnemonics"), "L2FM_MAC_MOVE")
        self.assertIn("0011.2233.4455", rows[0].get("syslog_msg", ""))

    def test_stream_readiness_pairs_each_stream_object_with_its_own_flag(self):
        host = f"streamfwd-{self.token}"
        self._hec(
            [
                {
                    "time": self.earliest + 60,
                    "host": host,
                    "source": "stream_stats",
                    "sourcetype": "stream:stats",
                    "index": "adm",
                    "event": {
                        "senders": [
                            {
                                "streams": [
                                    {"id": "dns", "stats_only": True},
                                    {"id": "icmp"},
                                    {"id": "arp", "stats_only": False},
                                ]
                            }
                        ]
                    },
                }
            ]
        )
        spl = _call_builder(
            "/frontend/src/protocols/shared/streamReadiness.ts",
            "buildStreamReadinessSearch",
            ["dns", "icmp", "arp"],
        )
        self.assertIn("search index=_internal ", spl)
        spl = spl.replace(
            "search index=_internal ", f'search index=adm host="{host}" ', 1
        )
        rows = _poll_search(spl, self.earliest, self.latest, min_rows=3)
        flags = {row["stream_id"]: row.get("stats_only") for row in rows}
        self.assertEqual(flags.get("dns"), "true", rows)
        self.assertEqual(flags.get("arp"), "false", rows)
        self.assertIn("icmp", flags, rows)
        self.assertIn(flags["icmp"], (None, ""), rows)

    def test_sc4snmp_mstats_reads_netmetrics_ifmib_counters(self):
        host = f"sw-{self.token}"
        t0 = self.earliest + 60
        lab.ingest_metrics(
            "netmetrics",
            [
                {
                    "time": t0,
                    "host": host,
                    "sourcetype": "sc4snmp:event",
                    "fields": {
                        "metric_name:sc4snmp.IF-MIB.ifHCInOctets": 1000,
                        "ifIndex": "1",
                        "ifName": "Ethernet1/1",
                    },
                },
                {
                    "time": t0 + 60,
                    "host": host,
                    "sourcetype": "sc4snmp:event",
                    "fields": {
                        "metric_name:sc4snmp.IF-MIB.ifHCInOctets": 5000,
                        "ifIndex": "1",
                        "ifName": "Ethernet1/1",
                    },
                },
            ],
        )
        spl = (
            '| mstats rate("sc4snmp.IF-MIB.ifHCInOctets") AS in_octets '
            f'WHERE index=netmetrics host="{host}" by host,ifIndex,ifName'
        )
        rows = _poll_search(spl, self.earliest, self.latest + 180, min_rows=1)
        self.assertGreaterEqual(len(rows), 1, f"{spl}\n{rows!r}")
        self.assertEqual(str(rows[0].get("host")), host, rows)

    def test_eventcount_probe_distinguishes_visible_and_missing_indexes(self):
        visible = lab.search("| eventcount summarize=false index=adm_alt_y | head 1")
        self.assertEqual(len(visible), 1, visible)
        missing = lab.search(
            f"| eventcount summarize=false index=adm_missing_{self.token} | head 1"
        )
        self.assertEqual(missing, [])

    def test_protocol_profiles_kvstore_acl_admin_write_viewer_read(self):
        """Confirm adm_protocol_profiles allows admin CRUD, adm_viewer read-only, and denies bare users."""
        doc_key = f"labcheck-{self.token}"
        doc = {
            "_key": doc_key,
            "version": 1,
            "profiles": [
                {
                    "id": f"tcp-{self.token}",
                    "source": "protocol_tcp_tls",
                    "lens": "tcp_tls",
                    "scope": "lab:dc1",
                    "index": "netflow",
                    "observer": "stream-01",
                    "validFrom": self.earliest - 3600,
                    "validUntil": self.latest + 3600,
                }
            ],
        }
        headers = {
            "Authorization": "Basic "
            + base64.b64encode(
                f"admin:{lab.read_secrets()['SPLUNK_PASSWORD']}".encode()
            ).decode(),
            "Content-Type": "application/json",
        }
        create_req = urllib.request.Request(
            f"{lab.MGMT}{COLLECTION}",
            data=json.dumps(doc).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        with lab.urlopen(create_req) as resp:
            self.assertIn(resp.status, (200, 201))

        viewer_user = f"adm_proto_viewer_{self.token}"
        bare_user = f"adm_proto_bare_{self.token}"
        password = f"LabPass!{secrets.token_hex(8)}"
        try:
            with lab._mgmt(
                "POST",
                "/services/authentication/users",
                {"name": viewer_user, "password": password, "roles": "adm_viewer"},
            ):
                pass
            with lab._mgmt(
                "POST",
                "/services/authentication/users",
                {"name": bare_user, "password": password, "roles": "user"},
            ):
                pass
            viewer_auth = {
                "Authorization": "Basic "
                + base64.b64encode(f"{viewer_user}:{password}".encode()).decode(),
                "Content-Type": "application/json",
            }
            bare_auth = {
                "Authorization": "Basic "
                + base64.b64encode(f"{bare_user}:{password}".encode()).decode(),
                "Content-Type": "application/json",
            }
            read_req = urllib.request.Request(
                f"{lab.MGMT}{COLLECTION}/{urllib.parse.quote(doc_key, safe='')}",
                method="GET",
                headers=viewer_auth,
            )
            with lab.urlopen(read_req) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body.get("_key"), doc_key)

            write_req = urllib.request.Request(
                f"{lab.MGMT}{COLLECTION}/{urllib.parse.quote(doc_key, safe='')}",
                data=json.dumps(doc).encode("utf-8"),
                method="POST",
                headers=viewer_auth,
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                lab.urlopen(write_req)
            with ctx.exception:
                self.assertEqual(ctx.exception.code, 403)

            create_viewer_req = urllib.request.Request(
                f"{lab.MGMT}{COLLECTION}",
                data=json.dumps({**doc, "_key": f"denied-{self.token}"}).encode(
                    "utf-8"
                ),
                method="POST",
                headers=viewer_auth,
            )
            with self.assertRaises(urllib.error.HTTPError) as create_ctx:
                lab.urlopen(create_viewer_req)
            with create_ctx.exception:
                self.assertEqual(create_ctx.exception.code, 403)

            delete_viewer_req = urllib.request.Request(
                f"{lab.MGMT}{COLLECTION}/{urllib.parse.quote(doc_key, safe='')}",
                method="DELETE",
                headers=viewer_auth,
            )
            with self.assertRaises(urllib.error.HTTPError) as del_ctx:
                lab.urlopen(delete_viewer_req)
            with del_ctx.exception:
                self.assertEqual(del_ctx.exception.code, 403)

            bare_read_req = urllib.request.Request(
                f"{lab.MGMT}{COLLECTION}/{urllib.parse.quote(doc_key, safe='')}",
                method="GET",
                headers=bare_auth,
            )
            with self.assertRaises(urllib.error.HTTPError) as bare_ctx:
                lab.urlopen(bare_read_req)
            with bare_ctx.exception:
                self.assertIn(bare_ctx.exception.code, (403, 404))
        finally:
            try:
                del_req = urllib.request.Request(
                    f"{lab.MGMT}{COLLECTION}/{urllib.parse.quote(doc_key, safe='')}",
                    method="DELETE",
                    headers=headers,
                )
                with lab.urlopen(del_req):
                    pass
            except Exception:
                pass
            for account in (viewer_user, bare_user):
                try:
                    with lab._mgmt(
                        "DELETE",
                        f"/services/authentication/users/{urllib.parse.quote(account, safe='')}",
                    ):
                        pass
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
