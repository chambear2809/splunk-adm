"""Dispatch every protocol lens SPL builder in the Splunk lab to catch parse errors.

Unit tests assert SPL text; only Splunk can say whether that text parses and
dispatches. This builds each exported ``build*Search``/``build*Spl``/``build*Searches``
function across lens adapters and ``shared/adapters`` with representative filters
and option variants, fails on any unexpected builder exception or non-string return,
and runs unique SPL queries over an empty window in the Splunk lab.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

import lab

ROOT = Path(__file__).resolve().parents[2]
LENS_DIR = ROOT / "frontend/src/protocols/lenses"
SHARED_ADAPTER_FILES = [
    "nxosSyslog.ts",
    "multiVendorSyslog.ts",
]

# Explicit allowlist of builders (matched as `<module>.<fn>` or
# `<module>.<fn> [variantPrefix]`) that intentionally refuse generic inputs.
# Each entry maps key/prefix -> (rationale, expected error-reason substring).
ALLOWLISTED_BUILD_FAILURES: dict[str, tuple[str, str]] = {
    "enterprise_l7.buildEnterpriseL7RowExpansionSearch": (
        "Row-expansion query requires explicit single-row opt-in and non-empty selector.",
        "Invalid literal evidence selector.",
    ),
    "network_access.buildNetworkAccessRowExpansionSearch": (
        "Row-expansion query requires explicit single-row opt-in.",
        "network_access identity fields require explicit single-row expansion opt-in.",
    ),
    "remote_sase.buildRemoteSaseRowExpansionSearch": (
        "Row-expansion query requires explicit single-row opt-in.",
        "remote_sase identity fields require explicit single-row expansion opt-in.",
    ),
    "lb_health.buildLbHealthSearch [target=f5_icontrol": (
        "F5 iControl REST is intentionally unqualified and fails closed.",
        "F5 iControl REST (Splunkbase 2680 v7.0.1) is unqualified",
    ),
}

GENERATOR = """
import { createServer } from 'vite';
import { readFileSync } from 'node:fs';

const input = JSON.parse(readFileSync(0, 'utf8'));
const vite = await createServer({
  configFile: false,
  appType: 'custom',
  logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});

const STATE_MULTI_VENDOR_KINDS = [
  'arista_eos',
  'juniper_junos',
  'pan_system',
  'fortigate_event',
  'f5_syslog',
  'cisco_asa_ftd',
];
const LB_HEALTH_TARGETS = [
  'f5_ltm',
  'aws_alb',
  'aws_nlb',
  'aws_elb',
  'haproxy',
  'netscaler',
  'f5_syslog',
  'f5_icontrol',
  'nginx',
  'cloudflare',
  'cisco_mcd',
];
const TCP_TLS_SOURCETYPES = ['stream:tcp', 'stream:netflow'];
const CLOCK_SYNC_PROTOCOLS = ['ptp', 'ntp', 'chrony'];
const MULTI_VENDOR_SOURCETYPES = [
  'cisco:ios',
  'cisco:dc:nexus9k:syslog',
  'arista:eos',
  'juniper:junos:structured',
  'pan:system',
  'fortigate_event',
  'fgt_event',
  'f5:bigip:syslog',
  'cisco:asa',
  'cisco:ftd',
  'cisco:ftd:syslog',
];

function optionVariantsFor(moduleKey, fn, base) {
  if (moduleKey === 'state_events' && fn === 'buildMultiVendorStateSearch') {
    return STATE_MULTI_VENDOR_KINDS.map((kind) => ({
      tag: `kind=${kind}`,
      extra: { kind },
    }));
  }
  if (moduleKey === 'lb_health' && fn === 'buildLbHealthSearch') {
    return LB_HEALTH_TARGETS.map((target) => ({
      tag: `target=${target}`,
      extra: { target },
    }));
  }
  if (moduleKey === 'tcp_tls' && fn === 'buildTcpTlsSearch') {
    return TCP_TLS_SOURCETYPES.map((sourcetype) => ({
      tag: `sourcetype=${sourcetype}`,
      extra: { sourcetype },
    }));
  }
  if (moduleKey === 'mgmt_plane' && fn === 'buildClockSyncSummarySpl') {
    return CLOCK_SYNC_PROTOCOLS.map((protocol) => ({
      tag: `protocol=${protocol}`,
      args: (arg) => [protocol, arg],
      extra: {
        profile: {
          id: `smoke-${protocol}`,
          source: 'protocol_mgmt_plane',
          lens: 'mgmt_plane',
          scope: 'smoke',
          index: base.metricsIndex,
          validFrom: base.earliest,
          validUntil: base.latest,
        },
      },
    }));
  }
  if (moduleKey === 'evpn_overlay' && fn === 'buildEvpnTrendSpl') {
    return [{ tag: 'entity=leaf-101', extra: { entityValues: ['leaf-101'] } }];
  }
  if (moduleKey === 'ai_fabric' && fn === 'buildAiFabricMetricsSummarySpl') {
    return [
      'gpu_nic_rdma',
      'nvidia_ufm',
      'sonic_gnmi',
      'third_party_ai',
      'cisco_ai_fabric',
    ].map((sourceKind) => ({
      tag: `sourceKind=${sourceKind}`,
      extra: { sourceKind },
    }));
  }
  if (moduleKey === 'ai_fabric' && fn === 'buildAiFabricRawEventsUrl') {
    return [
      {
        tag: 'cisco',
        extra: { sourceKind: 'cisco_ai_fabric', device: 'leaf-101' },
      },
      {
        tag: 'rdma',
        extra: { sourceKind: 'gpu_nic_rdma', device: 'gpu-n01' },
      },
      {
        tag: 'ufm',
        extra: { sourceKind: 'nvidia_ufm', device: 'ib-switch-01' },
      },
    ];
  }
  if (moduleKey === 'optics_hardware' && fn === 'buildOpticsSc4snmpSummarySpl') {
    return [
      { tag: 'mib=entity,order=asc', extra: { ciscoEntityMib: false, rankOrder: 'asc' } },
      { tag: 'mib=entity,order=desc', extra: { ciscoEntityMib: false, rankOrder: 'desc' } },
      { tag: 'mib=cisco,order=asc', extra: { ciscoEntityMib: true, rankOrder: 'asc' } },
      { tag: 'mib=cisco,order=desc', extra: { ciscoEntityMib: true, rankOrder: 'desc' } },
    ];
  }
  if (moduleKey === 'optics_hardware' && fn === 'buildOpticsSc4snmpTrendSpl') {
    return [{ tag: 'entity=leaf-101', extra: { entityValues: ['leaf-101'] } }];
  }
  if (moduleKey === 'interface_health' && fn === 'buildInterfaceSc4snmpTrendSpl') {
    return [
      {
        tag: 'entity=leaf-101',
        extra: { entityField: 'host', entityValues: ['leaf-101'] },
      },
    ];
  }
  if (
    moduleKey === 'shared/multiVendorSyslog.ts' &&
    fn === 'buildMultiVendorSyslogSearches'
  ) {
    return [
      {
        tag: 'all_sourcetypes',
        extra: { sourcetypes: MULTI_VENDOR_SOURCETYPES },
      },
    ];
  }
  return [{ tag: '', extra: {} }];
}

const generated = [];
const failures = [];

function recordResult(moduleKey, isLens, fn, variant, value) {
  if (typeof value === 'string') {
    if (!value.trim()) {
      failures.push({
        moduleKey,
        fn,
        variant,
        reason: 'Returned empty string',
      });
      return;
    }
    generated.push({ lens: moduleKey, isLens, fn, variant, spl: value });
    return;
  }
  if (
    fn.endsWith('Searches') &&
    Array.isArray(value) &&
    value.length > 0
  ) {
    for (const item of value) {
      if (!item || typeof item.spl !== 'string' || !item.spl.trim()) {
        failures.push({
          moduleKey,
          fn,
          variant: `${variant}:${item?.family ?? 'unknown'}`,
          reason: `Non-string or empty entry in array: ${typeof item?.spl}`,
        });
      } else {
        generated.push({
          lens: moduleKey,
          isLens,
          fn,
          variant: `${variant}:${item.family}`,
          spl: item.spl,
        });
      }
    }
    return;
  }
  failures.push({
    moduleKey,
    fn,
    variant,
    reason: `Returned non-string (${value === null ? 'null' : typeof value})`,
  });
}

try {
  const modules = [
    ...input.lenses.map((lens) => ({
      moduleKey: lens,
      isLens: true,
      path: `/frontend/src/protocols/lenses/${lens}/adapter.ts`,
    })),
    ...input.sharedAdapters.map((file) => ({
      moduleKey: `shared/${file}`,
      isLens: false,
      path: `/frontend/src/protocols/shared/adapters/${file}`,
    })),
  ];

  for (const entry of modules) {
    const mod = await vite.ssrLoadModule(entry.path);
    for (const [fn, value] of Object.entries(mod)) {
      if (typeof value !== 'function' || !/^build\\w*(Search|Spl|Searches)$/.test(fn)) {
        continue;
      }
      const optVariants = optionVariantsFor(entry.moduleKey, fn, input.base);
      for (const optVariant of optVariants) {
        for (const [filterName, filter] of Object.entries(input.filters)) {
          const variant = optVariant.tag
            ? `${optVariant.tag},${filterName}`
            : filterName;
          const arg = {
            ...input.base,
            ...optVariant.extra,
            ...(filter ? { filter } : {}),
          };
          if (entry.moduleKey.startsWith('shared/') && filter?.device && !arg.device) {
            arg.device = filter.device;
          }
          try {
            const callArgs = optVariant.args ? optVariant.args(arg) : [arg];
            const out = value(...callArgs);
            recordResult(entry.moduleKey, entry.isLens, fn, variant, out);
          } catch (err) {
            failures.push({
              moduleKey: entry.moduleKey,
              fn,
              variant,
              reason: err instanceof Error ? err.message : String(err),
            });
          }
        }
      }
    }
  }

  const probeSpecs = [
    {
      moduleKey: 'probe/runner.ts',
      path: '/frontend/src/protocols/shared/runner.ts',
      fn: 'buildIndexVisibilityProbeSpl',
      arg: input.base.index,
      variant: 'event_index',
    },
    {
      moduleKey: 'probe/metricsRunner.ts',
      path: '/frontend/src/protocols/shared/metricsRunner.ts',
      fn: 'buildMetricsIndexVisibilityProbeSpl',
      arg: input.base.metricsIndex,
      variant: 'metrics_index',
    },
  ];
  for (const spec of probeSpecs) {
    try {
      const mod = await vite.ssrLoadModule(spec.path);
      const out = mod[spec.fn](spec.arg);
      if (typeof out !== 'string' || !out.trim()) {
        failures.push({
          moduleKey: spec.moduleKey,
          fn: spec.fn,
          variant: spec.variant,
          reason: `Returned ${typeof out}`,
        });
      } else {
        generated.push({
          lens: spec.moduleKey,
          isLens: false,
          isProbe: true,
          fn: spec.fn,
          variant: spec.variant,
          spl: out,
        });
      }
    } catch (err) {
      failures.push({
        moduleKey: spec.moduleKey,
        fn: spec.fn,
        variant: spec.variant,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }
} finally {
  await vite.close();
}

console.log(JSON.stringify({ generated, failures }));
"""

FILTERS = {
    "none": None,
    "ipv4": {"src": "10.42.0.20", "dst": "10.42.0.40"},
    "mapped_ipv6": {"src": "::ffff:10.42.0.20"},
    "mac": {"src": "00:50:56:aa:10:40"},
    "bidir_single": {"src": "10.42.0.20", "bidirectional": True},
    "bidirectional": {"src": "10.42.0.20", "dst": "10.42.0.40", "bidirectional": True},
    "device_iface": {"device": "leaf-101", "iface": "eth1/1"},
}


def _is_allowlisted_failure(failure: dict) -> bool:
    full_key = f"{failure['moduleKey']}.{failure['fn']} [{failure['variant']}]"
    base_key = f"{failure['moduleKey']}.{failure['fn']}"
    reason = str(failure.get("reason", ""))
    for prefix, (rationale, expected_reason) in ALLOWLISTED_BUILD_FAILURES.items():
        if not rationale.strip() or not expected_reason.strip():
            continue
        if "[" in prefix:
            prefix_matches = full_key.startswith(prefix) and (
                len(full_key) == len(prefix) or full_key[len(prefix)] in (",", "]")
            )
        else:
            prefix_matches = base_key == prefix
        if prefix_matches and expected_reason in reason:
            return True
    return False


def _generate(earliest: int, latest: int) -> dict:
    lenses = sorted(path.name for path in LENS_DIR.iterdir() if path.is_dir())
    payload = {
        "lenses": lenses,
        "sharedAdapters": SHARED_ADAPTER_FILES,
        "filters": FILTERS,
        "base": {
            "index": "adm",
            "metricsIndex": "network_metrics",
            "earliest": earliest,
            "latest": latest,
            "maxRows": 256,
        },
    }
    completed = subprocess.run(
        ["node", "--input-type=module", "-e", GENERATOR],
        cwd=ROOT,
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
        timeout=180,
    )
    if completed.returncode != 0:
        raise AssertionError(f"SPL generator failed: {completed.stderr}")
    return json.loads(completed.stdout)


class ProtocolSplSmokeTest(unittest.TestCase):
    def test_spl_generator_records_no_unexpected_builder_failures(self):
        latest = int(time.time())
        earliest = latest - 3600
        result = _generate(earliest, latest)
        generated = result["generated"]
        failures = result["failures"]

        unexpected = [
            f"{f['moduleKey']}.{f['fn']} [{f['variant']}]: {f['reason']}"
            for f in failures
            if not _is_allowlisted_failure(f)
        ]
        self.assertEqual(
            unexpected,
            [],
            "Unexpected SPL builder failures/non-strings:\n" + "\n".join(unexpected),
        )

        lenses = {path.name for path in LENS_DIR.iterdir() if path.is_dir()}
        self.assertEqual(
            {item["lens"] for item in generated if item["isLens"]},
            lenses,
            "every lens must expose at least one builder callable with generic options",
        )
        shared_modules = {f"shared/{f}" for f in SHARED_ADAPTER_FILES}
        self.assertEqual(
            {
                item["lens"]
                for item in generated
                if not item["isLens"] and not item.get("isProbe")
            },
            shared_modules,
            "shared/adapters SPL builders must be covered",
        )
        self.assertEqual(
            {item["lens"] for item in generated if item.get("isProbe")},
            {"probe/runner.ts", "probe/metricsRunner.ts"},
            "visibility probe SPL builders must be covered",
        )
        optics_summary_variants = {
            item["variant"].split(",order=")[0]
            + ",order="
            + item["variant"].split(",order=")[1].split(",")[0]
            for item in generated
            if item["lens"] == "optics_hardware"
            and item["fn"] == "buildOpticsSc4snmpSummarySpl"
        }
        self.assertEqual(
            optics_summary_variants,
            {
                "mib=entity,order=asc",
                "mib=entity,order=desc",
                "mib=cisco,order=asc",
                "mib=cisco,order=desc",
            },
        )
        mv_kinds = {
            item["variant"].split(",")[0]
            for item in generated
            if item["lens"] == "state_events"
            and item["fn"] == "buildMultiVendorStateSearch"
        }
        self.assertEqual(
            mv_kinds,
            {
                "kind=arista_eos",
                "kind=juniper_junos",
                "kind=pan_system",
                "kind=fortigate_event",
                "kind=f5_syslog",
                "kind=cisco_asa_ftd",
            },
        )

    @unittest.skipUnless(
        os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab"
    )
    def test_every_lens_builder_dispatches_without_splunk_errors(self):
        latest = int(time.time())
        earliest = latest - 3600
        result = _generate(earliest, latest)
        generated = result["generated"]
        unexpected = [
            f"{f['moduleKey']}.{f['fn']} [{f['variant']}]: {f['reason']}"
            for f in result["failures"]
            if not _is_allowlisted_failure(f)
        ]
        self.assertEqual(unexpected, [], "\n".join(unexpected))

        unique: dict[str, dict] = {}
        for item in generated:
            unique.setdefault(item["spl"], item)
        failures = []
        for spl, item in unique.items():
            try:
                lab.search(spl, earliest, latest)
            except lab.LabError as error:
                failures.append(
                    f"{item['lens']}.{item['fn']} [{item['variant']}]: "
                    f"{str(error)[:300]}\n  {spl[:400]}"
                )
        self.assertEqual(failures, [], "\n\n".join(failures))


if __name__ == "__main__":
    if "--print-generated" in sys.argv:
        now = int(time.time())
        print(json.dumps(_generate(now - 3600, now), indent=2))
    else:
        unittest.main()
