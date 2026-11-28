"""Dispatch every protocol lens SPL builder in the Splunk lab to catch parse errors.

Unit tests assert SPL text; only Splunk can say whether that text parses and
dispatches. This builds each exported ``build*Search``/``build*Spl`` function
with representative filters and runs the result over an empty window.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import time
import unittest

import lab

ROOT = Path(__file__).resolve().parents[2]
LENS_DIR = ROOT / "frontend/src/protocols/lenses"

GENERATOR = """
import { createServer } from 'vite';
import { readFileSync } from 'node:fs';
const input = JSON.parse(readFileSync(0, 'utf8'));
const vite = await createServer({
  configFile: false, appType: 'custom', logLevel: 'silent',
  define: { __ADM_SPLUNK_BUILD__: 'false' },
  server: { middlewareMode: true },
});
const out = [];
try {
  for (const lens of input.lenses) {
    const mod = await vite.ssrLoadModule(`/frontend/src/protocols/lenses/${lens}/adapter.ts`);
    for (const [fn, value] of Object.entries(mod)) {
      if (typeof value !== 'function' || !/^build\\w*(Search|Spl)$/.test(fn)) continue;
      for (const [variant, filter] of Object.entries(input.filters)) {
        try {
          const spl = value({ ...input.base, ...(filter ? { filter } : {}) });
          if (typeof spl === 'string' && spl.trim()) out.push({ lens, fn, variant, spl });
        } catch {
          // Builders that need lens-specific options are covered by their own tests.
        }
      }
    }
  }
} finally {
  await vite.close();
}
console.log(JSON.stringify(out));
"""

FILTERS = {
    "none": None,
    "ipv4": {"src": "10.42.0.20", "dst": "10.42.0.40"},
    "mapped_ipv6": {"src": "::ffff:10.42.0.20"},
    "mac": {"src": "00:50:56:aa:10:40"},
    "bidirectional": {"src": "10.42.0.20", "dst": "10.42.0.40", "bidirectional": True},
    "device_iface": {"device": "leaf-101", "iface": "eth1/1"},
}


def _generate(earliest: int, latest: int) -> list[dict]:
    lenses = sorted(path.name for path in LENS_DIR.iterdir() if path.is_dir())
    payload = {
        "lenses": lenses,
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


@unittest.skipUnless(os.environ.get("ADM_LAB") == "1", "requires disposable Splunk lab")
class ProtocolSplSmokeTest(unittest.TestCase):
    def test_every_lens_builder_dispatches_without_splunk_errors(self):
        latest = int(time.time())
        earliest = latest - 3600
        generated = _generate(earliest, latest)
        lenses = {path.name for path in LENS_DIR.iterdir() if path.is_dir()}
        self.assertEqual(
            {item["lens"] for item in generated},
            lenses,
            "every lens must expose at least one builder callable with generic options",
        )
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
    unittest.main()
