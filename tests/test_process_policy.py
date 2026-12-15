"""Review tripwires for direct Python process launches in Atlas-owned code."""

import ast
from collections import Counter
from pathlib import Path
import unittest


BIN = Path(__file__).parents[1] / "splunk_app/splunk_adm/bin"


class ProcessPolicyTests(unittest.TestCase):
    def test_direct_launch_inventory_and_isolation(self):
        launches = Counter()
        for source in BIN.rglob("*.py"):
            path = source.relative_to(BIN)
            if path.parts[0] == "lib":
                continue  # Upstream SDK is separately reviewed by AppInspect.
            tree = ast.parse(source.read_bytes())
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(node.module, "subprocess", path)
                if isinstance(node, ast.Import):
                    for entry in node.names:
                        if entry.name == "subprocess":
                            self.assertIsNone(entry.asname, path)
                if not isinstance(node, ast.Call) or not isinstance(
                    node.func, ast.Attribute
                ):
                    continue
                if not isinstance(node.func.value, ast.Name):
                    continue
                call = (node.func.value.id, node.func.attr)
                self.assertNotIn(call, {("os", "system"), ("os", "popen")}, path)
                if call[0] != "subprocess":
                    continue
                launches[path.as_posix(), call[1]] += 1
                options = {kw.arg: kw.value for kw in node.keywords}
                self.assertNotIn(None, options)
                self.assertTrue(
                    {"shell", "executable", "preexec_fn", "pass_fds"}.isdisjoint(
                        options
                    )
                )
                self.assertEqual(len(node.args), 1)
                argv = node.args[0]
                if call[1] == "run":
                    self.assertIsInstance(argv, ast.List)
                    self.assertEqual(
                        ast.unparse(argv.elts[0]), "str(home / 'bin/splunk')"
                    )
                    args = [ast.literal_eval(item) for item in argv.elts[1:]]
                    self.assertEqual(args[0], "btool")
                    self.assertIn("list", args)
                    self.assertEqual(ast.literal_eval(options["timeout"]), 3)
                    self.assertIs(ast.literal_eval(options["check"]), True)
                else:
                    self.assertEqual(call[1], "Popen")
                    base = argv.left if isinstance(argv, ast.BinOp) else argv
                    self.assertIsInstance(base, ast.List)
                    self.assertEqual(ast.unparse(base.elts[0]), "sys.executable")
                    self.assertEqual(ast.literal_eval(base.elts[1]), "-I")
                    self.assertIn("env", options)
                    self.assertIs(ast.literal_eval(options["close_fds"]), True)
                    self.assertEqual(ast.unparse(options["stdin"]), "subprocess.PIPE")
                    if path.name == "request_supervisor.py":
                        self.assertIs(
                            ast.literal_eval(options["start_new_session"]), True
                        )
        self.assertEqual(
            launches,
            {
                ("adm_cases_lib/request_supervisor.py", "Popen"): 1,
                ("adm_cases_lib/transport.py", "Popen"): 1,
                ("adm_cases_lib/splunk_host.py", "run"): 3,
                ("adm_baselines_lib/splunk_host.py", "run"): 2,
            },
        )
