"""End-to-end: launch `python -m acltd_mcp` as a subprocess and talk MCP over stdio."""
import json
import os
import sys
import unittest

from mcp import Client, StdioServerParameters

import refhelpers
from test_mcp_server import Human, _payload

MCP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class StdioSmokeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.m = refhelpers.Mission()
        self.addCleanup(self.m.cleanup)

    def params(self, *extra):
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([MCP_DIR, env.get("PYTHONPATH", "")])
        env.pop("ACLTD_REF_KEY_FILE", None)
        args = ["-m", "acltd_mcp", "--ledger", self.m.ledger, "--state-dir", self.m.state_dir,
                "--witness-db", self.m.witness_db, "--mission-id", "ref-demo", *extra]
        return StdioServerParameters(command=sys.executable, args=args, env=env, cwd=MCP_DIR)

    async def test_stdio_server_gated_checkpoint_then_read_only_status(self):
        async with Client(self.params("--key-file", self.m.key_file),
                          elicitation_callback=Human()) as c:
            tools = sorted(t.name for t in (await c.list_tools()).tools)
            self.assertEqual(len(tools), 3)
            r = _payload(await c.call_tool("acltd_write_checkpoint", {"state": refhelpers.state()}))
            self.assertTrue(r["ok"], r)
            status = json.loads((await c.read_resource("acltd://recovery/status")).contents[0].text)
            self.assertTrue(status["ok"], status)
            self.assertEqual(status["external_action_allowed"], 0)
        # Same files, same key, verified in this process: the server wrote a valid set.
        self.assertTrue(self.m.adapter.restore()["ok"])

    def test_stdio_server_refuses_to_start_without_key(self):
        import subprocess
        p = self.params()  # no --key-file, no env
        out = subprocess.run([p.command, *p.args], env=p.env, cwd=p.cwd, capture_output=True,
                             text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(out.returncode, 2)
        self.assertIn("fail_closed", out.stderr)
