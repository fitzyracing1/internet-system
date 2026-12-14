import contextlib
import io
import json
import os
import tempfile
import unittest

from internet_system.cli import main

from .helpers import SimCase


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class CliTests(SimCase):
    def test_run_prints_plan_and_output(self):
        code, out, _ = run("run", "echo hello then remember sky is blue then recall sky")
        self.assertEqual(code, 0)
        self.assertIn("1. connector.send", out)
        self.assertIn("remembered #1: sky is blue", out)
        self.assertIn("packets over", out)

    def test_run_accepts_a_multiword_goal_without_quotes(self):
        code, out, _ = run("run", "echo", "hello", "world")
        self.assertEqual(code, 0)
        self.assertIn("  hello world", out)

    def test_run_json(self):
        code, out, _ = run("run", "--json", "echo", "x")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["output"], "x")

    def test_failing_goal_exit_code_and_message(self):
        code, out, err = run("run", "read nothing.txt")
        self.assertEqual(code, 1)
        self.assertIn("failed:", err)

    def test_run_trace_prints_packets(self):
        code, out, _ = run("run", "--trace", "5", "echo", "x")
        self.assertEqual(code, 0)
        self.assertIn("udp 192.168.1.10", out)

    def test_loss_and_seed_options(self):
        code, out, _ = run("--loss", "0.02", "--seed", "3", "run", "echo", "lossy")
        self.assertEqual(code, 0)
        self.assertIn("lossy", out)

    def test_invalid_loss_is_rejected(self):
        code, _, err = run("--loss", "2", "run", "echo", "x")
        self.assertEqual(code, 2)
        self.assertIn("--loss", err)

    def test_dig(self):
        code, out, _ = run("dig", "agent.sys.net")
        self.assertEqual(code, 0)
        self.assertIn("CNAME\twww.sys.net", out)
        self.assertIn("203.0.113.11", out)

    def test_dig_types_and_nxdomain(self):
        self.assertIn("system-on-the-internet", run("dig", "_system.sys.net", "TXT")[1])
        code, out, _ = run("dig", "nothing.sys.net")
        self.assertEqual(code, 1)
        self.assertIn("NXDOMAIN", out)

    def test_ping_by_name(self):
        code, out, _ = run("ping", "planner.sys.net")
        self.assertEqual(code, 0)
        self.assertIn("reply from 203.0.113.11", out)
        self.assertIn("ttl=60", out)

    def test_ping_unknown_name(self):
        code, _, err = run("ping", "nothing.sys.net")
        self.assertEqual(code, 1)
        self.assertIn("NXDOMAIN", err)

    def test_traceroute(self):
        code, out, _ = run("traceroute", "planner.sys.net")
        self.assertEqual(code, 0)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith(" ")]), 5)
        self.assertIn("192.168.1.1", out)

    def test_get_follows_redirects_and_prints_headers(self):
        code, out, _ = run("get", "http://shop.com/")
        self.assertEqual(code, 0)
        self.assertIn("301 http://www.shop.com/", out)
        self.assertIn("HTTP 200 http://www.shop.com/", out)
        self.assertIn("welcome to shop.com", out)

    def test_get_404_exit_code(self):
        self.assertEqual(run("get", "http://planner.sys.net/nope")[0], 1)

    def test_get_https_is_an_error(self):
        code, _, err = run("get", "https://planner.sys.net/")
        self.assertEqual(code, 2)
        self.assertIn("TLS", err)

    def test_topology(self):
        code, out, _ = run("topology")
        self.assertEqual(code, 0)
        self.assertIn("dc-front", out)
        self.assertIn("(private, NAT)", out)
        self.assertIn("isp-r", out)

    def test_demo_command_writes_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = run("demo", "--outdir", d)
            self.assertEqual(code, 0)
            self.assertIn("checks passed", out)
            self.assertTrue(os.path.exists(os.path.join(d, "wire_sample.txt")))

    def test_missing_command_is_an_error(self):
        self.assertEqual(run()[0], 2)
        self.assertEqual(run("bogus")[0], 2)


if __name__ == "__main__":
    unittest.main()
