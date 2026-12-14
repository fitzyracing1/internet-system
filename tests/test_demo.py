import ast
import os
import pathlib
import socket
import tempfile
import unittest

from internet_system.demo import main, run_demo
from internet_system.offline import RealNetworkAccess, offline_guard

PKG = pathlib.Path(__file__).resolve().parent.parent / "internet_system"


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = []
        cls.tmp = tempfile.TemporaryDirectory()
        cls.res = run_demo(cls.tmp.name, out=cls.lines.append)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_check_passes(self):
        self.assertEqual(self.res["failed"], [])
        self.assertTrue(self.lines[-1].endswith("checks passed"))
        self.assertEqual(self.lines[-1], f"{self.res['checks']}/{self.res['checks']} checks passed")

    def test_the_demo_has_at_least_fifty_steps(self):
        self.assertGreaterEqual(self.res["checks"], 50)

    def test_steps_are_numbered_without_gaps(self):
        nums = [int(l[1:l.index("]")]) for l in self.lines if l.startswith("[")]
        self.assertEqual(nums, list(range(1, len(nums) + 1)))

    def test_no_failures_in_the_log(self):
        self.assertFalse([l for l in self.lines if "FAIL" in l])

    def test_wire_sample_artifact(self):
        text = open(os.path.join(self.tmp.name, "wire_sample.txt")).read()
        self.assertIn("[SYN]", text)
        self.assertIn("POST /run HTTP/1.1", text)
        self.assertIn("198.51.100.2", text)  # the NAT address appears on the datacenter side

    def test_the_demo_is_deterministic_text_for_text(self):
        again = []
        with tempfile.TemporaryDirectory() as d:
            run_demo(d, out=again.append)
        self.assertEqual(again, self.lines)

    def test_main_returns_zero(self):
        import contextlib
        import io
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(main([d]), 0)
        self.assertIn("checks passed", buf.getvalue())


class OfflineGuardTests(unittest.TestCase):
    def test_sockets_are_blocked_inside_the_guard(self):
        with offline_guard() as g:
            with self.assertRaises(RealNetworkAccess):
                socket.socket()
            with self.assertRaises(RealNetworkAccess):
                socket.create_connection(("127.0.0.1", 9))
            with self.assertRaises(RealNetworkAccess):
                socket.getaddrinfo("example.com", 80)
            with self.assertRaises(RealNetworkAccess):
                socket.gethostbyname("example.com")
        self.assertEqual(g.attempts, ["socket", "create_connection", "getaddrinfo", "gethostbyname"])

    def test_sockets_work_again_afterwards(self):
        real = socket.socket
        with offline_guard():
            self.assertIsNot(socket.socket, real)
        self.assertIs(socket.socket, real)
        s = socket.socket()
        s.close()

    def test_guard_restores_on_error(self):
        real = socket.socket
        with self.assertRaises(ValueError):
            with offline_guard():
                raise ValueError("boom")
        self.assertIs(socket.socket, real)

    def test_a_clean_run_records_no_attempts(self):
        from internet_system.world import build_world
        with offline_guard() as g:
            build_world().run("echo no network")
        self.assertEqual(g.attempts, [])


class StaticSandboxTests(unittest.TestCase):
    FORBIDDEN = {"socket", "ssl", "asyncio", "subprocess", "requests", "aiohttp", "urllib3", "ftplib", "smtplib", "telnetlib", "xmlrpc"}

    def imports(self, path):
        tree = ast.parse(path.read_text())
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                found.add(node.module)
        return found

    def test_no_module_imports_real_networking(self):
        for f in PKG.glob("*.py"):
            if f.name == "offline.py":
                continue  # the guard has to import socket to disable it
            mods = {m.split(".")[0] for m in self.imports(f)} | {m for m in self.imports(f)}
            self.assertFalse(mods & self.FORBIDDEN, f"{f.name} imports {mods & self.FORBIDDEN}")
            self.assertNotIn("urllib.request", mods, f.name)
            self.assertNotIn("http.client", mods, f.name)
            self.assertNotIn("http.server", mods, f.name)

    def test_standard_library_only(self):
        std = set(__import__("sys").stdlib_module_names)
        for f in PKG.glob("*.py"):
            for m in self.imports(f):
                self.assertIn(m.split(".")[0], std, f"{f.name} imports non-stdlib {m}")

    def test_no_secret_material_or_wallet_words(self):
        for f in list(PKG.glob("*.py")):
            text = f.read_text().lower()
            for word in ("private_key", "api_key", "password", "wallet", "mnemonic", "seed phrase", "os.environ", "getenv"):
                self.assertNotIn(word, text, f"{f.name} mentions {word}")

    def test_no_filesystem_writes_in_the_library(self):
        for f in PKG.glob("*.py"):
            if f.name in ("demo.py", "cli.py"):
                continue  # only the demo writes its artifact file
            self.assertNotIn("open(", f.read_text(), f.name)


if __name__ == "__main__":
    unittest.main()
