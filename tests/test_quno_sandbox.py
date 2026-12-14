import ast
import pathlib
import re
import unittest

from internet_system.offline import offline_guard
from internet_system.quno import UrllibTransport
from internet_system.quno.transport import TransportError, _NoRedirect, check_url
from tests.helpers import SimCase

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORE = sorted((ROOT / "internet_system").glob("*.py"))
QUNO = sorted((ROOT / "internet_system" / "quno").glob("*.py"))


def imports(path):
    out = []
    for n in ast.walk(ast.parse(path.read_text())):
        if isinstance(n, ast.Import):
            out += [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom):
            out.append(("." * n.level) + (n.module or ""))
    return out


class IsolationTests(unittest.TestCase):
    def test_core_never_imports_quno_except_the_cli_dispatch(self):
        for p in CORE:
            hits = [i for i in imports(p) if "quno" in i]
            if p.name == "cli.py":
                self.assertEqual(hits, [".quno.cli"])
            else:
                self.assertEqual(hits, [], p.name)

    def test_cli_imports_quno_lazily(self):
        tree = ast.parse((ROOT / "internet_system" / "cli.py").read_text())
        top = [n for n in tree.body if isinstance(n, ast.ImportFrom) and "quno" in (n.module or "")]
        self.assertEqual(top, [])

    def test_only_transport_opens_sockets(self):
        net = {"urllib.request", "http.client", "socket", "ssl", "requests", "httpx", "aiohttp"}
        for p in QUNO:
            bad = net & set(imports(p))
            if p.name == "transport.py":
                self.assertEqual(bad, {"urllib.request"})
            else:
                self.assertEqual(bad, set(), p.name)

    def test_third_party_imports_only_eth_account_and_lazily(self):
        std = {"__future__", "base64", "json", "re", "secrets", "time", "dataclasses", "decimal", "typing", "os",
               "threading", "collections", "argparse", "sys", "urllib.request", "urllib.error", "urllib.parse"}
        for p in QUNO:
            tree = ast.parse(p.read_text())
            for n in tree.body:   # module level only
                names = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                        [n.module or ""] if isinstance(n, ast.ImportFrom) and n.level == 0 else []
                for name in names:
                    self.assertTrue(name in std or name.startswith("."), "%s imports %s at module level" % (p.name, name))

    def test_no_key_shaped_literals_in_repo(self):
        rx = re.compile(r"\b(0x)?[0-9a-fA-F]{64}\b")
        for p in list((ROOT / "internet_system").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")) + \
                list((ROOT / "tests" / "fixtures").glob("*.json")) + list((ROOT / "live_tests").glob("*.py")) + \
                [ROOT / "README.md"]:
            self.assertIsNone(rx.search(p.read_text()), "64-hex literal in %s" % p)

    def test_the_key_env_var_is_read_in_exactly_one_place(self):
        hits = [p.name for p in QUNO if "environ" in p.read_text() and p.name not in ("policy.py", "cli.py")]
        self.assertEqual(hits, ["signer.py"])

    def test_no_prints_in_library_modules(self):
        for p in QUNO:
            if p.name in ("cli.py", "__main__.py"):
                continue
            self.assertNotIn("print(", p.read_text(), p.name)

    def test_no_file_writes_except_the_activity_log(self):
        for p in QUNO:
            t = p.read_text()
            if p.name == "ledger.py":
                continue
            self.assertNotIn("open(", t.replace("urlopen(", "").replace("opener.open(", "").replace("os.path.exists(", ""), p.name)

    def test_no_wallet_address_literal_of_the_seller(self):
        # the seller's payTo is read from the live 402 at run time; it is never written into this repo
        rx = re.compile(r"0x[0-9a-fA-F]{40}")
        allowed = {"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".lower(), "0x036CbD53842c5426634e7929541eC2318f3dCF7e".lower(),
                   "0x" + "22" * 20, "0x" + "11" * 20, "0x" + "33" * 20, "0x" + "44" * 20, "0x" + "ab" * 20}
        for p in list((ROOT / "internet_system").rglob("*.py")) + list((ROOT / "tests").rglob("*")) + [ROOT / "README.md"]:
            if p.is_file() and p.suffix in (".py", ".json", ".md"):
                for m in rx.findall(p.read_text()):
                    self.assertIn(m.lower(), allowed, "%s contains address %s" % (p.name, m))


class TransportTests(SimCase):
    def test_https_only(self):
        for u in ("http://quno-production.up.railway.app/", "ftp://quno-production.up.railway.app/", "file:///etc/passwd"):
            with self.assertRaises(TransportError):
                check_url(u, ["quno-production.up.railway.app"])

    def test_localhost_http_allowed(self):
        check_url("http://localhost:8000/x", ["localhost"])

    def test_host_allow_list(self):
        with self.assertRaises(TransportError):
            check_url("https://evil.example/x", ["quno-production.up.railway.app"])

    def test_lookalike_host_refused(self):
        with self.assertRaises(TransportError):
            check_url("https://quno-production.up.railway.app.evil.example/x", ["quno-production.up.railway.app"])

    def test_credentials_in_url_refused(self):
        with self.assertRaises(TransportError):
            check_url("https://user:pw@quno-production.up.railway.app/x", ["quno-production.up.railway.app"])

    def test_no_redirects(self):
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.example/"))

    def test_real_transport_hits_the_offline_guard_not_the_internet(self):
        # inside the guard any socket attempt is blocked: proves the unit suite never touches the network
        t = UrllibTransport(["quno-production.up.railway.app"])
        with offline_guard() as g:
            with self.assertRaises(TransportError):
                t.get("https://quno-production.up.railway.app/v1/catalog")
        self.assertTrue(g.attempts)
        g.attempts.clear()

    def test_refused_url_makes_no_socket_attempt(self):
        t = UrllibTransport(["quno-production.up.railway.app"])
        with self.assertRaises(TransportError):
            t.get("https://evil.example/")
        self.assertEqual(self.guard.attempts, [])


if __name__ == "__main__":
    unittest.main()
