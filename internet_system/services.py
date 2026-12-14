"""The system's parts, as services that live on hosts of the simulated internet and talk only over HTTP.

    System on an Agent            System on the Internet
    ------------------            ----------------------
    Planner (the processor)   ->  planner.sys.net   plans a goal and runs it by calling the other services
    Memory + skills (storage) ->  memory.sys.net    facts, working memory and the skill library
    Connectors (I/O)          ->  io.sys.net        echo connector and a file connector
    Bus / router              ->  bus.sys.net + the network itself (DNS, routers, TCP): every call goes through the bus
    Add-on hooks              ->  bus hooks (before / after each forwarded request)
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Callable, Optional
from urllib.parse import quote, urlsplit

from .net import Host, NetError
from .sim import SimError
from .web import (App, Headers, HttpClient, HttpServer, HttpTimeout, Request, Response, json_response, text_response)

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "host", "content-length", "proxy-connection"}
MAX_FACT = 2000
MAX_FILE = 128 * 1024
MAX_VALUE = 16 * 1024


# --------------------------------------------------------------------------------------------------------- memory
class MemoryService:
    """Working memory, long-term facts and the skill library (the storage part)."""

    def __init__(self, host: Host, port: int = 80):
        self.host = host
        self.working: dict[str, str] = {}
        self.facts: list[dict] = []
        self._next_id = 1
        self.skills: dict[str, tuple[str, Callable[[str], str]]] = {}
        self._register_builtin_skills()
        app = App()
        app.route("GET", "/health", self._health)
        app.route("GET", "/working", lambda r: json_response({"working": dict(sorted(self.working.items()))}))
        app.route("PUT", "/working/<key>", self._put_working)
        app.route("GET", "/working/<key>", self._get_working)
        app.route("DELETE", "/working/<key>", self._del_working)
        app.route("POST", "/facts", self._add_fact)
        app.route("GET", "/facts", self._search_facts)
        app.route("DELETE", "/facts/<fid>", self._del_fact)
        app.route("GET", "/skills", self._list_skills)
        app.route("POST", "/skills/<name>/run", self._run_skill)
        self.server = HttpServer(host, port, app, name="memory/1.0", max_body=MAX_VALUE * 2)

    # skills
    def register_skill(self, name: str, description: str, fn: Callable[[str], str]) -> None:
        key = name.strip().lower()
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", key):
            raise ValueError("bad skill name")
        if key in self.skills:
            raise ValueError(f"skill already registered: {name}")
        self.skills[key] = (description, fn)

    def _register_builtin_skills(self) -> None:
        reg = self.register_skill
        reg("echo", "Return the text unchanged.", lambda t: t)
        reg("upper", "Upper-case the text.", lambda t: t.upper())
        reg("lower", "Lower-case the text.", lambda t: t.lower())
        reg("reverse", "Reverse the text.", lambda t: t[::-1])
        reg("wordcount", "Count the words in the text.", lambda t: str(len(t.split())))
        reg("slug", "Make a URL slug from the text.", lambda t: re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-"))
        reg("sha256", "Hex sha256 of the text.", lambda t: hashlib.sha256(t.encode()).hexdigest())
        reg("remember", "Store the text as a long-term fact.", lambda t: f"remembered #{self._store(t, [])['id']}")
        reg("recall", "Look facts up by substring.", lambda t: "\n".join(f["text"] for f in self._find(t)) or "(nothing found)")

    # facts
    def _store(self, text: str, tags: list[str]) -> dict:
        fact = {"id": self._next_id, "text": text, "tags": tags}
        self._next_id += 1
        self.facts.append(fact)
        return fact

    def _find(self, q: str) -> list[dict]:
        needle = q.strip().lower()
        return [f for f in self.facts if not needle or needle in (f["text"] + " " + " ".join(f["tags"])).lower()]

    def _health(self, req: Request) -> Response:
        return json_response({"service": "memory", "ok": True, "facts": len(self.facts), "working": len(self.working),
                              "skills": len(self.skills)})

    def _put_working(self, req: Request, key: str) -> Response:
        if len(req.body) > MAX_VALUE:
            return text_response("value too large\n", 413)
        created = key not in self.working
        self.working[key] = req.text()
        return json_response({"key": key, "created": created}, 201 if created else 200)

    def _get_working(self, req: Request, key: str) -> Response:
        if key not in self.working:
            return text_response("no such key\n", 404)
        return text_response(self.working[key])

    def _del_working(self, req: Request, key: str) -> Response:
        if self.working.pop(key, None) is None:
            return text_response("no such key\n", 404)
        return Response(204)

    def _add_fact(self, req: Request) -> Response:
        text = req.text().strip()
        if not text:
            return text_response("empty fact\n", 400)
        if len(text) > MAX_FACT:
            return text_response("fact too long\n", 413)
        tags = [t.strip() for t in (req.headers.get("x-tags") or "").split(",") if t.strip()]
        return json_response(self._store(text, tags), 201)

    def _search_facts(self, req: Request) -> Response:
        return json_response({"facts": self._find(req.query.get("q", ""))})

    def _del_fact(self, req: Request, fid: str) -> Response:
        for f in self.facts:
            if str(f["id"]) == fid:
                self.facts.remove(f)
                return Response(204)
        return text_response("no such fact\n", 404)

    def _list_skills(self, req: Request) -> Response:
        return json_response({"skills": [{"name": n, "description": self.skills[n][0]} for n in sorted(self.skills)]})

    def _run_skill(self, req: Request, name: str) -> Response:
        entry = self.skills.get(name.lower())
        if entry is None:
            return text_response(f"unknown skill: {name}\n", 404)
        try:
            out = entry[1](req.text())
        except Exception as e:
            return json_response({"skill": name, "error": str(e)}, 422)
        return json_response({"skill": name.lower(), "output": out})


# --------------------------------------------------------------------------------------------------------------- io
def safe_path(path: str) -> Optional[str]:
    """A relative path of plain segments, or None."""
    if not path or len(path) > 200 or "\x00" in path or path.startswith("/") or "\\" in path:
        return None
    segs = path.split("/")
    if any(s in ("", ".", "..") for s in segs):
        return None
    return path


class IoService:
    """Connectors (the I/O part): an echo connector and an in-memory file connector."""

    def __init__(self, host: Host, port: int = 80):
        self.host = host
        self.files: dict[str, bytes] = {}
        app = App()
        app.route("GET", "/health", lambda r: json_response({"service": "io", "ok": True, "files": len(self.files)}))
        app.route("GET", "/connectors", lambda r: json_response({"connectors": ["echo", "file"]}))
        app.route("POST", "/echo", lambda r: json_response({"connector": "echo", "payload": r.text()}))
        app.route("GET", "/files", lambda r: json_response({"files": sorted(self.files)}))
        app.route("PUT", "/files/<path:rest>", self._write)
        app.route("GET", "/files/<path:rest>", self._read)
        app.route("DELETE", "/files/<path:rest>", self._delete)
        self.server = HttpServer(host, port, app, name="io/1.0", max_body=MAX_FILE * 2)

    def _write(self, req: Request, rest: str) -> Response:
        p = safe_path(rest)
        if p is None:
            return text_response("bad path\n", 400)
        if len(req.body) > MAX_FILE:
            return text_response("file too large\n", 413)
        created = p not in self.files
        self.files[p] = req.body
        return json_response({"path": p, "bytes": len(req.body), "created": created}, 201 if created else 200)

    def _read(self, req: Request, rest: str) -> Response:
        p = safe_path(rest)
        if p is None:
            return text_response("bad path\n", 400)
        if p not in self.files:
            return text_response("no such file\n", 404)
        return Response(200, Headers([("Content-Type", "text/plain; charset=utf-8")]), self.files[p])

    def _delete(self, req: Request, rest: str) -> Response:
        p = safe_path(rest)
        if p is None:
            return text_response("bad path\n", 400)
        if self.files.pop(p, None) is None:
            return text_response("no such file\n", 404)
        return Response(204)


# -------------------------------------------------------------------------------------------------------------- bus
@dataclass
class BusRoute:
    prefix: str
    upstream: str  # base url, e.g. http://memory.sys.net
    strip: bool = True
    stats: dict = field(default_factory=lambda: {"requests": 0, "upstream_errors": 0, "bytes_out": 0, "by_status": {}})


class BusHook:
    """Add-on interface: both methods optional.  before() may return a Response to answer instead of forwarding."""

    def before(self, req: Request, route: BusRoute) -> Optional[Response]:
        return None

    def after(self, req: Request, resp: Response, route: BusRoute) -> Optional[Response]:
        return None


class AuditHook(BusHook):
    def __init__(self) -> None:
        self.events: list[tuple] = []

    def before(self, req, route):
        self.events.append(("before", route.prefix, req.method, req.path))

    def after(self, req, resp, route):
        self.events.append(("after", route.prefix, req.method, req.path, resp.status))


class DenyHook(BusHook):
    """Refuse requests whose path matches a pattern (an access-control add-on)."""

    def __init__(self, pattern: str, status: int = 403):
        self.rx, self.status = re.compile(pattern), status

    def before(self, req, route):
        if self.rx.search(req.path):
            return text_response("blocked by bus policy\n", self.status)


class BusService:
    """Layer-7 router for the system.  Everything the planner does goes through here, and nothing else may reach the
    back-end services (the datacenter firewall only admits the bus)."""

    def __init__(self, host: Host, routes: list[BusRoute], port: int = 80, name: str = "bus.sys.net", timeout: int = 2500):
        self.host, self.name, self.timeout = host, name, timeout
        self.routes = sorted(routes, key=lambda r: -len(r.prefix))
        self.hooks: list[BusHook] = []
        self.client = HttpClient(host, timeout=timeout)
        self.stats = {"requests": 0, "no_route": 0, "loops": 0, "denied": 0}
        self.server = HttpServer(host, port, self._handle, name="bus/1.0", max_body=MAX_FILE * 2)

    def add_hook(self, hook: BusHook) -> None:
        self.hooks.append(hook)

    def _match(self, path: str) -> Optional[BusRoute]:
        for r in self.routes:
            if path == r.prefix or path.startswith(r.prefix + "/"):
                return r
        return None

    def _handle(self, req: Request):
        self.stats["requests"] += 1
        path = req.path
        if path == "/health":
            return json_response({"service": "bus", "ok": True})
        if path == "/bus/routes":
            return json_response({"routes": [{"prefix": r.prefix, "upstream": r.upstream, "strip": r.strip} for r in self.routes]})
        if path == "/bus/stats":
            return json_response({"bus": self.stats, "routes": {r.prefix: r.stats for r in self.routes}})
        route = self._match(path)
        if route is None:
            self.stats["no_route"] += 1
            return text_response("no route\n", 404)
        if self.name in (req.headers.get("via") or ""):
            self.stats["loops"] += 1
            return text_response("loop detected\n", 508)
        return self._forward(req, route)

    def _forward(self, req: Request, route: BusRoute):
        route.stats["requests"] += 1
        for hook in self.hooks:
            early = hook.before(req, route)
            if early is not None:
                self.stats["denied"] += 1
                self._count(route, early)
                return early
        parts = urlsplit(req.target)  # forward the raw (still percent-encoded) path, never the decoded one
        tail = parts.path[len(route.prefix):] if route.strip else parts.path
        url = route.upstream + (tail or "/") + (f"?{parts.query}" if parts.query else "")
        h = {k: v for k, v in req.headers.items() if k.lower() not in HOP_BY_HOP and k.lower() not in ("via", "x-forwarded-for", "user-agent")}
        h["Via"] = ", ".join(x for x in [req.headers.get("via"), f"1.1 {self.name}"] if x)
        h["X-Forwarded-For"] = ", ".join(x for x in [req.headers.get("x-forwarded-for"), req.peer[0]] if x)
        h["X-Bus-Route"] = route.prefix
        try:
            up = yield self.client.request(req.method, url, headers=h, body=req.body, follow_redirects=False)
        except HttpTimeout:
            route.stats["upstream_errors"] += 1
            resp = json_response({"error": "upstream timeout", "upstream": route.upstream}, 504)
        except (NetError, SimError) as e:
            route.stats["upstream_errors"] += 1
            resp = json_response({"error": "bad gateway", "detail": str(e), "upstream": route.upstream}, 502)
        else:
            resp = Response(up.status, Headers([(k, v) for k, v in up.headers.items() if k.lower() not in HOP_BY_HOP]), up.body)
            resp.headers.set("Via", f"1.1 {self.name}")
            resp.headers.set("X-Bus-Route", route.prefix)
        for hook in self.hooks:
            repl = hook.after(req, resp, route)
            if repl is not None:
                resp = repl
        self._count(route, resp)
        return resp

    def _count(self, route: BusRoute, resp: Response) -> None:
        route.stats["bytes_out"] += len(resp.body)
        route.stats["by_status"][resp.status] = route.stats["by_status"].get(resp.status, 0) + 1


# ----------------------------------------------------------------------------------------------------------- planner
@dataclass(frozen=True)
class Step:
    action: str
    args: dict = field(default_factory=dict)
    description: str = ""

    def to_json(self) -> dict:
        return {"action": self.action, "args": self.args, "description": self.description}


_SPLIT = re.compile(r"\s+(?:and\s+then|then)\s+", re.IGNORECASE)
_ECHO = re.compile(r"^(?:echo|say)\s+(.+)$", re.IGNORECASE)
_REMEMBER = re.compile(r"^(?:remember|store|memorize)\s+(.+)$", re.IGNORECASE)
_RECALL = re.compile(r"^(?:recall|remember\s+what|what do you know about|what about)\s+(.+)$", re.IGNORECASE)
_READ = re.compile(r"^(?:read(?:_file)?|open)\s+(.+)$", re.IGNORECASE)
_WRITE_TO = re.compile(r"^(?:write(?:_file)?)\s+(.+?)\s+to\s+(.+)$", re.IGNORECASE)
_WRITE_COLON = re.compile(r"^(?:write(?:_file)?)\s+(\S+)\s*[:]\s*(.+)$", re.IGNORECASE)
_LIST_SKILLS = re.compile(r"^(?:list\s+skills|skills(?:\s+list)?)$", re.IGNORECASE)
_LIST_CONNECTORS = re.compile(r"^(?:list\s+connectors|connectors(?:\s+list)?)$", re.IGNORECASE)
_RUN_SKILL = re.compile(r"^(?:run|use)\s+(?:skill\s+)?(\S+)(?:\s+(.*))?$", re.IGNORECASE)


def _clean(s: str) -> str:
    return s.strip().strip("\"'")


def plan_goal(goal: str, skill_names: list[str] = ()) -> list[Step]:
    """The rule-based planner: same goal forms as System on an Agent, mapped to calls on the other services."""
    names = [n.lower() for n in skill_names]
    text = goal.strip()
    if not text:
        return [Step("system.noop", {}, "empty goal")]
    return [_clause(p.strip(), names) for p in _SPLIT.split(text) if p.strip()]


def _clause(c: str, names: list[str]) -> Step:
    if _LIST_SKILLS.match(c):
        return Step("system.list_skills", {}, "list registered skills")
    if _LIST_CONNECTORS.match(c):
        return Step("system.list_connectors", {}, "list registered connectors")
    if m := _ECHO.match(c):
        t = _clean(m.group(1))
        return Step("connector.send", {"connector": "echo", "payload": t}, f'send "{t}" through the echo connector')
    if m := _RECALL.match(c):
        q = _clean(m.group(1))
        return Step("memory.recall", {"query": q}, f'recall facts matching "{q}"')
    if m := _REMEMBER.match(c):
        f = _clean(m.group(1))
        return Step("memory.remember", {"fact": f}, f'remember "{f}"')
    if m := _WRITE_TO.match(c):
        content, path = _clean(m.group(1)), _clean(m.group(2))
        return Step("connector.call", {"connector": "file", "method": "write", "path": path, "content": content}, f"write to {path}")
    if m := _WRITE_COLON.match(c):
        path, content = _clean(m.group(1)), _clean(m.group(2))
        return Step("connector.call", {"connector": "file", "method": "write", "path": path, "content": content}, f"write to {path}")
    if m := _READ.match(c):
        path = _clean(m.group(1))
        return Step("connector.call", {"connector": "file", "method": "read", "path": path}, f"read {path}")
    if m := _RUN_SKILL.match(c):
        args = {"name": m.group(1)}
        if (m.group(2) or "").strip():
            args["text"] = m.group(2).strip()
        return Step("skill.run", args, f"run skill {m.group(1)}")
    head, _, rest = c.partition(" ")
    if head.lower() in names:
        args = {"name": head.lower()}
        if rest.strip():
            args["text"] = rest.strip()
        return Step("skill.run", args, f"run skill {head.lower()}")
    return Step("connector.send", {"connector": "echo", "payload": c}, f'send "{c}" through the echo connector')


class StepFailed(Exception):
    pass


class PlannerService:
    """The processor: turns a goal into steps and runs them by calling the other services through the bus."""

    def __init__(self, host: Host, bus_url: str = "http://bus.sys.net", port: int = 80, timeout: int = 5000):
        self.host, self.bus = host, bus_url.rstrip("/")
        self.client = HttpClient(host, timeout=timeout)
        self.stats = {"plans": 0, "runs": 0, "steps_ok": 0, "steps_failed": 0}
        self.last_peer: Optional[tuple] = None
        app = App()
        app.route("GET", "/", lambda r: Response(302, Headers([("Location", "/status")])))
        app.route("GET", "/health", lambda r: json_response({"service": "planner", "ok": True}))
        app.route("GET", "/status", self._status)
        app.route("POST", "/plan", self._plan)
        app.route("POST", "/run", self._run)
        self.server = HttpServer(host, port, app, name="planner/1.0", max_body=MAX_FILE)

    @staticmethod
    def _goal(req: Request) -> str:
        if "json" in (req.headers.get("content-type") or ""):
            data = req.json()
            if not isinstance(data, dict) or not isinstance(data.get("goal"), str):
                raise ValueError("JSON body must be an object with a string 'goal'")
            return data["goal"]
        return req.text()

    def _plan(self, req: Request) -> Response:
        try:
            goal = self._goal(req)
        except ValueError as e:
            return text_response(f"{e}\n", 400)
        names = [n for n in req.query.get("skills", "").split(",") if n]
        self.stats["plans"] += 1
        return json_response({"goal": goal, "source": "rules", "plan": [s.to_json() for s in plan_goal(goal, names)]})

    def _status(self, req: Request):
        self.last_peer = req.peer
        parts = {}
        for name, path in (("bus", "/health"), ("memory", "/memory/health"), ("io", "/io/health")):
            try:
                r = yield self.client.get(self.bus + path)
                parts[name] = r.json() if r.ok else {"ok": False, "status": r.status}
            except (NetError, SimError, ValueError) as e:
                parts[name] = {"ok": False, "error": str(e)}
        parts["planner"] = {"service": "planner", "ok": True}
        return json_response({"ok": all(p.get("ok") for p in parts.values()), "parts": parts})

    def _run(self, req: Request):
        self.last_peer = req.peer
        try:
            goal = self._goal(req)
        except ValueError as e:
            return text_response(f"{e}\n", 400)
        self.stats["runs"] += 1
        names: list[str] = []
        try:
            r = yield self.client.get(self.bus + "/skills")
            if r.ok:
                names = [s["name"] for s in r.json()["skills"]]
        except (NetError, SimError, ValueError, KeyError):
            pass  # planning does not depend on the skill list; a step that needs it will report the failure
        steps = plan_goal(goal, names)
        results, error = [], None
        for st in steps:
            try:
                out = yield from self._exec(st)
                results.append({"action": st.action, "ok": True, "output": out})
                self.stats["steps_ok"] += 1
            except StepFailed as e:
                results.append({"action": st.action, "ok": False, "output": str(e)})
                self.stats["steps_failed"] += 1
                error = str(e)
                break
            except (NetError, SimError) as e:
                self.stats["steps_failed"] += 1
                return json_response({"goal": goal, "error": f"{st.action}: {e}", "plan": [s.to_json() for s in steps],
                                      "results": results, "ok": False}, 502)
        body = {"goal": goal, "source": "rules", "plan": [s.to_json() for s in steps], "results": results,
                "ok": error is None, "output": "\n".join(r["output"] for r in results)}
        if error:
            body["error"] = error
        return json_response(body)

    def _call(self, method: str, path: str, body: bytes | str = b"", headers: Optional[dict] = None):
        resp = yield self.client.request(method, self.bus + path, headers=headers or {}, body=body, follow_redirects=False)
        if not resp.ok:
            raise StepFailed(f"{method} {path} -> {resp.status} {resp.text().strip()[:120]}")
        return resp

    def _exec(self, st: Step):
        a = st.action
        if a == "system.noop":
            return "(nothing to do)"
        if a == "system.list_skills":
            r = yield from self._call("GET", "/skills")
            return ", ".join(s["name"] for s in r.json()["skills"])
        if a == "system.list_connectors":
            r = yield from self._call("GET", "/io/connectors")
            return ", ".join(r.json()["connectors"])
        if a == "connector.send":
            r = yield from self._call("POST", "/io/echo", st.args["payload"])
            return r.json()["payload"]
        if a == "memory.remember":
            r = yield from self._call("POST", "/memory/facts", st.args["fact"])
            return f'remembered #{r.json()["id"]}: {st.args["fact"]}'
        if a == "memory.recall":
            r = yield from self._call("GET", "/memory/facts?q=" + quote(st.args["query"]))
            facts = r.json()["facts"]
            return "\n".join(f["text"] for f in facts) if facts else "(nothing found)"
        if a == "connector.call":
            path = "/io/files/" + quote(st.args["path"], safe="/")
            if st.args["method"] == "write":
                r = yield from self._call("PUT", path, st.args["content"])
                return f'wrote {r.json()["bytes"]} bytes to {st.args["path"]}'
            r = yield from self._call("GET", path)
            return r.text()
        if a == "skill.run":
            r = yield from self._call("POST", "/skills/" + quote(st.args["name"]) + "/run", st.args.get("text", ""))
            return r.json()["output"]
        raise StepFailed(f"unknown action {a}")


# ---------------------------------------------------------------------------------------------------- static website
class StaticSite:
    """A plain web server for the 'shop.com' side of the internet: apex redirects to www (used by the redirect checks)."""

    def __init__(self, host: Host, domain: str, port: int = 80):
        self.domain = domain
        self.server = HttpServer(host, port, self._handle, name="shopd/1.0")

    def _handle(self, req: Request) -> Response:
        hostname = (req.headers.get("host") or "").split(":")[0].lower()
        if hostname == self.domain:
            return Response(301, Headers([("Location", f"http://www.{self.domain}{req.target}")]))
        if req.path == "/":
            return text_response(f"welcome to {self.domain}\n", content_type="text/html; charset=utf-8")
        return text_response("not found\n", 404)
