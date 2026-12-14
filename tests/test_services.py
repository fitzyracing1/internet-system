import hashlib
import json
import unittest

from internet_system.net import Internet
from internet_system.services import (AuditHook, BusHook, BusRoute, DenyHook, IoService, MemoryService, plan_goal, safe_path)
from internet_system.web import Headers, Request, Response, text_response
from internet_system.world import build_world

from .helpers import SimCase


def call(svc, method, path, body=b"", headers=None):
    if isinstance(body, str):
        body = body.encode()
    return svc.server.handler(Request(method, path, Headers((headers or {}).items()), body))


def memory():
    return MemoryService(Internet().host("m"))


def io():
    return IoService(Internet().host("i"))


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.m = memory()

    def test_health(self):
        self.assertEqual(call(self.m, "GET", "/health").json(), {"facts": 0, "ok": True, "service": "memory", "skills": 9, "working": 0})

    def test_working_memory_crud(self):
        self.assertEqual(call(self.m, "PUT", "/working/k", "v1").status, 201)
        self.assertEqual(call(self.m, "PUT", "/working/k", "v2").status, 200)
        self.assertEqual(call(self.m, "GET", "/working/k").text(), "v2")
        self.assertEqual(call(self.m, "GET", "/working").json(), {"working": {"k": "v2"}})
        self.assertEqual(call(self.m, "DELETE", "/working/k").status, 204)
        self.assertEqual(call(self.m, "GET", "/working/k").status, 404)
        self.assertEqual(call(self.m, "DELETE", "/working/k").status, 404)

    def test_working_value_limit(self):
        self.assertEqual(call(self.m, "PUT", "/working/big", b"x" * (16 * 1024 + 1)).status, 413)

    def test_facts_get_increasing_ids(self):
        a = call(self.m, "POST", "/facts", "first")
        b = call(self.m, "POST", "/facts", "second")
        self.assertEqual((a.status, a.json()["id"], b.json()["id"]), (201, 1, 2))

    def test_empty_and_oversized_facts(self):
        self.assertEqual(call(self.m, "POST", "/facts", "   ").status, 400)
        self.assertEqual(call(self.m, "POST", "/facts", "x" * 2001).status, 413)
        self.assertEqual(call(self.m, "GET", "/facts").json(), {"facts": []})

    def test_search_is_case_insensitive_substring(self):
        for t in ("The Sky is blue", "grass is green", "SKYLINE"):
            call(self.m, "POST", "/facts", t)
        got = call(self.m, "GET", "/facts?q=sky").json()["facts"]
        self.assertEqual([f["text"] for f in got], ["The Sky is blue", "SKYLINE"])

    def test_empty_query_lists_everything(self):
        call(self.m, "POST", "/facts", "a")
        call(self.m, "POST", "/facts", "b")
        self.assertEqual(len(call(self.m, "GET", "/facts?q=").json()["facts"]), 2)

    def test_tags_are_stored_and_searchable(self):
        r = call(self.m, "POST", "/facts", "tagged", {"X-Tags": "color, sky ,"})
        self.assertEqual(r.json()["tags"], ["color", "sky"])
        self.assertEqual(len(call(self.m, "GET", "/facts?q=color").json()["facts"]), 1)

    def test_delete_fact(self):
        call(self.m, "POST", "/facts", "gone")
        self.assertEqual(call(self.m, "DELETE", "/facts/1").status, 204)
        self.assertEqual(call(self.m, "DELETE", "/facts/1").status, 404)
        self.assertEqual(call(self.m, "GET", "/facts").json(), {"facts": []})

    def test_builtin_skill_list_is_sorted(self):
        names = [s["name"] for s in call(self.m, "GET", "/skills").json()["skills"]]
        self.assertEqual(names, sorted(names))
        self.assertEqual(set(names), {"echo", "lower", "recall", "remember", "reverse", "sha256", "slug", "upper", "wordcount"})

    def test_builtin_skills_compute(self):
        cases = {"echo": ("a b", "a b"), "upper": ("abc", "ABC"), "lower": ("ABC", "abc"), "reverse": ("abc", "cba"),
                 "wordcount": ("one two  three", "3"), "slug": ("Hello, World! 2026", "hello-world-2026"),
                 "sha256": ("abc", hashlib.sha256(b"abc").hexdigest())}
        for name, (inp, want) in cases.items():
            with self.subTest(name):
                self.assertEqual(call(self.m, "POST", f"/skills/{name}/run", inp).json()["output"], want)

    def test_skill_names_are_case_insensitive(self):
        self.assertEqual(call(self.m, "POST", "/skills/UPPER/run", "x").json()["output"], "X")

    def test_unknown_skill_is_404(self):
        self.assertEqual(call(self.m, "POST", "/skills/nope/run", "x").status, 404)

    def test_remember_and_recall_skills_use_the_fact_store(self):
        self.assertEqual(call(self.m, "POST", "/skills/remember/run", "water is wet").json()["output"], "remembered #1")
        self.assertEqual(call(self.m, "POST", "/skills/recall/run", "water").json()["output"], "water is wet")
        self.assertEqual(call(self.m, "POST", "/skills/recall/run", "zzz").json()["output"], "(nothing found)")

    def test_registering_custom_skills(self):
        self.m.register_skill("shout", "Shout it.", lambda t: t.upper() + "!")
        self.assertEqual(call(self.m, "POST", "/skills/shout/run", "hey").json()["output"], "HEY!")
        with self.assertRaises(ValueError):
            self.m.register_skill("shout", "dup", lambda t: t)
        with self.assertRaises(ValueError):
            self.m.register_skill("Bad Name", "x", lambda t: t)

    def test_a_failing_skill_is_a_422_not_a_crash(self):
        self.m.register_skill("bad", "Always fails.", lambda t: 1 / 0)
        r = call(self.m, "POST", "/skills/bad/run", "x")
        self.assertEqual(r.status, 422)
        self.assertIn("division", r.json()["error"])

    def test_wrong_methods(self):
        self.assertEqual(call(self.m, "GET", "/skills/upper/run").status, 405)
        self.assertEqual(call(self.m, "PUT", "/facts").status, 405)


class SafePathTests(unittest.TestCase):
    def test_accepts_plain_relative_paths(self):
        for p in ("a", "a/b", "notes/2026/dec.txt", "a b/c", "x.y.z"):
            self.assertEqual(safe_path(p), p)

    def test_rejects_everything_else(self):
        for p in ("", "/abs", "../x", "a/../b", "a/./b", "a//b", "a/", "a\\b", "a\x00b", "x" * 201, "..", "."):
            with self.subTest(p=p):
                self.assertIsNone(safe_path(p))


class IoTests(unittest.TestCase):
    def setUp(self):
        self.s = io()

    def test_connectors_and_echo(self):
        self.assertEqual(call(self.s, "GET", "/connectors").json(), {"connectors": ["echo", "file"]})
        self.assertEqual(call(self.s, "POST", "/echo", "hi there").json(), {"connector": "echo", "payload": "hi there"})

    def test_write_read_list_delete(self):
        r = call(self.s, "PUT", "/files/a/b.txt", "data")
        self.assertEqual((r.status, r.json()), (201, {"bytes": 4, "created": True, "path": "a/b.txt"}))
        self.assertEqual(call(self.s, "PUT", "/files/a/b.txt", "more").status, 200)
        self.assertEqual(call(self.s, "GET", "/files/a/b.txt").text(), "more")
        call(self.s, "PUT", "/files/c.txt", "")
        self.assertEqual(call(self.s, "GET", "/files").json(), {"files": ["a/b.txt", "c.txt"]})
        self.assertEqual(call(self.s, "DELETE", "/files/a/b.txt").status, 204)
        self.assertEqual(call(self.s, "GET", "/files/a/b.txt").status, 404)
        self.assertEqual(call(self.s, "DELETE", "/files/a/b.txt").status, 404)

    def test_traversal_attempts_are_refused_on_every_verb(self):
        for path in ("/files/../secret", "/files/a/../../b", "/files/a//b", "/files/./x", "/files/a/."):
            for verb in ("PUT", "GET", "DELETE"):
                with self.subTest(path=path, verb=verb):
                    self.assertEqual(call(self.s, verb, path, "x").status, 400)
        self.assertEqual(self.s.files, {})

    def test_size_limit(self):
        self.assertEqual(call(self.s, "PUT", "/files/ok", b"x" * (128 * 1024)).status, 201)
        self.assertEqual(call(self.s, "PUT", "/files/big", b"x" * (128 * 1024 + 1)).status, 413)
        self.assertNotIn("big", self.s.files)

    def test_binary_content_is_preserved(self):
        blob = bytes(range(256))
        call(self.s, "PUT", "/files/bin", blob)
        self.assertEqual(call(self.s, "GET", "/files/bin").body, blob)

    def test_percent_encoded_traversal_is_decoded_then_refused(self):
        self.assertEqual(call(self.s, "PUT", "/files/%2e%2e/x", "x").status, 400)


class PlanTests(unittest.TestCase):
    def actions(self, goal, skills=()):
        return [s.action for s in plan_goal(goal, list(skills))]

    def test_every_goal_form(self):
        table = {
            "echo hello": ["connector.send"], "say hi": ["connector.send"],
            "remember the sky is blue": ["memory.remember"], "store x": ["memory.remember"], "memorize x": ["memory.remember"],
            "recall sky": ["memory.recall"], "what do you know about cats": ["memory.recall"], "what about dogs": ["memory.recall"],
            "remember what sky": ["memory.recall"],
            "read a.txt": ["connector.call"], "open a.txt": ["connector.call"], "read_file a.txt": ["connector.call"],
            "write hi to a.txt": ["connector.call"], "write a.txt: hi": ["connector.call"], "write_file a.txt: hi": ["connector.call"],
            "list skills": ["system.list_skills"], "skills": ["system.list_skills"], "skills list": ["system.list_skills"],
            "list connectors": ["system.list_connectors"], "connectors": ["system.list_connectors"],
            "run upper abc": ["skill.run"], "use skill upper abc": ["skill.run"],
            "something else entirely": ["connector.send"],
        }
        for goal, want in table.items():
            with self.subTest(goal):
                self.assertEqual(self.actions(goal), want)

    def test_echo_arguments_and_quote_stripping(self):
        (s,) = plan_goal('echo "hello world"')
        self.assertEqual(s.args, {"connector": "echo", "payload": "hello world"})
        (s,) = plan_goal("say 'single'")
        self.assertEqual(s.args["payload"], "single")

    def test_write_forms_capture_path_and_content(self):
        (a,) = plan_goal("write hello there to notes/a.txt")
        (b,) = plan_goal("write notes/a.txt: hello there")
        self.assertEqual(a.args, b.args)
        self.assertEqual((a.args["path"], a.args["content"], a.args["method"]), ("notes/a.txt", "hello there", "write"))

    def test_then_and_and_then_split_steps(self):
        self.assertEqual(self.actions("echo a then remember b and then recall b"), ["connector.send", "memory.remember", "memory.recall"])

    def test_keywords_are_case_insensitive(self):
        self.assertEqual(self.actions("ECHO Hi THEN Remember X"), ["connector.send", "memory.remember"])

    def test_then_inside_a_word_is_not_a_separator(self):
        self.assertEqual(len(plan_goal("echo authentication thenceforth")), 1)

    def test_empty_goal_is_a_noop(self):
        for g in ("", "   ", "\n"):
            self.assertEqual(self.actions(g), ["system.noop"])

    def test_bare_skill_names_only_when_the_skill_exists(self):
        self.assertEqual(self.actions("reverse abc", ["reverse"]), ["skill.run"])
        self.assertEqual(self.actions("reverse abc", []), ["connector.send"])
        (s,) = plan_goal("reverse abc", ["reverse"])
        self.assertEqual(s.args, {"name": "reverse", "text": "abc"})

    def test_run_without_text(self):
        (s,) = plan_goal("run wordcount")
        self.assertEqual(s.args, {"name": "wordcount"})

    def test_steps_serialise(self):
        d = plan_goal("echo x")[0].to_json()
        self.assertEqual(set(d), {"action", "args", "description"})

    def test_plan_is_pure_and_repeatable(self):
        self.assertEqual(plan_goal("echo a then recall b"), plan_goal("echo a then recall b"))


class PlannerServiceTests(SimCase):
    def setUp(self):
        super().setUp()
        self.w = build_world()

    def test_plan_endpoint_does_not_touch_other_services(self):
        r = self.w.request("POST", "http://planner.sys.net/plan", body="echo hi then recall sky")
        self.assertEqual([s["action"] for s in r.json()["plan"]], ["connector.send", "memory.recall"])
        self.assertEqual(self.w.bus.stats["requests"], 0)

    def test_plan_accepts_skill_names_in_the_query(self):
        r = self.w.request("POST", "http://planner.sys.net/plan?skills=reverse,upper", body="reverse abc")
        self.assertEqual(r.json()["plan"][0]["action"], "skill.run")

    def test_json_body(self):
        r = self.w.request("POST", "http://planner.sys.net/run", body=json.dumps({"goal": "echo from json"}),
                           headers={"Content-Type": "application/json"})
        self.assertEqual(r.json()["output"], "from json")

    def test_bad_json_bodies_are_400(self):
        for body in ('{"nogoal": 1}', '{"goal": 5}', "[1]"):
            with self.subTest(body):
                r = self.w.request("POST", "http://planner.sys.net/run", body=body, headers={"Content-Type": "application/json"})
                self.assertEqual(r.status, 400)

    def test_empty_goal_runs_as_noop(self):
        self.assertEqual(self.w.run("")["output"], "(nothing to do)")

    def test_failure_stops_the_plan_and_later_steps_do_not_run(self):
        o = self.w.run("echo one then read missing.txt then remember never stored")
        self.assertFalse(o["ok"])
        self.assertEqual([r["ok"] for r in o["results"]], [True, False])
        self.assertIn("404", o["error"])
        self.assertEqual(self.w.memory.facts, [])

    def test_steps_are_executed_in_order(self):
        o = self.w.run("write 1 to f then write 2 to f then read f")
        self.assertEqual(o["results"][2]["output"], "2")

    def test_status_reports_every_part(self):
        s = self.w.get("http://planner.sys.net/status").json()
        self.assertEqual((s["ok"], sorted(s["parts"])), (True, ["bus", "io", "memory", "planner"]))
        self.assertEqual(s["parts"]["memory"]["service"], "memory")

    def test_status_degrades_when_a_back_end_is_down(self):
        self.w.hosts["io"].up = False
        s = self.w.get("http://planner.sys.net/status").json()
        self.assertFalse(s["ok"])
        self.assertFalse(s["parts"]["io"]["ok"])
        self.assertTrue(s["parts"]["memory"]["ok"])

    def test_back_end_down_becomes_a_failed_step(self):
        self.w.hosts["memory"].up = False
        o = self.w.run("remember x")
        self.assertFalse(o["ok"])
        self.assertTrue("502" in o["error"] or "504" in o["error"], o["error"])

    def test_bus_down_is_a_502_from_the_planner(self):
        self.w.hosts["bus"].up = False
        r = self.w.request("POST", "http://planner.sys.net/run", body="echo x")
        self.assertEqual(r.status, 502)
        self.assertFalse(r.json()["ok"])

    def test_skill_list_failure_does_not_stop_planning(self):
        self.w.audit.events.clear()
        self.w.bus.add_hook(DenyHook(r"^/skills$"))
        o = self.w.run("echo still fine")
        self.assertEqual(o["output"], "still fine")

    def test_stats_count_steps(self):
        self.w.run("echo a then echo b then read nope")
        self.assertEqual((self.w.planner.stats["runs"], self.w.planner.stats["steps_ok"], self.w.planner.stats["steps_failed"]), (1, 2, 1))

    def test_root_redirects_to_status(self):
        r = self.w.request("GET", "http://planner.sys.net/", follow_redirects=False)
        self.assertEqual((r.status, r.headers.get("location")), (302, "/status"))

    def test_file_names_with_spaces_are_encoded(self):
        o = self.w.run("write hello to my notes/a b.txt then read my notes/a b.txt")
        self.assertEqual(o["results"][1]["output"], "hello")
        self.assertIn("my notes/a b.txt", self.w.io.files)


class BusTests(SimCase):
    def setUp(self):
        super().setUp()
        self.w = build_world()

    def bus(self, method, path, **kw):
        return self.w.request(method, "http://bus.sys.net" + path, **kw)

    def test_routes_listing(self):
        routes = self.bus("GET", "/bus/routes").json()["routes"]
        self.assertEqual([(r["prefix"], r["strip"]) for r in routes], [("/memory", True), ("/skills", False), ("/io", True)])

    def test_unknown_prefix_is_404(self):
        self.assertEqual(self.bus("GET", "/nowhere").status, 404)
        self.assertEqual(self.w.bus.stats["no_route"], 1)

    def test_prefix_match_respects_path_boundaries(self):
        self.assertEqual(self.bus("GET", "/memoryx/facts").status, 404)
        self.assertEqual(self.bus("GET", "/io-evil/files").status, 404)

    def test_prefix_is_stripped_for_memory_and_io_but_not_skills(self):
        self.assertEqual(self.bus("GET", "/memory/health").json()["service"], "memory")
        self.assertEqual(self.bus("GET", "/io/health").json()["service"], "io")
        self.assertEqual(self.bus("GET", "/skills").status, 200)

    def test_query_string_and_methods_pass_through(self):
        self.bus("POST", "/memory/facts", body="blue sky")
        self.bus("POST", "/memory/facts", body="green grass")
        self.assertEqual(len(self.bus("GET", "/memory/facts?q=sky").json()["facts"]), 1)
        self.assertEqual(self.bus("PUT", "/io/files/x", body="1").status, 201)
        self.assertEqual(self.bus("DELETE", "/io/files/x").status, 204)

    def test_binary_bodies_pass_through(self):
        blob = bytes(range(256)) * 20
        self.bus("PUT", "/io/files/blob", body=blob)
        self.assertEqual(self.bus("GET", "/io/files/blob").body, blob)

    def test_upstream_sees_forwarding_headers(self):
        seen = {}
        self.w.io.server.handler.route("GET", "/peek", lambda r: (seen.update({k.lower(): v for k, v in r.headers.items()}), text_response("ok"))[1])
        self.bus("GET", "/io/peek", headers={"X-Custom": "kept", "Connection": "keep-alive", "X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(seen["via"], "1.1 bus.sys.net")
        self.assertEqual(seen["x-forwarded-for"], "1.2.3.4, 198.51.100.2")
        self.assertEqual((seen["x-bus-route"], seen["x-custom"]), ("/io", "kept"))
        self.assertEqual(seen["connection"], "close")  # the bus's own hop, not the client's

    def test_response_carries_via_and_route(self):
        r = self.bus("GET", "/io/health")
        self.assertEqual((r.headers.get("via"), r.headers.get("x-bus-route")), ("1.1 bus.sys.net", "/io"))

    def test_loop_detection(self):
        self.assertEqual(self.bus("GET", "/io/health", headers={"Via": "1.1 bus.sys.net"}).status, 508)
        self.assertEqual(self.w.bus.stats["loops"], 1)
        self.assertEqual(self.bus("GET", "/io/health", headers={"Via": "1.1 some-other-proxy"}).status, 200)

    def test_dead_upstream_is_502(self):
        self.w.hosts["io"].up = False
        r = self.bus("GET", "/io/health")
        self.assertEqual(r.status, 502)
        self.assertEqual(r.json()["error"], "bad gateway")
        self.assertEqual(self.w.bus.routes[2].stats["upstream_errors"], 1)

    def test_silent_upstream_is_504(self):
        self.w.bus.client.timeout = 1500
        self.w.set_loss(1.0, "dc-back")
        r = self.bus("GET", "/io/health")
        self.assertEqual(r.status, 504)

    def test_upstream_status_codes_pass_through(self):
        self.assertEqual(self.bus("GET", "/io/files/missing").status, 404)
        self.assertEqual(self.bus("PUT", "/io/files/..%2Fx", body="x").status, 400)

    def test_hooks_run_before_and_after(self):
        audit = AuditHook()
        self.w.bus.add_hook(audit)
        self.bus("GET", "/io/health")
        self.assertEqual(audit.events, [("before", "/io", "GET", "/io/health"), ("after", "/io", "GET", "/io/health", 200)])

    def test_before_hook_can_answer_and_skip_the_upstream(self):
        class Teapot(BusHook):
            def before(self, req, route):
                return text_response("short and stout", 418)

        self.w.bus.add_hook(Teapot())
        self.assertEqual(self.bus("GET", "/io/health").status, 418)
        self.assertEqual(self.w.io.server.stats["requests"], 0)
        self.assertEqual(self.w.bus.stats["denied"], 1)

    def test_after_hook_can_replace_the_response(self):
        class Redact(BusHook):
            def after(self, req, resp, route):
                return Response(200, Headers(), b"[redacted]")

        self.w.bus.add_hook(Redact())
        self.assertEqual(self.bus("GET", "/io/health").text(), "[redacted]")

    def test_deny_hook_pattern(self):
        self.w.bus.add_hook(DenyHook(r"/files/secret", 403))
        self.assertEqual(self.bus("GET", "/io/files/secret/x").status, 403)
        self.assertEqual(self.bus("GET", "/io/files/public").status, 404)

    def test_stats_per_route_and_status(self):
        self.bus("GET", "/io/health")
        self.bus("GET", "/io/files/nope")
        st = self.bus("GET", "/bus/stats").json()
        self.assertEqual(st["routes"]["/io"]["requests"], 2)
        self.assertEqual(st["routes"]["/io"]["by_status"], {"200": 1, "404": 1})
        self.assertEqual(st["routes"]["/memory"]["requests"], 0)

    def test_back_ends_only_ever_see_the_bus(self):
        self.w.run("remember a then write b to c then reverse xyz")
        self.assertEqual({e[1] for e in self.w.memory.server.log}, {"203.0.113.10"})
        self.assertEqual({e[1] for e in self.w.io.server.log}, {"203.0.113.10"})

    def test_custom_route_table(self):
        w = build_world()
        w.bus.routes.append(BusRoute("/shop", "http://www.shop.com", strip=True))
        w.bus.routes.sort(key=lambda r: -len(r.prefix))
        self.assertIn("welcome", w.request("GET", "http://bus.sys.net/shop/").text())


class ShopTests(SimCase):
    def test_apex_redirects_to_www_keeping_the_path(self):
        w = build_world()
        r = w.get("http://shop.com/")
        self.assertEqual((r.status, r.url, [h.status for h in r.history]), (200, "http://www.shop.com/", [301]))
        r = w.get("http://shop.com/missing")
        self.assertEqual((r.status, r.url), (404, "http://www.shop.com/missing"))


if __name__ == "__main__":
    unittest.main()
