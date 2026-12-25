"""Offline tests: detection rules, SSE parsing, the response hook on mitmproxy test flows, launcher helpers.
Run from the repo root:  python3 -m unittest discover -s tests -v   (needs mitmproxy importable)"""
import asyncio
import gzip
import importlib.machinery
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["AGY_GUARD_LOG"] = "off"
os.environ.pop("AGY_GUARD_MODE", None)
os.environ.pop("AGY_GUARD_RETRIES", None)
sys.path.insert(0, ROOT)

import agy_guard as g  # noqa: E402
from mitmproxy import http  # noqa: E402
from mitmproxy.options import Options  # noqa: E402
from mitmproxy.test import tflow  # noqa: E402

W = lambda r: {"response": r}  # noqa: E731  (the wrapper the subscription endpoint puts around each event)
URL = "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse"


def sse(*events, sep=b"\r\n\r\n"):
    return b"".join(b"data: " + json.dumps(W(e)).encode() + sep for e in events)


def make_flow(body, url=URL, gz=False, req_body=b"{}"):
    headers = {"Content-Type": "text/event-stream"}
    if gz:
        headers["Content-Encoding"] = "gzip"  # Response.make compresses the body itself
    return tflow.tflow(req=http.Request.make("POST", url, req_body),
                       resp=http.Response.make(200, body, headers))


def run_response(flow):
    with patch.object(g, "RETRIES", 0):
        asyncio.run(g.AgyGuard().response(flow))
    return flow.response


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("agy_guard_launcher", os.path.join(ROOT, "agy-guard"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class Detection(unittest.TestCase):
    def test_prompt_feedback_reasons(self):
        for r in ("SAFETY", "OTHER", "BLOCKLIST", "PROHIBITED_CONTENT", "IMAGE_SAFETY", "MODEL_ARMOR", "JAILBREAK"):
            self.assertTrue(g.check_event(W({"promptFeedback": {"blockReason": r}})), r)
        self.assertIsNone(g.check_event(W({"promptFeedback": {"blockReason": "BLOCKED_REASON_UNSPECIFIED"}})))

    def test_finish_reasons(self):
        for r in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "RECITATION", "IMAGE_SAFETY",
                  "IMAGE_PROHIBITED_CONTENT", "IMAGE_RECITATION"):
            self.assertTrue(g.check_event(W({"candidates": [{"finishReason": r}]})), r)
        for r in ("STOP", "MAX_TOKENS", "OTHER", "MALFORMED_FUNCTION_CALL", "LANGUAGE", "FINISH_REASON_UNSPECIFIED",
                  "IMAGE_OTHER", "NO_IMAGE", "UNEXPECTED_TOOL_CALL", "TOO_MANY_TOOL_CALLS", "MALFORMED_RESPONSE",
                  "MISSING_THOUGHT_SIGNATURE", "SOMETHING_NEW"):
            self.assertIsNone(g.check_event(W({"candidates": [{"finishReason": r}]})), r)

    def test_unwrapped_event_and_junk(self):
        self.assertTrue(g.check_event({"candidates": [{"finishReason": "SPII"}]}))
        for junk in (None, [], "x", {}, {"response": None}, {"candidates": None}, {"candidates": ["x"]}):
            self.assertIsNone(g.check_event(junk))


class Parsing(unittest.TestCase):
    def test_sse_separators_and_comments(self):
        body = b'data: {"a":1}\r\n\r\n: keepalive\r\n\r\ndata: {"b":2}\n\n'
        self.assertEqual(g.parse_body(body), [{"a": 1}, {"b": 2}])

    def test_unicode_separators_in_json_are_not_sse_line_breaks(self):
        for separator in ("\u0085", "\u2028", "\u2029"):
            event = W({"candidates": [{"content": {"parts": [{"text": "a" + separator + "b"}]},
                                       "finishReason": "SAFETY"}]})
            raw = b"data: " + json.dumps(event, ensure_ascii=False).encode() + b"\n\n"
            self.assertEqual(g.parse_body(raw), [event])
            self.assertEqual(run_response(make_flow(raw)).status_code, 400)

    def test_json_body_and_array(self):
        self.assertEqual(g.parse_body(b'{"x":1}'), [{"x": 1}])
        self.assertEqual(g.parse_body(b'[{"x":1},{"y":2}]'), [{"x": 1}, {"y": 2}])

    def test_unparsable_data_is_kept_not_fatal(self):
        self.assertIn("_unparsed", g.parse_body(b"data: not json\r\n\r\n")[0])


class ObserveStream(unittest.IsolatedAsyncioTestCase):
    first = sse({"candidates": [{"content": {"parts": [{"text": "hello"}]}}]})
    last = sse({"promptFeedback": {"blockReason": "SAFETY"}}, sep=b"\n")

    async def observe(self, wire, encoding="", interrupted=False):
        flow = make_flow(b"")
        if encoding:
            flow.response.headers["Content-Encoding"] = encoding
        guard = g.AgyGuard()
        saved = []
        with patch.object(g, "MODE", "observe"), patch.object(g, "write_log", saved.append):
            guard.responseheaders(flow)
            # Split inside gzip headers, CRLF boundaries and event payloads.
            for i in range(len(wire)):
                chunk = wire[i:i + 1]
                self.assertEqual(flow.response.stream(chunk), chunk)
            if interrupted:
                guard.error(flow)
            else:
                self.assertEqual(flow.response.stream(b""), b"")
                await guard.response(flow)
            guard.error(flow)
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["response_events"], g.parse_body(self.first + self.last))
        self.assertEqual(saved[0]["guard"]["action"], "observed")

    async def test_last_event_without_blank_line(self):
        await self.observe(self.first + self.last)

    async def test_gzip_stream_is_forwarded_unchanged(self):
        await self.observe(gzip.compress(self.first + self.last), "gzip")

    async def test_concatenated_gzip_members(self):
        await self.observe(gzip.compress(self.first) + gzip.compress(self.last), "gzip")

    async def test_interrupted_stream_keeps_received_events(self):
        await self.observe(self.first + self.last, interrupted=True)


class ResponseHook(unittest.TestCase):
    text = {"candidates": [{"content": {"parts": [{"text": "partial answer"}]}}]}

    def test_block_after_partial_text_becomes_400_without_the_text(self):
        flow = make_flow(sse(self.text, {"candidates": [{"finishReason": "SAFETY"}]}))
        resp = run_response(flow)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(json.loads(resp.content)["error"]["code"], 400)
        self.assertNotIn(b"partial answer", resp.content)

    def test_prompt_feedback_block(self):
        self.assertEqual(run_response(make_flow(sse({"promptFeedback": {"blockReason": "SAFETY"}}))).status_code, 400)

    def test_gzip_body_is_decoded_before_judging(self):
        flow = make_flow(sse({"candidates": [{"finishReason": "PROHIBITED_CONTENT"}]}), gz=True)
        self.assertTrue(flow.response.raw_content.startswith(b"\x1f\x8b"))  # really gzip on the wire
        self.assertEqual(run_response(flow).status_code, 400)

    def test_normal_answer_untouched(self):
        body = sse(self.text, {"candidates": [{"finishReason": "STOP"}]})
        resp = run_response(make_flow(body))
        self.assertEqual((resp.status_code, resp.content), (200, body))

    def test_agy_discard_paths_untouched(self):
        for r in ("MAX_TOKENS", "OTHER", "MALFORMED_FUNCTION_CALL", "LANGUAGE", "UNEXPECTED_TOOL_CALL", "NO_IMAGE"):
            flow = make_flow(sse({"candidates": [{"finishReason": r}]}))
            self.assertEqual(run_response(flow).status_code, 200, r)

    def test_other_endpoints_not_watched(self):
        url = "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist"
        flow = make_flow(sse({"promptFeedback": {"blockReason": "SAFETY"}}), url=url)
        self.assertEqual(run_response(flow).status_code, 200)

    def test_non_stream_generate_content(self):
        url = "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent"
        body = json.dumps(W({"candidates": [{"finishReason": "RECITATION"}]})).encode()
        flow = tflow.tflow(req=http.Request.make("POST", url, b"{}"),
                           resp=http.Response.make(200, body, {"Content-Type": "application/json"}))
        self.assertEqual(run_response(flow).status_code, 400)


class Retries(unittest.IsolatedAsyncioTestCase):
    hit = sse({"candidates": [{"content": {"parts": [{"text": "partial"}]}}]},
              {"candidates": [{"finishReason": "SAFETY"}]})
    prompt_hit = sse({"promptFeedback": {"blockReason": "SAFETY"}})
    ok = sse({"candidates": [{"content": {"parts": [{"text": "final"}]}, "finishReason": "STOP"}]})

    async def test_success_after_two_flags_returns_only_the_final_response(self):
        flow = make_flow(self.hit)
        final = make_flow(self.ok, gz=True).response
        saved = []
        with patch.object(g, "replay", side_effect=[make_flow(self.prompt_hit).response, final]) as replay, \
                patch.object(g, "write_log", saved.append):
            await g.AgyGuard().response(flow)
        self.assertEqual(replay.await_count, 2)
        self.assertIs(flow.response, final)
        self.assertEqual(flow.response.content, self.ok)
        self.assertEqual([(r["guard"]["action"], r["guard"]["attempt"]) for r in saved],
                         [("retry", 1), ("retry", 2), ("none", 3)])

    async def test_default_exhaustion_is_identical_for_compaction(self):
        compact = {"request": {"contents": [{"role": "user", "parts": [
            {"text": "You have been working on the task described above. Write a summary."}]}]}}
        for body in ({}, compact):
            flow = make_flow(self.prompt_hit, req_body=json.dumps(body).encode())
            saved = []
            with patch.object(g, "replay", return_value=make_flow(self.hit).response) as replay, \
                    patch.object(g, "write_log", saved.append):
                await g.AgyGuard().response(flow)
            self.assertEqual(replay.await_count, 5)
            self.assertEqual([r["guard"]["action"] for r in saved], ["retry"] * 5 + ["replaced"])
            self.assertEqual(flow.response.status_code, 400)
            self.assertNotIn(b"partial", flow.response.content)

    async def test_last_retry_can_succeed_on_json_endpoint(self):
        url = "https://cloudcode-pa.googleapis.com/v1internal:generateContent"
        hit = json.dumps(W({"promptFeedback": {"blockReason": "OTHER"}})).encode()
        flow = make_flow(hit, url=url)
        final = http.Response.make(200, b'{"candidates":[{"finishReason":"STOP"}]}')
        with patch.object(g, "RETRIES", 1), patch.object(g, "replay", return_value=final) as replay:
            await g.AgyGuard().response(flow)
        replay.assert_awaited_once()
        self.assertIs(flow.response, final)

    async def test_observe_never_retries_or_replaces(self):
        flow = make_flow(self.hit, gz=True)
        with patch.object(g, "MODE", "observe"), patch.object(g, "replay") as replay:
            await g.AgyGuard().response(flow)
        replay.assert_not_awaited()
        self.assertEqual(flow.response.content, self.hit)

    async def test_replayed_flows_do_not_start_another_loop(self):
        flow = make_flow(self.hit)
        flow.is_replay = "request"
        with patch.object(g, "replay") as replay:
            await g.AgyGuard().response(flow)
        replay.assert_not_awaited()
        self.assertEqual(flow.response.content, self.hit)

    async def test_replay_copies_the_request_and_frames_a_close_delimited_response(self):
        flow = make_flow(self.hit, req_body=b'{"requestId":"same"}')
        flow.request.headers["Authorization"] = "Bearer test"
        final = make_flow(self.ok).response
        del final.headers["content-length"]

        async def respond(handler):
            self.assertIsNot(handler.flow.request, flow.request)
            self.assertEqual(handler.flow.request.get_state(), flow.request.get_state())
            self.assertEqual(handler.flow.is_replay, "request")
            self.assertIsNone(handler.flow.response)
            handler.flow.response = final

        with patch.object(g.ctx, "options", Options(), create=True), \
                patch.object(g.ReplayHandler, "replay", respond):
            await g.AgyGuard().response(flow)
        self.assertIsNone(flow.is_replay)
        self.assertIs(flow.response, final)
        self.assertEqual(int(final.headers["content-length"]), len(self.ok))

    async def test_transport_error_does_not_expose_blocked_text(self):
        flow = make_flow(self.hit)
        with patch.object(g, "replay", side_effect=OSError("disconnected")) as replay:
            await g.AgyGuard().response(flow)
        replay.assert_awaited_once()
        self.assertEqual(flow.response.status_code, 400)
        self.assertNotIn(b"partial", flow.response.content)

    async def test_non_filter_error_ends_retries(self):
        flow = make_flow(self.hit)
        limited = http.Response.make(429, b"rate limited")
        with patch.object(g, "replay", return_value=limited) as replay:
            await g.AgyGuard().response(flow)
        replay.assert_awaited_once()
        self.assertIs(flow.response, limited)


class LogRecords(unittest.TestCase):
    """The API is stateless, so every request body carries the whole conversation: keep it only when useful."""
    conv = {"model": "m", "requestType": "agent", "request": {
        "systemInstruction": {"parts": [{"text": "S" * 5000}]},
        "contents": [{"role": "user", "parts": [{"text": "first"}]},
                     {"role": "model", "parts": [{"text": "ok"}]},
                     {"role": "user", "parts": [{"text": "last question " + "x" * 400}]}]}}
    ok = sse({"candidates": [{"finishReason": "STOP"}]})
    blocked = sse({"candidates": [{"finishReason": "SAFETY"}]})

    def record(self, body, level):
        raw, saved, old = json.dumps(self.conv).encode(), [], (g.write_log, g.LOG_REQUEST)
        g.write_log, g.LOG_REQUEST = saved.append, level
        try:
            run_response(make_flow(body, req_body=raw))
        finally:
            g.write_log, g.LOG_REQUEST = old
        self.assertEqual(len(saved), 1)
        return saved[0], len(raw)

    def test_summary_content(self):
        rec, size = self.record(self.ok, "hit")
        s = rec["request_summary"]
        self.assertEqual((s["bytes"], s["contents"], s["model"]), (size, 3, "m"))
        self.assertEqual((s["last"]["role"], s["last"]["parts"]), ("user", ["text"]))
        self.assertTrue(s["last"]["text"].startswith("last question") and len(s["last"]["text"]) == 300)

    def test_default_keeps_body_only_for_hits(self):
        self.assertIsNone(self.record(self.ok, "hit")[0]["request"])
        self.assertEqual(self.record(self.blocked, "hit")[0]["request"], self.conv)

    def test_full_and_summary_levels(self):
        self.assertEqual(self.record(self.ok, "full")[0]["request"], self.conv)
        self.assertIsNone(self.record(self.blocked, "summary")[0]["request"])

    def test_summary_survives_odd_bodies(self):
        for raw in (b"not json", b"[]", b'{"request": 1}', b'{"contents": [1]}', b'{"contents": []}'):
            saved, old = [], g.write_log
            g.write_log = saved.append
            try:
                run_response(make_flow(self.ok, req_body=raw))
            finally:
                g.write_log = old
            self.assertEqual(saved[0]["request_summary"]["bytes"], len(raw), raw)


class Launcher(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load_launcher()

    def test_upstream_order(self):
        pick = self.m.pick_upstream
        env = {"HTTPS_PROXY": "http://a:1", "ALL_PROXY": "http://b:2", "AGY_GUARD_UPSTREAM": "http://c:3"}
        self.assertEqual(pick(env), ("AGY_GUARD_UPSTREAM", "http://c:3"))
        del env["AGY_GUARD_UPSTREAM"]
        self.assertEqual(pick(env), ("HTTPS_PROXY", "http://a:1"))
        self.assertEqual(pick({"ALL_PROXY": "x:9"}), ("ALL_PROXY", "x:9"))
        self.assertEqual(pick({"HTTPS_PROXY": "", "http_proxy": "http://d:4"}), ("http_proxy", "http://d:4"))
        self.assertEqual(pick({"HTTPS_PROXY": "direct"}), (None, None))
        self.assertEqual(pick({}), (None, None))

    def test_split_upstream(self):
        split, check = self.m.split_upstream, self.m.check_upstream
        self.assertEqual(split(check("X", "http://u:p@127.0.0.1:3128")), ("http://127.0.0.1:3128", "u:p"))
        self.assertEqual(split(check("X", "127.0.0.1:7890")), ("http://127.0.0.1:7890", None))
        self.assertEqual(split(check("X", "http://us%40er:p%3Aw@h:1/")), ("http://h:1", "us@er:p:w"))
        self.assertEqual(split(check("X", "https://h:8443")), ("https://h:8443", None))

    def test_socks_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.m.check_upstream("HTTPS_PROXY", "socks5://127.0.0.1:1080")

    def test_find_ca_bundle_prefers_env_then_system_then_certifi(self):
        with tempfile.NamedTemporaryFile() as env_ca, tempfile.NamedTemporaryFile() as sys_ca,                 tempfile.NamedTemporaryFile() as certifi_ca:
            fake_certifi = type("certifi", (), {"where": staticmethod(lambda: certifi_ca.name)})
            with patch.object(self.m, "SYSTEM_BUNDLES", [sys_ca.name]),                     patch.dict(sys.modules, {"certifi": fake_certifi}):
                self.assertEqual(self.m.find_ca_bundle({"SSL_CERT_FILE": env_ca.name}), env_ca.name)
                self.assertEqual(self.m.find_ca_bundle({}), sys_ca.name)
            with patch.object(self.m, "SYSTEM_BUNDLES", ["/nonexistent/ca.pem"]),                     patch.dict(sys.modules, {"certifi": fake_certifi}):
                self.assertEqual(self.m.find_ca_bundle({}), certifi_ca.name)
            with patch.object(self.m, "SYSTEM_BUNDLES", ["/nonexistent/ca.pem"]),                     patch.dict(sys.modules, {"certifi": None}):
                self.assertIsNone(self.m.find_ca_bundle({}))

    def test_resolve_command(self):
        with patch.object(self.m.shutil, "which", return_value="/bin/resolved-agy"):
            self.assertEqual(self.m.resolve_command(["agy", "acp"]), ["/bin/resolved-agy", "acp"])
        with patch.object(self.m.shutil, "which", return_value=None):
            self.assertEqual(self.m.resolve_command(["missing-bin", "--flag"]), ["missing-bin", "--flag"])

    def test_install_signal_handlers_without_sighup(self):
        fake_child = type("Child", (), {"terminated": False, "sent": [],
                                        "terminate": lambda self: setattr(self, "terminated", True),
                                        "send_signal": lambda self, sig: self.sent.append(sig)})()
        registered = {}

        class FakeSignal:
            SIGTERM = 15
            SIGINT = 2
            SIG_IGN = 1

            @staticmethod
            def signal(sig, handler):
                registered[sig] = handler

        with patch.object(self.m, "signal", FakeSignal), patch.object(self.m.os, "name", "nt"),                 patch.object(self.m.sys, "stdin") as stdin:
            stdin.isatty.return_value = True
            self.m.install_signal_handlers(fake_child)
            self.assertEqual(set(registered), {FakeSignal.SIGTERM})
            registered[FakeSignal.SIGTERM](FakeSignal.SIGTERM, None)
            self.assertTrue(fake_child.terminated)
            registered.clear()
            stdin.isatty.return_value = False
            self.m.install_signal_handlers(fake_child)
            self.assertEqual(set(registered), {FakeSignal.SIGTERM, FakeSignal.SIGINT})

    def test_start_guard_loopback_ready_rejects_bad_token_and_accepts_valid(self):
        with tempfile.TemporaryDirectory() as d:
            log_path = os.path.join(d, "guard.log")
            helper = (
                "import os, socket, time\n"
                "p = int(os.environ['AGY_GUARD_READY_PORT'])\n"
                "t = os.environ['AGY_GUARD_READY_TOKEN']\n"
                "with socket.create_connection(('127.0.0.1', p), 2) as s:\n"
                "    s.sendall(b'wrongtoken 12345\\n')\n"
                "with socket.create_connection(('127.0.0.1', p), 2) as s:\n"
                "    s.sendall(f'{t} 43210\\n'.encode())\n"
                "time.sleep(5)\n"
            )
            proc, port = self.m.start_guard([sys.executable, "-c", helper], dict(os.environ), log_path)
            try:
                self.assertEqual(port, 43210)
            finally:
                proc.kill()
                proc.wait(5)

    def test_addon_reports_ready_over_loopback(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(2)
            ready_port = srv.getsockname()[1]
            token = "abc123token"
            proxy = type("Proxy", (), {"listen_addrs": staticmethod(lambda: [("127.0.0.1", 55123)])})()
            master = type("Master", (), {"addons": {"proxyserver": proxy}})()
            with patch.dict(os.environ, {"AGY_GUARD_READY_PORT": str(ready_port),
                                         "AGY_GUARD_READY_TOKEN": token}),                     patch.object(g.ctx, "master", master, create=True):
                g.AgyGuard().running()
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(128).decode("ascii").strip()
            self.assertEqual(data, f"{token} 55123")

    def test_merge_no_proxy_strips_dedups_and_adds_ipv6(self):
        self.assertEqual(
            self.m.merge_no_proxy(" 127.0.0.1 , example.com,  localhost , example.com , "),
            "127.0.0.1,example.com,localhost,::1",
        )
        self.assertEqual(self.m.merge_no_proxy(""), "127.0.0.1,localhost,::1")

    def test_apply_proxy_env_windows_has_uppercase_only_and_strips_upstream(self):
        env = {"http_proxy": "http://old:1", "no_proxy": " example.com ", "AGY_GUARD_UPSTREAM": "http://u:p@h:9"}
        with patch.object(self.m.os, "name", "nt"):
            self.m.apply_proxy_env(env, "http://127.0.0.1:8888")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["ALL_PROXY"], "http://127.0.0.1:8888")
        self.assertEqual(env["NO_PROXY"], "example.com,127.0.0.1,localhost,::1")
        for k in ("https_proxy", "http_proxy", "all_proxy", "no_proxy", "AGY_GUARD_UPSTREAM"):
            self.assertNotIn(k, env)

    def test_build_mitm_env_strips_upstream_secret(self):
        menv = self.m.build_mitm_env({"AGY_GUARD_UPSTREAM": "http://u:p@127.0.0.1:8080", "KEEP": "1"},
                                     "/tmp/g", "block", 5)
        self.assertNotIn("AGY_GUARD_UPSTREAM", menv)
        self.assertEqual(menv["KEEP"], "1")
        self.assertEqual(menv["AGY_GUARD_RETRIES"], "5")
        self.assertEqual(menv["PYTHONUNBUFFERED"], "1")

    def test_parse_int_env_empty_and_invalid(self):
        self.assertEqual(self.m.parse_int_env({}, "AGY_GUARD_PORT", 0), 0)
        self.assertEqual(self.m.parse_int_env({"AGY_GUARD_PORT": "   "}, "AGY_GUARD_PORT", 7), 7)
        self.assertEqual(self.m.parse_int_env({"AGY_GUARD_PORT": "8080"}, "AGY_GUARD_PORT", 0), 8080)
        with self.assertRaises(SystemExit):
            self.m.parse_int_env({"AGY_GUARD_PORT": "not-an-int"}, "AGY_GUARD_PORT", 0)

    def test_addon_int_env_empty_and_invalid(self):
        with patch.dict(os.environ, {"AGY_GUARD_RETRIES": ""}):
            self.assertEqual(g._int_env("AGY_GUARD_RETRIES", 5), 5)
        with patch.dict(os.environ, {"AGY_GUARD_RETRIES": "abc"}):
            self.assertEqual(g._int_env("AGY_GUARD_RETRIES", 5), 5)
        with patch.dict(os.environ, {"AGY_GUARD_RETRIES": "2"}):
            self.assertEqual(g._int_env("AGY_GUARD_RETRIES", 5), 2)

    def test_start_guard_survives_reset_connection_and_cleans_up_on_interrupt(self):
        with tempfile.TemporaryDirectory() as d:
            log_path = os.path.join(d, "guard.log")
            helper = (
                "import os, socket, struct, time\n"
                "p = int(os.environ['AGY_GUARD_READY_PORT'])\n"
                "t = os.environ['AGY_GUARD_READY_TOKEN']\n"
                "s = socket.create_connection(('127.0.0.1', p), 2)\n"
                "s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))\n"
                "s.close()\n"
                "with socket.create_connection(('127.0.0.1', p), 2) as s2:\n"
                "    s2.sendall(f'{t} 54321\\n'.encode())\n"
                "time.sleep(5)\n"
            )
            proc, port = self.m.start_guard([sys.executable, "-c", helper], dict(os.environ), log_path)
            try:
                self.assertEqual(port, 54321)
            finally:
                proc.kill()
                proc.wait(5)

            killed = []

            class FakeProc:
                def poll(self):
                    return None

                def kill(self):
                    killed.append("kill")

                def wait(self):
                    killed.append("wait")

            class FakeSrv:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def bind(self, addr):
                    pass

                def listen(self, backlog):
                    self.backlog = backlog

                def getsockname(self):
                    return ("127.0.0.1", 12345)

                def settimeout(self, t):
                    pass

                def accept(self):
                    raise KeyboardInterrupt

            with patch.object(self.m.socket, "socket", return_value=FakeSrv()),                     patch.object(self.m.subprocess, "Popen", return_value=FakeProc()):
                with self.assertRaises(KeyboardInterrupt):
                    self.m.start_guard(["mitmdump"], dict(os.environ), log_path)
            self.assertEqual(killed, ["kill", "wait"])

    def test_trace_log_writes_utf8_on_non_ascii_path(self):
        with tempfile.TemporaryDirectory() as d:
            flow = make_flow(b"{}")
            flow.request.path = "/v1internal:streamGenerateContent?q=中文测试"
            with patch.object(g, "TRACE", True), patch.object(g, "DIR", d):
                g.AgyGuard().request(flow)
            content = open(os.path.join(d, "trace.log"), encoding="utf-8").read()
            self.assertIn("中文测试", content)

    def test_observe_gzip_decode_error_is_recorded(self):
        flow = make_flow(b"")
        flow.response.headers["Content-Encoding"] = "gzip"
        guard = g.AgyGuard()
        saved = []
        with patch.object(g, "MODE", "observe"), patch.object(g, "write_log", saved.append):
            guard.responseheaders(flow)
            flow.response.stream(b"\x1f\x8b\x08not-valid-gzip")
            guard.error(flow)
        self.assertEqual(len(saved), 1)
        self.assertIn("decode_error", saved[0]["guard"])
        self.assertTrue(saved[0]["guard"]["decode_error"])

    def test_retry_decode_error_records_and_returns_400(self):
        hit = sse({"candidates": [{"finishReason": "SAFETY"}]})
        flow = make_flow(hit)
        bad_resp = http.Response.make(200, b"ok", {"Content-Type": "text/event-stream",
                                                    "Content-Encoding": "gzip"})
        bad_resp.raw_content = b"not-gzip"
        saved = []
        with patch.object(bad_resp, "get_content", side_effect=ValueError("bad encoding")), \
                patch.object(g, "replay", return_value=bad_resp), patch.object(g, "write_log", saved.append):
            asyncio.run(g.AgyGuard().response(flow))
        self.assertEqual(flow.response.status_code, 400)
        self.assertEqual([r["guard"]["action"] for r in saved], ["retry", "decode_error"])
        self.assertIn("decode_error", saved[1]["guard"])


@unittest.skipUnless(shutil.which("mitmdump"), "mitmdump not installed")
class GuardStartup(unittest.TestCase):
    def test_occupied_port_with_existing_ca_never_starts_child(self):
        with tempfile.TemporaryDirectory() as d, socket.socket() as listener:
            env = {"PATH": os.environ["PATH"], "HOME": d, "AGY_GUARD_DIR": d}
            cmd = [os.path.join(ROOT, "agy-guard")]
            subprocess.run(cmd + ["--", sys.executable, "-c", "pass"], env=env, check=True,
                           capture_output=True, timeout=30)
            self.assertTrue(os.path.isfile(os.path.join(d, "mitmproxy-ca-cert.pem")))
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = str(listener.getsockname()[1])
            result = subprocess.run(cmd + ["--port", port, "--", sys.executable, "-c", "print('started')"],
                                    env=env, capture_output=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"the guard did not start", result.stderr)
            self.assertNotIn(b"started", result.stdout)

    def test_startup_line_visible_while_running(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, AGY_GUARD_DIR=d)
            for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
                      "AGY_GUARD_UPSTREAM", "PYTHONUNBUFFERED"):
                env.pop(k, None)
            p = subprocess.Popen([os.path.join(ROOT, "agy-guard"), "--", "sleep", "60"], env=env,
                                 stderr=subprocess.DEVNULL)
            try:
                path, seen = os.path.join(d, "guard.log"), ""
                for _ in range(75):
                    time.sleep(0.2)
                    if os.path.exists(path):
                        with open(path, errors="replace") as f:
                            seen = f.read()
                    if "agy_guard: mode=" in seen:
                        break
                self.assertIn("agy_guard: mode=", seen, "guard.log is empty while the guard is running")
            finally:
                p.terminate()
                p.wait(15)


def _alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] not in ("Z", "X")
    except OSError:
        return False


@unittest.skipUnless(shutil.which("mitmdump") and shutil.which("pgrep") and sys.platform.startswith("linux"),
                     "needs linux, pgrep and mitmdump")
class LauncherSigkill(unittest.TestCase):
    """A SIGKILLed launcher must not leave the guard or the wrapped command behind."""

    def test_children_die_with_launcher(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, AGY_GUARD_DIR=d)
            for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy",
                      "AGY_GUARD_UPSTREAM"):
                env.pop(k, None)
            p = subprocess.Popen([os.path.join(ROOT, "agy-guard"), "--", "sleep", "60"], env=env,
                                 stderr=subprocess.DEVNULL)
            kids = []
            try:
                for _ in range(75):
                    time.sleep(0.2)
                    out = subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout
                    kids = [int(x) for x in out.split()]
                    if len(kids) >= 2:
                        break
                self.assertEqual(len(kids), 2, "expected mitmdump and the wrapped command")
                p.kill()
                p.wait(10)
                for _ in range(50):
                    if not any(_alive(k) for k in kids):
                        break
                    time.sleep(0.1)
                self.assertEqual([k for k in kids if _alive(k)], [], "children survived the launcher")
            finally:
                for k in kids:
                    if _alive(k):
                        os.kill(k, 9)
                if p.poll() is None:
                    p.kill()
                    p.wait()


if __name__ == "__main__":
    unittest.main()
