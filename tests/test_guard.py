"""Offline tests: detection rules, SSE parsing, the response hook on mitmproxy test flows, launcher helpers.
Run from the repo root:  python3 -m unittest discover -s tests -v   (needs mitmproxy importable)"""
import importlib.machinery
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ["AGY_GUARD_LOG"] = "off"
os.environ.pop("AGY_GUARD_MODE", None)
sys.path.insert(0, ROOT)

import agy_guard as g  # noqa: E402
from mitmproxy import http  # noqa: E402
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
    g.AgyGuard().response(flow)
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

    def test_json_body_and_array(self):
        self.assertEqual(g.parse_body(b'{"x":1}'), [{"x": 1}])
        self.assertEqual(g.parse_body(b'[{"x":1},{"y":2}]'), [{"x": 1}, {"y": 2}])

    def test_unparsable_data_is_kept_not_fatal(self):
        self.assertIn("_unparsed", g.parse_body(b"data: not json\r\n\r\n")[0])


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


if __name__ == "__main__":
    unittest.main()
