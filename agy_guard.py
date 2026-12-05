"""agy_guard - mitmproxy addon for the Antigravity CLI (agy).

Watches the model endpoints (:streamGenerateContent / :generateContent). When the answer is a
content-filter block - the same responses agy itself turns into "blocked by content safety filters"
and retries with injected "Error:" messages - the guard drops the upstream answer and returns an
HTTP 400 to agy. agy does not retry a 400 and adds nothing to the conversation for it.
The raw request / response JSON of these calls is recorded; credentials are never written.

Modes (AGY_GUARD_MODE)
  block    default. The whole answer is held until the upstream finishes, then judged. A block becomes
           HTTP 400; nothing from the blocked answer (not even text that came before the block event)
           reaches agy. Cost: no incremental output for these calls.
  observe  The answer is streamed through untouched and only recorded. Use it to see what the real
           server sends before turning blocking on.

Why there is no streaming + replace mode: once the first bytes are sent the status is already 200, and
an error event inside a 200 stream is retried by agy without limit (472 requests in 40 s in testing).

Context compaction is the one exception to "block = 400". agy compacts the history with an extra model
call (the whole history plus a last message asking for a continuation summary). A 400 there aborts the
turn, and because the history is still too long every later turn starts with the same compaction and
fails the same way, so the session is stuck. A filter block on that call is therefore answered with an
empty filter result (finishReason SAFETY, no content): agy retries it a few times, then continues with
a summary it builds locally. No text of the blocked answer reaches agy or its history.

Other env (all optional)
  AGY_GUARD_DIR              default ~/.agy-guard
  AGY_GUARD_LOG              JSONL path, or "off"          (default $AGY_GUARD_DIR/flows.jsonl)
  AGY_GUARD_LOG_REQUEST      what to keep of each request body (default hit)
                               summary  never; only a short summary (size, message count, last message)
                               hit      the full body only for calls whose response was a filter block
                               full     always. Every call re-sends the whole conversation, system prompt
                                        and tool list (~20 KB before any history), so this grows fast.
  AGY_GUARD_PROMPT_REASONS   promptFeedback.blockReason values treated as a block
  AGY_GUARD_FINISH_REASONS   candidates[].finishReason values treated as a block
  AGY_GUARD_MESSAGE          message of the replacement 400
  AGY_GUARD_COMPACT_MARKER   start of the last message of agy's compaction request (see above); set it to
                             an empty string to answer compaction blocks with the 400 as well
  AGY_GUARD_TRACE            1 = list every intercepted host/path in $AGY_GUARD_DIR/trace.log
"""
import json
import logging
import os
import re
import threading
import time

from mitmproxy import http

log = logging.getLogger("agy_guard")

MODE = os.environ.get("AGY_GUARD_MODE", "block")
if MODE not in ("block", "observe"):
    log.warning("agy_guard: unknown AGY_GUARD_MODE %r, using block", MODE)
    MODE = "block"
DIR = os.path.expanduser(os.environ.get("AGY_GUARD_DIR", "~/.agy-guard"))
LOG = os.environ.get("AGY_GUARD_LOG") or os.path.join(DIR, "flows.jsonl")
TRACE = os.environ.get("AGY_GUARD_TRACE") == "1"
LOG_REQUEST = os.environ.get("AGY_GUARD_LOG_REQUEST", "hit")
if LOG_REQUEST not in ("summary", "hit", "full"):
    log.warning("agy_guard: unknown AGY_GUARD_LOG_REQUEST %r, using hit", LOG_REQUEST)
    LOG_REQUEST = "hit"
MESSAGE = os.environ.get("AGY_GUARD_MESSAGE", "blocked by content filter")
COMPACT_MARKER = os.environ.get("AGY_GUARD_COMPACT_MARKER", "You have been working on the task described above")


def _reasons(name, default):
    return {x.strip() for x in os.environ.get(name, default).split(",") if x.strip()}


# Measured against agy 1.5.21: these are the values agy reports as "blocked by content safety filters".
PROMPT_REASONS = _reasons("AGY_GUARD_PROMPT_REASONS", "SAFETY,OTHER,BLOCKLIST,PROHIBITED_CONTENT,IMAGE_SAFETY,MODEL_ARMOR,JAILBREAK")
FINISH_REASONS = _reasons("AGY_GUARD_FINISH_REASONS",
                          "SAFETY,PROHIBITED_CONTENT,BLOCKLIST,SPII,RECITATION,IMAGE_SAFETY,IMAGE_PROHIBITED_CONTENT,IMAGE_RECITATION")

WATCH = re.compile(r":(stream)?[gG]enerateContent(\?|$)")
EVENT_END = re.compile(rb"\r\n\r\n|\n\n|\r\r")
DROP_HEADERS = {"authorization", "proxy-authorization", "cookie", "x-goog-api-key"}
_lock = threading.Lock()


def parse_event(raw):
    """One SSE event -> parsed JSON, or None when it carries no data (comments, keep-alives)."""
    lines = raw.decode("utf-8", "replace").splitlines()
    data = [l[6:] if l[5:6] == " " else l[5:] for l in lines if l.startswith("data:")]
    if not data:
        return None
    body = "\n".join(data)
    try:
        return json.loads(body)
    except ValueError:
        return {"_unparsed": body[:2000]}


def parse_body(raw):
    """A complete response body (SSE, one JSON object, or a JSON array) -> list of events."""
    s = raw.lstrip()
    if s[:1] in (b"{", b"["):
        try:
            obj = json.loads(s)
            return obj if isinstance(obj, list) else [obj]
        except ValueError:
            pass
    return [e for e in (parse_event(p) for p in EVENT_END.split(raw)) if e is not None]


def check_event(ev):
    """Why this event is a content-filter block, or None."""
    if not isinstance(ev, dict):
        return None
    resp = ev.get("response") if isinstance(ev.get("response"), dict) else ev
    fb = resp.get("promptFeedback")
    if isinstance(fb, dict) and fb.get("blockReason") in PROMPT_REASONS:
        return "promptFeedback.blockReason=" + fb["blockReason"]
    for cand in resp.get("candidates") or []:
        if isinstance(cand, dict) and cand.get("finishReason") in FINISH_REASONS:
            return "finishReason=" + cand["finishReason"]
    return None


def error_body():
    return {"error": {"code": 400, "message": MESSAGE, "status": "INVALID_ARGUMENT"}}


def error_response():
    return http.Response.make(400, json.dumps(error_body()).encode(), {"Content-Type": "application/json"})


def is_compaction(body):
    """agy's context compaction: the last message is a user message that asks for a continuation summary."""
    if not COMPACT_MARKER or not isinstance(body, dict):
        return False
    inner = body.get("request") if isinstance(body.get("request"), dict) else body
    contents = inner.get("contents")
    last = contents[-1] if isinstance(contents, list) and contents else None
    if not isinstance(last, dict) or last.get("role") != "user":
        return False
    return any(isinstance(p, dict) and isinstance(p.get("text"), str) and p["text"].lstrip().startswith(COMPACT_MARKER)
               for p in last.get("parts") or [])


def empty_block_response(events, stream):
    """A filter result with no content at all, in the shape of the upstream answer."""
    trace = next((e["traceId"] for e in events if isinstance(e, dict) and e.get("traceId")), "agy-guard")
    ev = {"response": {"candidates": [{"finishReason": "SAFETY", "index": 0}]}, "traceId": trace}
    if stream:
        return http.Response.make(200, b"data: " + json.dumps(ev).encode() + b"\r\n\r\n",
                                  {"Content-Type": "text/event-stream"})
    return http.Response.make(200, json.dumps(ev).encode(), {"Content-Type": "application/json"})


def summarize_request(body, size):
    """Small stand-in for the request body: the API is stateless, so the body is the whole conversation."""
    out = {"bytes": size}
    if not isinstance(body, dict):
        return out
    for k in ("model", "requestType", "requestId"):
        if k in body:
            out[k] = body[k]
    inner = body.get("request") if isinstance(body.get("request"), dict) else body
    contents = inner.get("contents")
    if isinstance(contents, list):
        out["contents"] = len(contents)
        last = contents[-1] if contents else None
        if isinstance(last, dict):
            parts = [p for p in last.get("parts") or [] if isinstance(p, dict)]
            text = "".join(p["text"] for p in parts if isinstance(p.get("text"), str))
            out["last"] = {"role": last.get("role"), "parts": sorted({k for p in parts for k in p}),
                           "text": text[:300]}
    return out


def write_log(rec):
    if LOG == "off":
        return
    try:
        os.makedirs(os.path.dirname(LOG) or ".", mode=0o700, exist_ok=True)
        data = memoryview((json.dumps(rec, ensure_ascii=False) + "\n").encode())
        with _lock:
            fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                while data:
                    data = data[os.write(fd, data):]
            finally:
                os.close(fd)
    except OSError as e:
        log.warning("agy_guard: cannot write %s: %s", LOG, e)


class AgyGuard:
    def running(self):
        log.warning("agy_guard: mode=%s log=%s", MODE, LOG)

    @staticmethod
    def _watched(flow):
        return flow.request.method == "POST" and WATCH.search(flow.request.path) is not None

    def request(self, flow):
        if TRACE:
            try:
                os.makedirs(DIR, mode=0o700, exist_ok=True)
                with open(os.path.join(DIR, "trace.log"), "a") as f:
                    f.write(f"{flow.request.pretty_host} {flow.request.path[:70]}\n")
            except OSError:
                pass

    def responseheaders(self, flow):
        if MODE != "observe" or not self._watched(flow):
            return
        resp = flow.response
        if resp.headers.get("content-encoding") or "text/event-stream" not in resp.headers.get("content-type", ""):
            return  # buffered; judged in response()
        st = {"buf": b"", "events": [], "hit": None, "recorded": False}
        flow.metadata["agy_guard"] = st

        def stream(data):
            # mitmproxy calls this once per upstream chunk, then once with b"" at the end.
            st["buf"] += data
            while True:
                m = EVENT_END.search(st["buf"])
                if m is None:
                    break
                raw, st["buf"] = st["buf"][:m.end()], st["buf"][m.end():]
                ev = parse_event(raw)
                if ev is not None:
                    st["events"].append(ev)
                    st["hit"] = st["hit"] or check_event(ev)
            return data

        resp.stream = stream

    def _finish_stream(self, flow):
        st = flow.metadata.get("agy_guard")
        if st is None or st["recorded"]:
            return False
        st["recorded"] = True
        self._record(flow, st["events"], st["hit"], "observed" if st["hit"] else "none")
        return True

    def response(self, flow):
        if not self._watched(flow):
            return
        if self._finish_stream(flow) or flow.response.stream:
            return
        try:
            events = parse_body(flow.response.get_content(strict=False) or b"")
        except ValueError as e:
            log.warning("agy_guard: cannot decode the model response (%s), passing it through", e)
            return
        hit = next((r for r in map(check_event, events) if r), None)
        compaction = bool(hit) and MODE == "block" and is_compaction(self._request_body(flow)[1])
        action = "none" if not hit else ("observed" if MODE == "observe" else "scrubbed" if compaction else "replaced")
        self._record(flow, events, hit, action)
        if action == "replaced":
            flow.response = error_response()
        elif action == "scrubbed":
            flow.response = empty_block_response(events, "streamGenerateContent" in flow.request.path)

    def error(self, flow):  # client or server went away mid-stream
        self._finish_stream(flow)

    @staticmethod
    def _request_body(flow):
        raw = flow.request.get_content(strict=False) or b""
        try:
            return raw, json.loads(raw or "null")
        except ValueError:
            return raw, None

    def _record(self, flow, events, hit, action):
        req = flow.request
        if hit:
            log.warning("agy_guard: %s on %s -> %s%s", hit, req.path.split("?")[0], action,
                        " (compaction request)" if action == "scrubbed" else "")
        raw, body = self._request_body(flow)
        keep = LOG_REQUEST == "full" or (LOG_REQUEST == "hit" and bool(hit))
        write_log({"t": time.time(), "host": req.pretty_host, "path": req.path,
                   "status": flow.response.status_code if flow.response else None,
                   "request_headers": {k: v for k, v in req.headers.items() if k.lower() not in DROP_HEADERS},
                   "request_summary": summarize_request(body, len(raw)), "request": body if keep else None,
                   "response_events": events,
                   "guard": {"mode": MODE, "matched": hit, "action": action}})


addons = [AgyGuard()]
