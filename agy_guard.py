"""agy_guard - mitmproxy addon for the Antigravity CLI (agy).

Watches :streamGenerateContent and :generateContent. AGY_GUARD_MODE:
  block    Buffer each answer. On a content filter hit, replay the original request up to
           AGY_GUARD_RETRIES times (default 5, 0 disables). Only an unflagged response or
           a final HTTP 400 reaches agy. No partial text from a blocked answer gets through.
  observe  Stream the response through untouched and only record it.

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
  AGY_GUARD_TRACE            1 = list every intercepted host/path in $AGY_GUARD_DIR/trace.log
"""
import asyncio
import json
import logging
import os
import re
import socket
import threading
import time
import zlib

from mitmproxy import ctx, http
from mitmproxy.addons.clientplayback import ReplayHandler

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
def _int_env(name, default):
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        log.warning("agy_guard: invalid %s %r, using %d", name, raw, default)
        return default


RETRIES = max(0, _int_env("AGY_GUARD_RETRIES", 5))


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
    # SSE line breaks are CR/LF only. Unicode separators can occur inside JSON strings.
    lines = re.split(r"\r\n?|\n", raw.decode("utf-8", "replace"))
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


async def replay(flow):
    """Use mitmproxy's own TLS, proxy and authentication settings for each attempt."""
    retry = flow.copy()
    retry.is_replay = "request"
    retry.response = None
    handler = ReplayHandler(retry, ctx.options)
    try:
        await asyncio.wait_for(handler.replay(), timeout=getattr(ctx.options, "tcp_timeout", 600))
    finally:
        # On cancellation the replay's server connection may still be open.
        for conn in list(handler.transports):
            handler.close_connection(conn)
    if retry.error or retry.response is None:
        raise OSError(retry.error.msg if retry.error else "no upstream response")
    # A close-delimited replay ends on a different connection from the client's.
    response = retry.response
    if response.raw_content and "transfer-encoding" not in response.headers:
        response.headers.setdefault("content-length", str(len(response.raw_content)))
    return response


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
        log.warning("agy_guard: mode=%s retries=%d log=%s", MODE, RETRIES, LOG)
        ready_port = os.environ.pop("AGY_GUARD_READY_PORT", None)
        token = os.environ.pop("AGY_GUARD_READY_TOKEN", None)
        if ready_port and token:
            for host, port in ctx.master.addons.get("proxyserver").listen_addrs():
                if host == "127.0.0.1":
                    try:
                        with socket.create_connection(("127.0.0.1", int(ready_port)), timeout=5) as sock:
                            sock.sendall(f"{token} {port}\n".encode("ascii"))
                    except OSError as e:
                        log.warning("agy_guard: cannot report readiness to 127.0.0.1:%s: %s", ready_port, e)
                    break

    @staticmethod
    def _watched(flow):
        return flow.request.method == "POST" and WATCH.search(flow.request.path) is not None

    def request(self, flow):
        if TRACE:
            try:
                os.makedirs(DIR, mode=0o700, exist_ok=True)
                with open(os.path.join(DIR, "trace.log"), "a", encoding="utf-8", errors="replace") as f:
                    f.write(f"{flow.request.pretty_host} {flow.request.path[:70]}\n")
            except OSError:
                pass

    def responseheaders(self, flow):
        if MODE != "observe" or not self._watched(flow):
            return
        resp = flow.response
        encoding = resp.headers.get("content-encoding", "").strip().lower()
        if encoding not in ("", "identity", "gzip") or "text/event-stream" not in resp.headers.get("content-type", "").lower():
            return  # buffered; judged in response()
        # Forward wire bytes immediately. Decode only the copy used for logging.
        state = flow.metadata["agy_guard"] = {"buf": bytearray(), "decode_error": None}
        buf = state["buf"]
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else None

        def stream(data):
            nonlocal decoder
            if decoder is None:
                buf.extend(data)
            else:
                chunk = data
                try:
                    while chunk:
                        if decoder.eof:
                            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        buf.extend(decoder.decompress(chunk))
                        chunk = decoder.unused_data
                except zlib.error as e:
                    log.warning("agy_guard: cannot decode gzip stream for logging (%s)", e)
                    state["decode_error"] = str(e)
                    resp.stream = True
            return data

        resp.stream = stream

    def _finish_stream(self, flow):
        state = flow.metadata.pop("agy_guard", None)
        if state is None:
            return False
        buf = state["buf"]
        decode_error = state["decode_error"]
        # Use the same parser as block mode, including the last event without a blank line.
        events = parse_body(bytes(buf))
        hit = next((r for r in map(check_event, events) if r), None)
        self._record(flow, events, hit, "observed" if hit else "none", decode_error=decode_error)
        return True

    async def response(self, flow):
        # Replays also pass through this hook. Only the original flow owns the retry loop.
        if flow.is_replay == "request" or not self._watched(flow):
            return
        if self._finish_stream(flow) or flow.response.stream:
            return
        for attempt in range(1, RETRIES + 2):
            try:
                events = parse_body(flow.response.get_content(strict=False) or b"")
            except ValueError as e:
                log.warning("agy_guard: cannot decode the model response (%s)", e)
                self._record(flow, [{"_decode_error": str(e)}], None, "decode_error", attempt, decode_error=str(e))
                if attempt > 1:
                    flow.response = error_response()
                return
            hit = next((r for r in map(check_event, events) if r), None)
            if not hit or MODE == "observe":
                self._record(flow, events, hit, "observed" if hit else "none", attempt)
                return

            again = attempt <= RETRIES and flow.client_conn.connected
            self._record(flow, events, hit, "retry" if again else "replaced", attempt)
            # Never leave a blocked answer on the live flow while waiting for the next one.
            flow.response = error_response()
            if not again:
                return
            try:
                flow.response = await replay(flow)
            except (OSError, asyncio.TimeoutError) as e:
                log.warning("agy_guard: retry %d failed (%s), returning 400", attempt, e)
                return

    def error(self, flow):  # client or server went away mid-stream
        self._finish_stream(flow)

    @staticmethod
    def _request_body(flow):
        raw = flow.request.get_content(strict=False) or b""
        try:
            return raw, json.loads(raw or "null")
        except ValueError:
            return raw, None

    def _record(self, flow, events, hit, action, attempt=1, decode_error=None):
        req = flow.request
        if hit:
            log.warning("agy_guard: %s on %s -> %s (attempt %d)", hit, req.path.split("?")[0], action, attempt)
        raw, body = self._request_body(flow)
        keep = LOG_REQUEST == "full" or (LOG_REQUEST == "hit" and bool(hit))
        guard_info = {"mode": MODE, "matched": hit, "action": action, "attempt": attempt}
        if decode_error:
            guard_info["decode_error"] = decode_error
        write_log({"t": time.time(), "host": req.pretty_host, "path": req.path,
                   "status": flow.response.status_code if flow.response else None,
                   "request_headers": {k: v for k, v in req.headers.items() if k.lower() not in DROP_HEADERS},
                   "request_summary": summarize_request(body, len(raw)), "request": body if keep else None,
                   "response_events": events,
                   "guard": guard_info})


addons = [AgyGuard()]
