"""Local stand-in for the Google endpoints agy uses on the 'Log in with Google' path.
Plain HTTP on 127.0.0.1 only. The scenario is picked by an SC_<KIND>_<REASON> tag in the user prompt."""
import hashlib, json, os, re, time, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WORK = os.environ.get("E2E_WORK", "/tmp/agy-guard-e2e")
os.makedirs(WORK, exist_ok=True)
LOG = os.environ.get("UP_LOG", os.path.join(WORK, "up.jsonl"))
DELAY = float(os.environ.get("EV_DELAY", "0.5"))
GZIP = os.environ.get("UP_GZIP") == "1"
CHUNKED = os.environ.get("UP_CHUNKED") == "1"  # HTTP/1.1 chunked stream: a cut-off is then visible to the client
USAGE = {"promptTokenCount": 10, "candidatesTokenCount": 3, "totalTokenCount": 13}
RULES = os.path.join(WORK, "rules.json")  # optional, re-read per request: {"prompt_tokens": N, "compact": "FR_SAFETY"}
COMPACT = "You have been working on the task described above"  # agy's compaction request ends with this message
RETRY_SEEN = set()  # SC_RETRY succeeds only on an identical second request
LEAK_MARKERS = ("PART1", "TEXT_IN_BLOCKED_EVENT")  # text that only blocked answers contain


def text_ev(t):
    return {"candidates": [{"content": {"role": "model", "parts": [{"text": t}]}, "index": 0}]}


def fin_ev(reason, text=None):
    c = {"finishReason": reason, "index": 0}
    if text:
        c["content"] = {"role": "model", "parts": [{"text": text}]}
    return {"candidates": [c], "usageMetadata": USAGE}


def events_for(tag):
    kind, _, reason = tag[3:].partition("_")
    if kind == "PF":
        return [{"promptFeedback": {"blockReason": reason}, "usageMetadata": USAGE}]
    if kind == "FR":
        return [fin_ev(reason)]
    if kind == "FRT":
        return [fin_ev(reason, "TEXT_IN_BLOCKED_EVENT")]
    if kind == "MID":
        return [text_ev("PART1 "), text_ev("PART2 "), fin_ev(reason)]
    return [text_ev("A "), text_ev("B "), text_ev("C"), fin_ev("STOP")]


def user_texts(contents):
    return [p.get("text", "") for c in contents if c["role"] == "user" for p in c["parts"] if "text" in p]


def tag_of(contents):
    for t in reversed(user_texts(contents)):
        if t.startswith("<USER_REQUEST>"):
            m = re.search(r"SC_[A-Z_]+", t)
            return m.group(0) if m else "SC_OK"
    return "SC_OK"


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1" if CHUNKED else "HTTP/1.0"
    def log_message(self, *a):
        pass

    def send_obj(self, status, obj, ctype="application/json"):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if "userinfo" in self.path:
            return self.send_obj(200, {"id": "1", "email": "local-test@example.com", "verified_email": True})
        self.send_obj(200, {})

    def do_POST(self):
        try:
            self.handle_post()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def handle_post(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        p = self.path
        if p.startswith("/token"):
            return self.send_obj(200, {"access_token": "fake-local-token", "refresh_token": "fake-local-refresh",
                                       "expires_in": 3599, "token_type": "Bearer",
                                       "scope": "https://www.googleapis.com/auth/cloud-platform"})
        if "loadCodeAssist" in p:
            tier = {"id": "standard-tier", "name": "Mock", "isDefault": True}
            return self.send_obj(200, {"currentTier": tier, "allowedTiers": [tier],
                                       "cloudaicompanionProject": "mock-project"})
        if "fetchAvailableModels" in p:
            m = {"displayName": "Gemini 3.1 Pro (Low)", "supportsThinking": True, "maxTokens": 1000000,
                 "maxOutputTokens": 65535, "model": "MODEL_PLACEHOLDER_M36",
                 "apiProvider": "API_PROVIDER_GOOGLE_GEMINI", "modelProvider": "MODEL_PROVIDER_GOOGLE"}
            return self.send_obj(200, {"models": {"gemini-3.1-pro-low": m},
                                       "defaultAgentModelId": "gemini-3.1-pro-low",
                                       "agentModelSorts": [{"displayName": "Recommended", "groups": [
                                           {"modelIds": ["gemini-3.1-pro-low"]}]}]})
        if "generatecontent" in p.lower():
            body = json.loads(raw)
            req = body.get("request", body)
            agent = bool(req.get("tools"))
            tag = tag_of(req["contents"]) if agent else "aux"
            try:
                rules = json.load(open(RULES))
            except (OSError, ValueError):
                rules = {}
            # the reported prompt size is what makes agy decide to compact the history
            pt = int(rules.get("prompt_tokens", 10))
            USAGE.update(promptTokenCount=pt, totalTokenCount=pt + 3)
            texts = user_texts(req["contents"])
            compact = agent and bool(texts) and texts[-1].lstrip().startswith(COMPACT)
            events = events_for(tag) if agent else [text_ev("mock title")]
            digest = hashlib.sha256(raw).hexdigest()
            if tag == "SC_RETRY" and digest not in RETRY_SEEN:
                RETRY_SEEN.add(digest)
                events = events_for("SC_MID_SAFETY")
            if compact:
                tag = "compact"
                events = events_for("SC_" + rules.get("compact", "OK"))
            with open(LOG, "a") as f:
                f.write(json.dumps({"t": time.time(), "agent": agent, "tag": tag, "path": p,
                                    "body_sha256": digest, "authorized": bool(self.headers.get("Authorization")),
                                    "leaks": [m for m in LEAK_MARKERS if m in raw.decode("utf-8", "replace")],
                                    "extra_user": [t[:110] for t in texts if not t.startswith("<USER_REQUEST>")],
                                    "model_texts": [x.get("text", "")[:30] for c in req["contents"]
                                                    if c["role"] == "model" for x in c["parts"] if "text" in x]}) + "\n")
            if "streamGenerateContent" not in p:
                return self.send_obj(200, {"response": events[-1], "traceId": "mock"})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            if GZIP:
                self.send_header("Content-Encoding", "gzip")
            if CHUNKED:
                self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            co = zlib.compressobj(wbits=31) if GZIP else None
            for i, ev in enumerate(events):
                data = b"data: " + json.dumps({"response": ev, "traceId": "mock"}).encode() + b"\r\n\r\n"
                if co:
                    data = co.compress(data) + co.flush(zlib.Z_SYNC_FLUSH)
                self.wfile.write((b"%x\r\n" % len(data) + data + b"\r\n") if CHUNKED else data)
                self.wfile.flush()
                if i < len(events) - 1:
                    time.sleep(DELAY)
            if co:
                tail = co.flush()
                self.wfile.write((b"%x\r\n" % len(tail) + tail + b"\r\n") if CHUNKED and tail else tail)
                self.wfile.flush()
            if CHUNKED:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            return
        self.send_obj(200, {})


srv = ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("UP_PORT", "8770"))), H)
if os.environ.get("UP_TLS_CERT"):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.environ["UP_TLS_CERT"], os.environ["UP_TLS_KEY"])
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
