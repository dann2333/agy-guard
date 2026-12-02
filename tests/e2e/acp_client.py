"""ACP client for `agy acp` using the 'Log in with Google' path, through a local proxy (test use).
Everything lives under E2E_WORK (default /tmp/agy-guard-e2e); AGY_BIN is the agy binary."""
import json, os, queue, shutil, subprocess, threading, time, urllib.parse, urllib.request

WORK = os.environ.get("E2E_WORK", "/tmp/agy-guard-e2e")
HOME, WS, HERE = f"{WORK}/home", f"{WORK}/ws", WORK
AGY_BIN = os.environ.get("AGY_BIN") or shutil.which("agy")


class Agy:
    def __init__(self, proxy="http://127.0.0.1:8899", ca=f"{HERE}/test_base.pem", extra_env=None, cmd=None):
        shutil.rmtree(f"{HOME}/.gemini", ignore_errors=True)
        os.makedirs(HOME, exist_ok=True)
        os.makedirs(WS, exist_ok=True)
        os.makedirs(f"{HERE}/fakebin", exist_ok=True)
        self.urlfile = f"{HERE}/auth_url.txt"
        if os.path.exists(self.urlfile):
            os.remove(self.urlfile)
        opener = f"{HERE}/fakebin/xdg-open"
        with open(opener, "w") as f:
            f.write(f'#!/bin/sh\necho "$1" >> {self.urlfile}\n')
        os.chmod(opener, 0o755)
        env = {"HOME": HOME, "PATH": f"{HERE}/fakebin:" + os.environ.get("PATH", "/usr/bin:/bin"), "DISPLAY": ":0",
               "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "NO_PROXY": "127.0.0.1,localhost",
               "SSL_CERT_FILE": ca, "BROWSER": opener, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "1"}
        env.update(extra_env or {})
        self.err = f"{HERE}/oauth.err"
        self.p = subprocess.Popen(cmd or [AGY_BIN, "acp"], cwd=WS, env=env, text=True, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=open(self.err, "w"))
        self.q, self.events, self.n, self.cb_done = queue.Queue(), [], 0, False
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            try:
                self.q.put((time.time(), json.loads(line)))
            except ValueError:
                pass

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def _handle(self, t, m):
        if "method" in m and "id" in m:  # agent -> client request (permissions etc.): decline
            self._send({"jsonrpc": "2.0", "id": m["id"], "result": {"outcome": {"outcome": "cancelled"}}})
        elif m.get("method") == "session/update":
            self.events.append((t, m["params"]["update"]))

    def call(self, method, params, timeout=60, on_tick=None):
        self.n += 1
        rid = self.n
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        end = time.time() + timeout
        while time.time() < end:
            if on_tick:
                on_tick()
            try:
                t, m = self.q.get(timeout=0.3)
            except queue.Empty:
                continue
            if m.get("id") == rid and "method" not in m:
                return m
            self._handle(t, m)
        return {"timeout": method}

    def drain(self, secs=1.5):
        end = time.time() + secs
        while time.time() < end:
            try:
                t, m = self.q.get(timeout=0.3)
            except queue.Empty:
                continue
            self._handle(t, m)

    def _browser(self):
        if self.cb_done:
            return
        urls = open(self.urlfile).read().split() if os.path.exists(self.urlfile) else []
        if not urls:
            urls = [w for w in open(self.err).read().split() if w.startswith("https://accounts.google.com")]
        if not urls:
            return
        self.cb_done = True
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(urls[0]).query)
        redirect = qs.get("redirect_uri", [""])[0]
        cb = redirect + "?" + urllib.parse.urlencode({"code": "fake-local-code", "state": qs.get("state", [""])[0]})
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(cb, timeout=10)

    def login(self):
        self.call("initialize", {"protocolVersion": 1, "clientCapabilities": {}})
        return self.call("authenticate", {"methodId": "oauth-personal"}, 40, self._browser)

    def new_session(self):
        r = self.call("session/new", {"cwd": WS, "mcpServers": []})
        self.drain(1)
        return r["result"]["sessionId"]

    def prompt(self, sid, text, timeout=90):
        self.events.clear()
        r = self.call("session/prompt", {"sessionId": sid, "prompt": [{"type": "text", "text": text}]}, timeout)
        self.drain(1.5)
        return r, list(self.events)

    def msgs(self, events):
        return [(t, u["content"]["text"]) for t, u in events if u["sessionUpdate"] == "agent_message_chunk"]

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(10)
        except Exception:
            self.p.kill()
