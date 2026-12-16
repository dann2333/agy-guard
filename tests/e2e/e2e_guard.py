"""End to end: agy -> agy-guard -> upstream proxy (with login) -> TLS fake Google.
Run through run_e2e.sh. Exit status is 1 if any expectation fails.
Env: AGY_GUARD_MODE (block|observe), AGY_GUARD_DIR, E2E_WORK, AGY_BIN, PROXY_PORT."""
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from acp_client import Agy, AGY_BIN, WORK  # noqa: E402

MODE = os.environ.get("AGY_GUARD_MODE", "block")
GDIR = os.environ["AGY_GUARD_DIR"]
PORT = os.environ.get("PROXY_PORT", "3128")
UPLOG = f"{WORK}/up.jsonl"
FILTER = ["PF_SAFETY", "PF_JAILBREAK", "PF_MODEL_ARMOR", "FR_PROHIBITED_CONTENT", "FR_SPII", "FR_IMAGE_RECITATION",
          "FR_IMAGE_PROHIBITED_CONTENT", "FRT_SAFETY", "MID_SAFETY"]
OTHER = ["FR_MAX_TOKENS", "FR_OTHER", "FR_UNEXPECTED_TOOL_CALL", "FR_TOO_MANY_TOOL_CALLS"]  # agy's non-filter retry paths: the guard must leave them alone
bad = []


def ups():
    return [json.loads(l) for l in open(UPLOG)] if os.path.exists(UPLOG) else []


def expect(ok, what):
    if not ok:
        bad.append(what)
        print(f"   FAIL: {what}", flush=True)


a = Agy(cmd=[f"{REPO}/agy-guard", "--", AGY_BIN, "acp"], proxy=f"http://u:p@127.0.0.1:{PORT}",
        extra_env={"AGY_GUARD_DIR": GDIR, "AGY_GUARD_MODE": MODE, "AGY_GUARD_TRACE": "1"})
login = a.login()
print("login:", json.dumps(login)[:120], flush=True)
expect("result" in login, "login")
for name in ["OK"] + (["RETRY"] if MODE == "block" else []) + FILTER + OTHER:
    sid = a.new_session()
    before = len(ups())
    r, ev = a.prompt(sid, f"SC_{name} go", 40)
    after = len(ups())
    mine = [x for x in ups()[before:after] if x["agent"] and x["tag"] == f"SC_{name}"]
    msgs = a.msgs(ev)
    text = "".join(t for _, t in msgs).strip()
    spread = msgs[-1][0] - msgs[0][0] if len(msgs) > 1 else 0.0
    print(f"{name:22} reqs={len(mine)} chunks={len(msgs)} spread={spread:.1f}s acp={text[:100]!r}", flush=True)
    a.prompt(sid, "SC_OK next", 40)
    nxt = [x for x in ups()[after:] if x["agent"] and x["tag"] == "SC_OK"]
    injected = nxt[0]["extra_user"] if nxt else None
    leaked = nxt[0]["model_texts"] if nxt else None
    if name == "OK":
        expect(len(mine) == 1 and text == "A B C", "OK: one request, text A B C")
        if MODE == "observe":
            expect(spread >= 1.0, "OK: streaming preserved (observe mode)")
    elif name == "RETRY":
        expect(len(mine) == 2 and text == "A B C", "RETRY: one replay, only the successful answer reaches agy")
        expect(injected == [] and nxt and not nxt[0]["leaks"], "RETRY: no injection or partial answer in history")
        expect(all(x["authorized"] for x in mine), "RETRY: authorization preserved")
    elif name in FILTER and MODE == "block":
        expect(len(mine) == 4, f"{name}: one request and three retries, got {len(mine)}")
        expect(len({x["body_sha256"] for x in mine}) == 1, f"{name}: request body unchanged")
        expect("code 400" in text, f"{name}: ACP shows the 400")
        expect(injected == [] and leaked == [], f"{name}: nothing injected or kept in the next request ({injected} {leaked})")
    elif name in FILTER:
        expect(len(mine) >= 2, f"{name}: passed through untouched (agy retries)")
    else:
        expect(len(mine) >= 2, f"{name}: not treated as a filter by the guard")
# agy is still running here: the hit lines must already be in guard.log (not only after the guard exits)
live = open(f"{GDIR}/guard.log", errors="replace").read() if os.path.exists(f"{GDIR}/guard.log") else ""
if MODE == "block":
    expect(live.count("-> replaced") == len(FILTER),
           f"guard.log has {len(FILTER)} hit lines while agy is running (got {live.count('-> replaced')})")
a.close()

path = f"{GDIR}/flows.jsonl"
recs = [json.loads(l) for l in open(path)] if os.path.exists(path) else []
raw = open(path).read() if recs else ""
actions = collections.Counter(r["guard"]["action"] for r in recs)
print("guard log:", len(recs), "records, actions", dict(actions))
expect(bool(recs), "flows.jsonl written")
expect(all((r["request"] is not None) == bool(r["guard"]["matched"]) for r in recs),
       "full request body kept only for calls that hit")
expect(all(r["request_summary"]["bytes"] > 0 for r in recs), "request summary present")
expect("Bearer" not in raw and "fake-local-token" not in raw, "no credentials in flows.jsonl")
if recs:
    expect(oct(os.stat(path).st_mode & 0o777) == "0o600", "flows.jsonl mode 600")
expect(actions.get("retry", 0) == (3 * len(FILTER) + 1 if MODE == "block" else 0), "number of transparent retries")
expect(actions.get("replaced", 0) == (len(FILTER) if MODE == "block" else 0), "number of replaced responses")
trace = f"{GDIR}/trace.log"
hosts = sorted({l.split()[0] for l in open(trace)}) if os.path.exists(trace) else []
print("hosts decrypted:", hosts)
expect(all("cloudcode-pa" in h for h in hosts) and hosts, "only the cloudcode host is decrypted")
plog = open(f"{WORK}/proxy.log").read().splitlines()
print("upstream proxy saw:", dict(collections.Counter(l.split(" auth=")[0].split()[1] for l in plog)))
expect(plog and all(l.endswith("auth=ok") for l in plog), "all upstream CONNECTs carried the proxy login")
print("RESULT:", "PASS" if not bad else f"FAIL ({len(bad)})")
sys.exit(1 if bad else 0)
