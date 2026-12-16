"""Compaction uses the same three retries and final HTTP 400 as a normal request.
Run through run_e2e.sh (block mode)."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from acp_client import Agy, AGY_BIN, WORK  # noqa: E402

GDIR = os.environ["AGY_GUARD_DIR"]
PORT = os.environ.get("PROXY_PORT", "3128")
UPLOG = f"{WORK}/up.jsonl"
SHAPES = ["FR_SAFETY", "MID_SAFETY", "FRT_SAFETY", "PF_SAFETY"]  # no content / text then block / text in the block event / prompt block
bad = []


def ups():
    return [json.loads(l) for l in open(UPLOG)] if os.path.exists(UPLOG) else []


def rules(**kw):
    with open(f"{WORK}/rules.json", "w") as f:
        json.dump(kw, f)


def expect(ok, what):
    if not ok:
        bad.append(what)
        print(f"   FAIL: {what}", flush=True)


a = Agy(cmd=[f"{REPO}/agy-guard", "--", AGY_BIN, "acp"], proxy=f"http://u:p@127.0.0.1:{PORT}",
        extra_env={"AGY_GUARD_DIR": GDIR, "AGY_GUARD_MODE": "block"})
expect("result" in a.login(), "login")
for shape in SHAPES:
    sid = a.new_session()
    rules(prompt_tokens=10)
    a.prompt(sid, "SC_OK hello", 40)
    rules(prompt_tokens=950000)  # the next answer reports a huge prompt: agy compacts before its next request
    a.prompt(sid, "SC_OK two", 40)
    rules(prompt_tokens=950000, compact=shape)
    before = len(ups())
    a.prompt(sid, "SC_OK turn3", 60)
    new = [x for x in ups()[before:] if x["agent"]]
    compact = [x for x in new if x["tag"] == "compact"]
    print(f"{shape:11} compaction attempts={len(compact)} main requests={len(new) - len(compact)}", flush=True)
    expect(len(compact) == 4, f"{shape}: one compaction request and three retries")
    expect(len({x["body_sha256"] for x in compact}) == 1, f"{shape}: unchanged request body")
    expect(len(new) == len(compact), f"{shape}: the 400 stops the turn")
    expect(not any(x["leaks"] for x in new), f"{shape}: no blocked text sent back")
a.close()

recs = [json.loads(l) for l in open(f"{GDIR}/flows.jsonl")]
actions = [r["guard"]["action"] for r in recs if r["guard"]["matched"]]
expect(actions == (["retry"] * 3 + ["replaced"]) * len(SHAPES), "one final 400 for each compaction")
print("RESULT:", "PASS" if not bad else f"FAIL ({len(bad)})")
sys.exit(1 if bad else 0)
