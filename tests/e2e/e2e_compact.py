"""End to end, block mode: a filter block on agy's compaction request must not abort the turn or wedge the session.

agy compacts the history with an extra model call once the reported prompt size is large. Answered with a 400
that call would end every turn, because the history stays too long and the next turn compacts again.
The guard answers it with an empty filter result instead; agy retries, then goes on with a locally built summary.
Run through run_e2e.sh (block mode). Exit status is 1 if any expectation fails."""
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
    for turn in (3, 4):  # the second turn shows the session is not wedged
        before = len(ups())
        r, ev = a.prompt(sid, f"SC_OK turn{turn}", 60)
        new = [x for x in ups()[before:] if x["agent"]]
        compact = [x for x in new if x["tag"] == "compact"]
        main = [x for x in new if x["tag"] != "compact"]
        text = "".join(t for _, t in a.msgs(ev))
        print(f"{shape:11} turn {turn}: compaction attempts={len(compact)} main requests={len(main)} "
              f"stop={r.get('result', {}).get('stopReason')} text={text.strip()[:30]!r}", flush=True)
        expect(len(compact) >= 2, f"{shape} turn {turn}: agy retried the compaction ({len(compact)})")
        expect(len(compact) <= 10, f"{shape} turn {turn}: compaction retries are bounded ({len(compact)})")
        expect(len(main) == 1, f"{shape} turn {turn}: the turn went on to its own request ({len(main)})")
        expect("400" not in text and "blocked" not in text, f"{shape} turn {turn}: no error shown ({text.strip()[:60]!r})")
        expect(not any(x["leaks"] for x in new), f"{shape} turn {turn}: nothing of the blocked answer was sent back")
        expect(not any(x["extra_user"] and any("Error" in t or "blocked" in t for t in x["extra_user"]) for x in main),
               f"{shape} turn {turn}: no error message injected into the history")
a.close()

recs = [json.loads(l) for l in open(f"{GDIR}/flows.jsonl")]
scrubbed = [r for r in recs if r["guard"]["action"] == "scrubbed"]
print("guard log:", len(recs), "records,", len(scrubbed), "scrubbed,", sum(r["guard"]["action"] == "replaced" for r in recs), "replaced")
expect(len(scrubbed) >= 2 * len(SHAPES) * 2, "compaction blocks were scrubbed")
expect(all(r["guard"]["action"] != "replaced" for r in recs), "no 400 was returned for these calls")
glog = open(f"{GDIR}/guard.log", errors="replace").read()
expect("-> scrubbed (compaction request)" in glog, "guard.log names the compaction case")
print("RESULT:", "PASS" if not bad else f"FAIL ({len(bad)})")
sys.exit(1 if bad else 0)
