"""Interrupted writes, the submit/unseal race, and input edge cases (workshop 002 findings).

Runs server.py's functions directly against a local folder and injects storage failures.
    python3 tests/test_failures.py
"""
import json
import os
import secrets
import sys
import tempfile

os.environ.update(DATA_DIR=tempfile.mkdtemp(), OWNER_PASSWORD="x" * 16, SECRET_KEY=secrets.token_hex(32))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import server as S  # noqa: E402

FAILS = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what)
    if not ok:
        FAILS.append(what)


real_put = S.STORE.put


def fail_once(match):
    """Make the next STORE.put whose path contains `match` raise a storage error."""
    state = {"armed": True}

    def put(path, *a, **k):
        if state["armed"] and match in path:
            state["armed"] = False
            raise S.StoreError(502, "simulated GitHub outage")
        return real_put(path, *a, **k)
    S.STORE.put = put


def make(wid, people=("chatgpt", "claude", "gemini")):
    f = {"brief": f"# {wid}\n\nbody", "id": wid}
    for p in people:
        f[f"p_{p}"], f[f"src_{p}"] = "on", "remote-brain"
    return S.chair_create(f)


def sub(who, wid, n=1, **kw):
    return S.ws_submit(who, wid, n, kw or {"move": "pass", "reason": "ok"})


# 1. Unseal interrupted while writing the digest: round is still unsealed, nothing lands late, page repairs it
wid = make("fail-unseal")
sub("chatgpt", wid)
sub("gemini", wid)
fail_once("DIGEST.md")
try:
    S.chair_unseal(wid, {})
    check(False, "simulated digest failure raised")
except S.StoreError:
    pass
ws, _ = S.load_ws(wid)
check(ws["rounds"][0]["status"] == "unsealed", "interrupted unseal: the round is unsealed, not stranded open")
check(not sub("claude", wid).get("accepted"), "interrupted unseal: no submission can land afterwards")
S.STORE.put = real_put
S.ensure_files(ws)
d, _ = S.STORE.get(S.wpath(wid, "rounds", "r1", "DIGEST.md"))
check(d and "2 of 3" in d, "interrupted unseal: the digest is rebuilt on the next view, no Git surgery")

# 2. Ruling interrupted while writing RULINGS.md: one ruling, one ledger row, retry is refused cleanly
fail_once("RULINGS.md")
try:
    S.chair_rule(wid, {"n": "1", "ruling": "Keep it.", "ledger": "idea | claude | chatgpt | gemini | kept"})
except S.StoreError:
    pass
S.STORE.put = real_put
try:
    S.chair_rule(wid, {"n": "1", "ruling": "Keep it.", "ledger": "idea | claude | chatgpt | gemini | kept"})
    check(False, "a second ruling on the same round is refused")
except ValueError:
    check(True, "a retried ruling is refused instead of duplicated")
ws, _ = S.load_ws(wid)
S.ensure_files(ws)
r, _ = S.STORE.get(S.wpath(wid, "RULINGS.md"))
l, _ = S.STORE.get(S.wpath(wid, "LEDGER.md"))
check(r.count("## Round 1") == 1 and "Keep it." in r, "interrupted ruling: RULINGS.md has it exactly once after repair")
check(l.count("| 1 | idea |") == 1, "interrupted ruling: LEDGER.md has the row exactly once")

# 3. Create interrupted after brief.md: the same ID works on retry
fail_once("workshop.json")
try:
    make("fail-create")
except S.StoreError:
    pass
S.STORE.put = real_put
check(make("fail-create") == "fail-create", "interrupted create: retrying the same ID works")

# 4. Race: Joe unseals while a submission is between its checks and its write
wid = make("race", ("chatgpt", "claude"))
sub("chatgpt", wid)
real_validate = S.validate


def validate_then_unseal(s, ws):
    out = real_validate(s, ws)
    S.chair_unseal(wid, {})         # Joe taps Unseal at exactly this moment
    return out
S.validate = validate_then_unseal
r = sub("claude", wid)
S.validate = real_validate
check(r.get("accepted") is False, "race: a submission that loses to Unseal is refused, never silently dropped")
check(S.read_sub(wid, 1, "claude") is None, "race: nothing written after the digest")

# 5. Last one in unseals; chair-only pointers stay out of the shared digest
wid = make("private")
sub("chatgpt", wid)
sub("gemini", wid)
r = sub("claude", wid, move="critique", verdict="keep", strongest_attack="a",
        facts=[{"claim": "SECRET-ARCHIVE-CLAIM", "source_type": "private", "source": "archive, ask the chair"}])
check(r.get("unsealed") is True, "the last submission unseals the round")
d = S.ws_read("gemini", wid)["earlier_rounds"][0]["digest"]
check("SECRET-ARCHIVE-CLAIM" not in d and "1 chair-only pointer withheld" in d, "shared digest withholds chair-only pointers")
ws, _ = S.load_ws(wid)
check("SECRET-ARCHIVE-CLAIM" in S.results_html(ws, ws["rounds"][0]), "chair page shows the chair-only pointer to Joe")

# 6. Redirect addresses with control characters are refused
check(S.participant_for("https://chatgpt.com/cb\r\nX-Test: 1") is None, "redirect with CR/LF is refused")
check(S.participant_for("https://chatgpt.com/cb") == "chatgpt", "a normal redirect still works")

# 7. Lockout is per address
for _ in range(8):
    S.record_fail("6.6.6.6")
check(S.locked_out("6.6.6.6") and not S.locked_out("1.2.3.4"), "wrong passwords from one address don't lock out another")

print()
print(f"{len(FAILS)} failure(s)" if FAILS else "All checks passed.")
sys.exit(1 if FAILS else 0)
