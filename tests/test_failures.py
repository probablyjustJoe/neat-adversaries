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


# All passes must not silently turn into a recommendation on an empty pool.
wid = S.chair_create({"id": "empty-discovery", "brief": "Test", "discovery": "on"})
for member in ("chatgpt", "gemini", "claude"):
    sub(member, wid)
try:
    S.chair_decide(wid, {"n": "1", "then": "next", "ruling": "Review all"})
except ValueError as e:
    check("No candidates" in str(e) and S.current_round(S.load_ws(wid)[0])["status"] == "unsealed",
          "empty discovery cannot advance and remains closable")
else:
    check(False, "empty discovery advanced")
S.chair_decide(wid, {"n": "1", "then": "close", "ruling": "No candidates"})

# 1. Unseal interrupted while writing the digest: round is still unsealed, nothing lands late, page repairs it
wid = make("fail-unseal")
sub("chatgpt", wid)
sub("gemini", wid)
fail_once("DIGEST.md")
try:
    S.chair_unseal(wid, {})
    check(True, "a digest write failure doesn't fail the unseal")
except S.StoreError:
    check(False, "a digest write failure doesn't fail the unseal")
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
    check(True, "a retried identical ruling is a quiet no-op")
except ValueError:
    check(False, "a retried identical ruling is a quiet no-op")
try:
    S.chair_rule(wid, {"n": "1", "ruling": "Something else."})
    check(False, "a different ruling on an already-ruled round is refused")
except ValueError:
    check(True, "a different ruling on an already-ruled round is refused")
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

# 7b. Round 2 findings
# The last submission is saved but auto-unseal hits a storage error: accepted anyway, round heals on next read
wid = make("last-fail", ("chatgpt", "claude"))
sub("chatgpt", wid)
fail_once("workshop.json")
r = sub("claude", wid)
S.STORE.put = real_put
check(r.get("accepted") is True and not r.get("unsealed"), "last submission + storage error: still told 'accepted'")
check(S.load_ws(wid)[0]["rounds"][0]["status"] == "open", "(the round really was left open)")
rd = S.ws_read("chatgpt", wid)
check(rd["current_round"]["status"] == "unsealed" and "2 of 2" in rd["earlier_rounds"][0]["digest"],
      "the next read finishes the unseal and shows the digest")

# One-box decision is one save: a storage error can't leave it ruled-but-not-advanced
fail_once("workshop.json")
try:
    S.chair_decide(wid, {"n": "1", "ruling": "Next: try X.", "then": "next"})
except S.StoreError:
    pass
S.STORE.put = real_put
ws, _ = S.load_ws(wid)
check(ws["rounds"][0]["status"] == "unsealed" and len(ws["rounds"]) == 1, "failed decision changes nothing")
S.chair_decide(wid, {"n": "1", "ruling": "Next: try X.", "then": "next"})
ws, _ = S.load_ws(wid)
check(ws["rounds"][0]["status"] == "ruled" and ws["rounds"][1]["prompt"] == "Next: try X.", "retrying the same decision works")
fail_once("RULINGS.md")
for p_ in ("chatgpt", "claude"):
    sub(p_, wid, n=2)
S.chair_decide(wid, {"n": "2", "ruling": "Done.", "then": "close"})
S.STORE.put = real_put
ws, _ = S.load_ws(wid)
check(ws["status"] == "closed", "a failed RULINGS.md export doesn't block closing")
S.heal(ws)
r_, _ = S.STORE.get(S.wpath(wid, "RULINGS.md"))
check(r_ and r_.count("## Round 2") == 1, "rulings file repaired on the next view")

# Push endpoints: exact hosts are exact
check(not S.push_endpoint_ok("https://evilfcm.googleapis.com/x") and S.push_endpoint_ok("https://fcm.googleapis.com/fcm/send/x")
      and S.push_endpoint_ok("https://web.push.apple.com/Q") and not S.push_endpoint_ok("https://web.push.apple.com/Q\r\nX: 1"),
      "push endpoint check: exact hosts exact, Apple subdomains ok, no control characters")

# Bare numeric IDs count toward the next number
S.chair_create({"brief": "x", "id": "077"})
check(S.next_id("Next one").startswith("078-"), "a bare ID like 077 counts when numbering the next workshop")

# ws_source never lists the data folder, even if it sits inside the code folder
os.makedirs(os.path.join(S.CODE_DIR, "tmpdata", "workshops"), exist_ok=True)
open(os.path.join(S.CODE_DIR, "tmpdata", "workshops", "secret.json"), "w").write("{}")
S.DATA_DIR = os.path.join(S.CODE_DIR, "tmpdata")
files = S.source_files()
import shutil  # noqa: E402
shutil.rmtree(os.path.join(S.CODE_DIR, "tmpdata"))
check(not any(f.startswith("tmpdata") for f in files), "ws_source skips a data folder inside the code folder")

# 8. Push notifications: encrypted the way a phone expects (RFC 8291), signed with VAPID (RFC 8292)
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
import base64 as B, hashlib as H, hmac as M, time as T  # noqa: E402

phone = ec.generate_private_key(ec.SECP256R1())
phone_pub = phone.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
auth = os.urandom(16)
b64 = lambda b: B.urlsafe_b64encode(b).rstrip(b"=").decode()
S.save_subscription({"endpoint": "https://web.push.apple.com/QPHONE", "keys": {"p256dh": b64(phone_pub), "auth": b64(auth)}})
S.save_subscription({"endpoint": "https://web.push.apple.com/QGONE", "keys": {"p256dh": b64(phone_pub), "auth": b64(auth)}})
sent = []


def fake_post(endpoint, body, headers):
    sent.append((endpoint, body, headers))
    return 410 if endpoint.endswith("QGONE") else 201
S._post_push = fake_post


def phone_decrypt(body):
    salt, rs, idlen = body[:16], int.from_bytes(body[16:20], "big"), body[20]
    as_pub, ct = body[21:21 + idlen], body[21 + idlen:]
    shared = phone.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub))
    hk = lambda salt, ikm, info, n: M.new(M.new(salt, ikm, H.sha256).digest(), info + b"\x01", H.sha256).digest()[:n]
    ikm = hk(auth, shared, b"WebPush: info\x00" + phone_pub + as_pub, 32)
    pt = AESGCM(hk(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)).decrypt(hk(salt, ikm, b"Content-Encoding: nonce\x00", 12), ct, None)
    assert rs == 4096 and pt.endswith(b"\x02")
    return json.loads(pt[:-1])


n = S.notify("Hello", "Body text", "/chair/w/x", tag="t")
endpoint, body, headers = sent[0]
msg = phone_decrypt(body)
check(n == 1 and msg == {"title": "Hello", "body": "Body text", "url": "/chair/w/x", "tag": "t"},
      "a notification decrypts on the phone side to exactly what was sent")
tok = headers["Authorization"].split("t=")[1].split(",")[0]
k = headers["Authorization"].split("k=")[1]
h64, c64, sig = tok.split(".")
claims = json.loads(B.urlsafe_b64decode(c64 + "=="))
pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), B.urlsafe_b64decode(k + "=="))
raw = B.urlsafe_b64decode(sig + "==")
try:
    pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{h64}.{c64}".encode(), ec.ECDSA(hashes.SHA256()))
    ok = True
except Exception:
    ok = False
check(ok and claims["aud"] == "https://web.push.apple.com" and claims["exp"] > T.time() and claims["sub"],
      "VAPID signature verifies, with the push service as audience")
check(headers["Content-Encoding"] == "aes128gcm" and headers["TTL"] and k == S.vapid_public(), "push headers are what Apple expects")
check([x["endpoint"] for x in S.load_subs()[0]] == ["https://web.push.apple.com/QPHONE"], "a phone that's gone (410) is dropped")

# 9. The last submission sends "everyone's in"; a stale round sends one reminder
sent.clear()
wid = make("notify", ("chatgpt", "claude"))
sub("chatgpt", wid)
sub("claude", wid)
T.sleep(0.5)
check(any("everyone's in" in phone_decrypt(b)["title"] for _, b, _ in sent), "last one in sends an \"everyone's in\" notification")
sent.clear()
wid = make("stale", ("chatgpt", "gemini"))
sub("chatgpt", wid)
later = T.time() + 4 * 3600
S.check_reminders(later)
S.check_reminders(later + 900)
msgs = [m for m in (phone_decrypt(b) for _, b, _ in sent) if m["url"] == f"/chair/w/{wid}"]
check(len(msgs) == 1 and "waiting on gemini" in msgs[0]["title"], "a round open 3+ hours sends exactly one reminder naming who's missing")

print()
print(f"{len(FAILS)} failure(s)" if FAILS else "All checks passed.")
sys.exit(1 if FAILS else 0)
