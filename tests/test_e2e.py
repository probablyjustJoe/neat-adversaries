#!/usr/bin/env python3
"""End-to-end test: runs server.py on a local folder and walks a whole workshop.

    python3 tests/test_e2e.py            # records in a temporary local folder
    python3 tests/test_e2e.py --github   # records through a stand-in GitHub contents API

Standard library only. Uses fake app hosts (chatgpt.test, claude.test, gemini.test) so the
sign-in flow runs exactly as in production without contacting anyone.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "..", "server.py")
PORT = 18765
PASSWORD = "correct horse battery staple"
FAILS = []


def check(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        FAILS.append(label)


def req(method, path, body=None, headers=None, form=False, body_bytes=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    h = dict(headers or {})
    data = body_bytes
    if body is not None:
        if form:
            data = urllib.parse.urlencode(body, doseq=True).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
    c.request(method, path, data, h)
    r = c.getresponse()
    out = r.status, dict(r.getheaders()), r.read().decode(errors="replace")
    c.close()
    return out


def multipart(path, fields, files, cookie):
    """POST multipart/form-data like a browser: fields {name: value}, files [(field, filename, bytes, type)]."""
    b = "----neat" + secrets.token_hex(8)
    out = b""
    for k, v in fields.items():
        out += f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    for field, fname, data, ctype in files:
        out += (f'--{b}\r\nContent-Disposition: form-data; name="{field}"; filename="{fname}"\r\n'
                f'Content-Type: {ctype}\r\n\r\n').encode() + data + b"\r\n"
    out += f"--{b}--\r\n".encode()
    return req("POST", path, None, {"Cookie": cookie, "Content-Type": f"multipart/form-data; boundary={b}",
                                    "Content-Length": str(len(out))}, body_bytes=out)


def call_raw(tok, name, args):
    s, _, b = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": args}}, {"Authorization": f"Bearer {tok}"})
    return json.loads(b)["result"]


def sign_in(who):
    ru = f"https://{who}.test/cb"
    s, _, b = req("POST", "/register", {"redirect_uris": [ru], "client_name": who})
    assert s == 201, b
    cid = json.loads(b)["client_id"]
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {"client_id": cid, "redirect_uri": ru, "response_type": "code",
              "code_challenge": challenge, "code_challenge_method": "S256", "state": "xyz"}
    s, _, page = req("GET", "/authorize?" + urllib.parse.urlencode(params))
    assert s == 200 and f"as <b>{who}</b>" in page, page[:300]
    s, h, _ = req("POST", "/authorize", dict(params, password=PASSWORD), form=True)
    assert s == 302, s
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(h["Location"]).query)["code"][0]
    s, _, b = req("POST", "/token", {"grant_type": "authorization_code", "code": code, "redirect_uri": ru,
                                     "client_id": cid, "code_verifier": verifier}, form=True)
    assert s == 200, b
    return json.loads(b)["access_token"]


def call(tok, name, args):
    s, _, b = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": name, "arguments": args}},
                  {"Authorization": f"Bearer {tok}"})
    assert s == 200, (s, b)
    res = json.loads(b)["result"]
    return json.loads(res["content"][0]["text"]) if not res["content"][0]["text"].startswith("Error") else {"error": res["content"][0]["text"]}


def chunked_call(tok):
    """Two chunked POSTs on one keep-alive connection, the way Gemini sends them."""
    import socket
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                       "params": {"name": "ws_list", "arguments": {}}}).encode()
    def one():
        mid = len(body) // 2
        chunks = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in (body[:mid], body[mid:])) + b"0\r\n\r\n"
        return (b"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + tok.encode() +
                b"\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n" + chunks)
    s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    f = s.makefile("rb")
    ok = True
    for _ in range(2):
        s.sendall(one())
        status = f.readline()
        headers = {}
        while True:
            line = f.readline().strip()
            if not line:
                break
            k, _, v = line.decode().partition(":")
            headers[k.strip().lower()] = v.strip()
        data = f.read(int(headers.get("content-length", 0)))
        ok = ok and b" 200 " in status and b'you_are' in data and b"gemini" in data
    s.close()
    return ok


class Chair:
    def __init__(self):
        s, h, _ = req("POST", "/chair/login", {"password": PASSWORD}, form=True)
        assert s == 303, s
        self.cookie = h["Set-Cookie"].split(";")[0]
        s, _, page = self.get("/chair")
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)

    def get(self, path):
        return req("GET", path, headers={"Cookie": self.cookie})

    def post(self, path, fields, csrf=True):
        f = dict(fields)
        if csrf:
            f["csrf"] = self.csrf
        return req("POST", path, f, {"Cookie": self.cookie}, form=True)


def main():
    env = dict(os.environ, OWNER_PASSWORD=PASSWORD, SECRET_KEY=secrets.token_hex(32),
               PORT=str(PORT), PUBLIC_URL=f"http://127.0.0.1:{PORT}",
               PARTICIPANT_HOSTS="chatgpt.test=chatgpt,claude.test=claude,gemini.test=gemini")
    fake = None
    if "--github" in sys.argv:
        print("Store: fake GitHub contents API")
        fake = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_github.py"), str(PORT + 1)])
        env.update(GITHUB_TOKEN="test-token", GITHUB_API=f"http://127.0.0.1:{PORT + 1}")
        env.pop("DATA_DIR", None)
        time.sleep(0.5)
    else:
        print("Store: local folder")
        env["DATA_DIR"] = tempfile.mkdtemp(prefix="adv-")
    proc = subprocess.Popen([sys.executable, SERVER], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                if req("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.1)
        run()
    finally:
        proc.terminate()
        proc.wait()
        if fake:
            fake.terminate()
            fake.wait()
    print(f"\n{len(FAILS)} failure(s)" if FAILS else "\nAll checks passed.")
    sys.exit(1 if FAILS else 0)


def run():
    # --- sign-in
    s, _, b = req("POST", "/register", {"redirect_uris": ["https://evil.example/cb"]})
    check(s == 400, "register refuses an unknown redirect host")
    s, _, _ = req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    check(s == 401, "MCP refuses calls without a token")
    tok = {w: sign_in(w) for w in ("chatgpt", "claude", "gemini")}
    check(all(tok.values()), "all three models sign in and get tokens")
    check(chunked_call(tok["gemini"]), "chunked request bodies (how Gemini sends them) work, twice on one connection")

    # --- chair
    s, _, page = req("POST", "/chair/login", {"password": "wrong"}, form=True)
    check("Wrong password" in page, "chair sign-in refuses a wrong password")
    chair = Chair()
    s, _, page = chair.post("/chair/create", {"title": "t"}, csrf=False)
    check(s == 400 and "expired" in page, "chair forms need the CSRF field")
    s, h, page = chair.post("/chair/create", {
        "title": "Remote Brain film", "id": "001-film", "brief": "Make a 60-second film.",
        "prompt": "Draft 01: three desks, one chair.",
        "p_chatgpt": "on", "src_chatgpt": "remote-brain,archive",
        "p_claude": "on", "src_claude": "remote-brain,archive",
        "p_gemini": "on", "src_gemini": "remote-brain"})
    check(s == 303 and h.get("Location") == "/chair/w/001-film", "chair creates a workshop and opens round 1")

    # --- list / read
    lst = call(tok["gemini"], "ws_list", {})
    check(lst["you_are"] == "gemini" and lst["workshops"][0]["id"] == "001-film", "ws_list shows the workshop, identity from sign-in")
    rd = call(tok["gemini"], "ws_read", {"id": "001-film"})
    check("Conversation History (archive): NOT everyone" in rd["citation_rules"] and "missing: gemini" in rd["citation_rules"],
          "room rules: archive is ask-the-chair because Gemini can't reach it")
    check("Remote Brain: everyone here can reach it" in rd["citation_rules"], "room rules: Remote Brain is quotable")

    # --- submit: validate before lock
    r = call(tok["gemini"], "ws_submit", {"id": "001-film", "round": 1,
                                          "submission": {"move": "critique", "verdict": "revise"}})
    check(r.get("accepted") is False and "strongest_attack" in r["error"], "missing strongest_attack is rejected")
    r = call(tok["gemini"], "ws_submit", {"id": "001-film", "round": 1, "submission": {
        "move": "critique", "verdict": "revise", "strongest_attack": "GEMINI-SECRET-ATTACK <script>x</script>",
        "counter_proposal": "Cut Act IV."}})
    check(r.get("accepted") is True, "Gemini's fixed submission is accepted after a rejection")
    r = call(tok["gemini"], "ws_submit", {"id": "001-film", "round": 1, "submission": {"move": "pass", "reason": "again"}})
    check(r.get("accepted") is False and "already submitted" in r["error"], "a second submission is refused (final)")

    r = call(tok["claude"], "ws_submit", {"id": "001-film", "round": 1, "submission": {
        "move": "critique", "verdict": "keep", "strongest_attack": "x",
        "facts": [{"claim": "Joe said X", "source_type": "archive", "source": "conv 6af4"}]}})
    check(r.get("accepted") is False and "ask the chair" in r["error"], "citing the archive in a room with Gemini is rejected")
    r = call(tok["claude"], "ws_submit", {"id": "001-film", "round": 1, "submission": {
        "move": "critique", "verdict": "kill", "strongest_attack": "CLAUDE-ATTACK",
        "facts": [{"claim": "The line isn't Joe's", "source_type": "private", "source": "archive, ask the chair"},
                  {"claim": "Remote Brain says no ending", "source_type": "remote-brain", "source": "active/projects/jj-game.md"}],
        "hypotheses": [{"claim": "Viewers won't parse a game rule on mute", "test": "Show 3 people with sound off"}]}})
    check(r.get("accepted") is True, "kill without a counter-proposal is fine; private pointer and Remote Brain cite accepted")
    r = call(tok["claude"], "ws_submit", {"id": "001-film", "round": 1, "submission": {
        "move": "critique", "verdict": "revise", "strongest_attack": "y"}})
    check(r.get("accepted") is False, "Claude can't overwrite its own submission")

    # --- the seal
    rd = call(tok["chatgpt"], "ws_read", {"id": "001-film"})
    blob = json.dumps(rd)
    check("GEMINI-SECRET-ATTACK" not in blob and "CLAUDE-ATTACK" not in blob, "sealed: ChatGPT can't see peers' work")
    check("submitted" not in json.dumps(rd["current_round"]).replace("your_submission", ""),
          "sealed: ChatGPT can't tell who has submitted")
    check(rd["current_round"]["your_submission"] is None, "ChatGPT sees its own (empty) submission state")
    r = call(tok["chatgpt"], "ws_submit", {"id": "001-film", "round": 1, "submission": {"move": "pass"}})
    check(r.get("accepted") is False and "reason" in r["error"], "Pass without a reason is rejected")
    r = call(tok["chatgpt"], "ws_submit", {"id": "001-film", "round": 2, "submission": {"move": "pass", "reason": "x"}})
    check("isn't open" in r.get("error", ""), "submitting to the wrong round is refused")

    # --- chair page while sealed: two of three in, copy-prompt box, no auto-unseal yet
    s, hh, page = chair.get("/chair/w/001-film")
    check(page.count("submitted</span>") == 2 and page.count("waiting</span>") == 1, "chair sees two in, one waiting")
    check("Check neat.adversaries workshop 001-film and submit your part of round 1." in page and 'class="copybtn"' in page,
          "chair page has a ready-to-copy nudge prompt")
    check("<script>" not in page and '<script src="/chair/app.js"' in page and "script-src 'self'" in hh.get("Content-Security-Policy", ""),
          "no inline scripts; the page loads app.js from the server only")
    check("GEMINI-SECRET-ATTACK" not in page, "still sealed with one missing")

    r = call(tok["chatgpt"], "ws_submit", {"id": "001-film", "round": 1,
                                           "submission": {"move": "pass", "reason": "Agree with the cut."}})
    check(r.get("accepted") is True and r.get("unsealed") is True, "last one in: accepted and the round unseals by itself")
    s, _, page = chair.get("/chair/w/001-film")
    check("GEMINI-SECRET-ATTACK" in page and "<script>x</script>" not in page and "&lt;script&gt;" in page,
          "digest is on the chair page, with model text escaped")
    rd = call(tok["chatgpt"], "ws_read", {"id": "001-film"})
    dig = rd["earlier_rounds"][0]["digest"]
    check("GEMINI-SECRET-ATTACK" in dig and "CLAUDE-ATTACK" in dig and "Agree with the cut" in dig,
          "after unsealing everyone reads the digest")
    check("| **Verdict** |" in dig, "digest has the side-by-side table")
    r = call(tok["gemini"], "ws_submit", {"id": "001-film", "round": 1, "submission": {"move": "pass", "reason": "late"}})
    check("No round is open" in r.get("error", ""), "no submissions after unsealing")

    # --- rule, ledger, next round
    s, _, page = chair.post("/chair/w/001-film/next", {"prompt": "too early"})
    check(s == 400, "can't open round 2 before ruling")
    s, _, page = chair.post("/chair/w/001-film/rule", {"n": "1", "ruling": "Cut Act IV. Keep the swap.",
                                                      "ledger": "Swap as climax | claude | chatgpt | gemini | kept\nbad line | x"})
    check(s == 400 and "5 parts" in page, "malformed ledger line is rejected")
    s, _, _ = chair.post("/chair/w/001-film/rule", {"n": "1", "ruling": "Cut Act IV. Keep the swap.",
                                                   "ledger": "Swap as climax | claude | chatgpt | gemini | kept"})
    check(s == 303, "chair records a ruling with a ledger line")
    s, _, page = chair.get("/chair/w/001-film")
    check("Swap as climax" in page and "Cut Act IV. Keep the swap." in page, "ruling and ledger show on the chair page")
    s, _, _ = chair.post("/chair/w/001-film/next", {"prompt": "Draft 02"})
    check(s == 303, "chair opens round 2")
    rd = call(tok["claude"], "ws_read", {"id": "001-film"})
    check(rd["current_round"]["round"] == 2 and rd["earlier_rounds"][0]["ruling"].startswith("Cut Act IV"),
          "round 2 is open and round 1's ruling is visible to participants")

    # --- one box: rule and send to the next round in a single step
    for who in ("chatgpt", "claude", "gemini"):
        call(tok[who], "ws_submit", {"id": "001-film", "round": 2, "submission": {"move": "pass", "reason": "fine"}})
    s, _, page = chair.get("/chair/w/001-film")
    check("Your call" in page and "Send to round 3" in page and page.count("<textarea") >= 2, "unsealed round shows one ruling box")
    s, _, _ = chair.post("/chair/w/001-film/decide", {"n": "2", "ruling": "Now try the ending twice.", "then": "next"})
    rd = call(tok["claude"], "ws_read", {"id": "001-film"})
    check(s == 303 and rd["current_round"]["round"] == 3 and rd["current_round"]["prompt"] == "Now try the ending twice."
          and rd["earlier_rounds"][1]["ruling"] == "Now try the ending twice.",
          "one box: the ruling is recorded and becomes round 3's prompt")

    # --- input edge cases and lockout (workshop 002 findings)
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.putrequest("POST", "/chair/login"); c.putheader("Content-Length", "-1"); c.endheaders()
    r = c.getresponse(); r.read(); c.close()
    check(r.status == 400, "negative Content-Length is refused, not read to the end")
    s, _, page = req("POST", "/chair/login", {"password": ["a", "b"]}, {"X-Real-IP": "9.9.9.9"}, form=True)
    check(s == 200 and "Wrong password" in page, "a repeated form field is handled, not a crash")
    for _ in range(8):
        req("POST", "/chair/login", {"password": "nope"}, {"X-Real-IP": "7.7.7.7"}, form=True)
    s, _, page = req("POST", "/chair/login", {"password": PASSWORD}, {"X-Real-IP": "7.7.7.7"}, form=True)
    check("Too many" in page, "eight wrong passwords lock out that address")
    s, h, _ = req("POST", "/chair/login", {"password": PASSWORD}, {"X-Real-IP": "8.8.8.8"}, form=True)
    check(s == 303, "Joe can still sign in from his own address")
    s, _, page = chair.post("/chair/create", {"brief": "MY-LONG-BRIEF-TEXT", "csrf": "stale"}, csrf=False)
    check(s == 400 and "MY-LONG-BRIEF-TEXT" in page, "an expired form shows back what Joe typed")
    s, _, body = req("GET", "/health")
    check("data_repo" not in body, "/health doesn't name the data repo")

    # --- ws_source: the running code, readable without GitHub
    r = call(tok["gemini"], "ws_source", {})
    check("server.py" in r.get("files", []) and ".env" not in json.dumps(r), "ws_source lists the server's files")
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
              "params": {"name": "ws_source", "arguments": {"path": "server.py", "start": 1, "lines": 5}}}),
              {"Authorization": f"Bearer {tok['gemini']}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    raw = c.getresponse().read().decode(); c.close()
    check("lines 1-5 of" in raw and "Next page" in raw and "    1  " in raw, "ws_source pages when asked")
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
              "params": {"name": "ws_source", "arguments": {"path": "server.py"}}}),
              {"Authorization": f"Bearer {tok['gemini']}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    raw = c.getresponse().read().decode(); c.close()
    head = json.loads(raw)["result"]["content"][0]["text"].split("\n", 1)[0]
    check(head.endswith("End of file.") and "lines 1-" in head, f"ws_source returns all of server.py in one call by default ({head})")
    r = call(tok["gemini"], "ws_source", {"path": "../../etc/passwd"})
    check("No such file" in r.get("error", ""), "ws_source refuses anything outside the code")

    # --- chair app: installable, notifications
    for path, ctype in (("/chair/manifest.webmanifest", "manifest+json"), ("/sw.js", "javascript"),
                        ("/chair/app.js", "javascript"), ("/chair/icon-180.png", "image/png"), ("/apple-touch-icon.png", "image/png")):
        s, h, _ = req("GET", path)
        check(s == 200 and ctype in h.get("Content-Type", ""), f"{path} is served without signing in")
    s, _, page = chair.get("/chair")
    check('id="push"' in page and 'rel="manifest"' in page and "apple-touch-icon" in page, "chair home is installable and offers notifications")
    sub = {"endpoint": "https://web.push.apple.com/QTEST", "keys": {"p256dh": "x", "auth": "y"}}
    s, _, _ = chair.post("/chair/push/subscribe", {"sub": json.dumps(sub)}, csrf=False)
    check(s == 400, "subscribing needs the CSRF token")
    s, _, _ = req("POST", "/chair/push/subscribe", {"csrf": chair.csrf, "sub": {"endpoint": "https://evil.example/x", "keys": {"p256dh": "x", "auth": "y"}}},
                  {"Cookie": chair.cookie})
    check(s == 400, "a push endpoint that isn't a real push service is refused")
    s, _, body = req("POST", "/chair/push/subscribe", {"csrf": chair.csrf, "sub": sub}, {"Cookie": chair.cookie})
    check(s == 200 and json.loads(body).get("ok"), "the chair app can register a phone for notifications")

    # --- attachments
    import struct, zlib
    def png(w, h):
        raw = b"".join(b"\x00" + b"\xf0\x4b\x0b" * w for _ in range(h))
        chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    img = png(40, 30)
    s, h, page = multipart("/chair/create", {"csrf": chair.csrf, "brief": "Poster review\n\nIs this orange too loud?", "id": "poster-review"},
                           [("files", "My Poster (final).png", img, "image/png"), ("files", "notes.md", b"line one\nline two\n", "text/markdown")],
                           chair.cookie)
    check(s == 303 and h.get("Location") == "/chair/w/poster-review", f"one box + attachments creates the workshop ({s})")
    rd = call(tok["gemini"], "ws_read", {"id": "poster-review"})
    names = [a["name"] for a in rd.get("attachments", [])]
    check(names == ["My-Poster-final.png", "notes.md"] and "ws_file" in rd.get("attachments_note", ""),
          f"ws_read lists attachments with safe names ({names})")
    res = call_raw(tok["gemini"], "ws_file", {"id": "poster-review", "name": "My-Poster-final.png"})
    imgs = [c for c in res["content"] if c["type"] == "image"]
    check(imgs and base64.b64decode(imgs[0]["data"]) == img and imgs[0]["mimeType"] == "image/png",
          "ws_file returns the image itself, byte for byte, as MCP image content")
    res = call_raw(tok["claude"], "ws_file", {"id": "poster-review", "name": "notes.md"})
    check("lines 1-2 of 2" in res["content"][0]["text"] and "    2  line two" in res["content"][0]["text"], "ws_file returns text with line numbers")
    res = call_raw(tok["gemini"], "ws_file", {"id": "poster-review"})
    kinds = [c["type"] for c in res["content"]]
    check(kinds.count("image") == 1 and any("line two" in c.get("text", "") for c in res["content"]),
          "ws_file with no name returns every attachment in one call")
    r = call(tok["claude"], "ws_file", {"id": "poster-review", "name": "../workshop.json"})
    check("No attachment" in r.get("error", ""), "ws_file only opens listed attachments")
    s, h, body = chair.get("/chair/w/poster-review/f/My-Poster-final.png")
    check(s == 200 and h.get("Content-Type") == "image/png" and h.get("X-Content-Type-Options") == "nosniff"
          and "sandbox" in json.dumps(h), "chair page serves the attachment, sandboxed")
    s, _, page = chair.get("/chair/w/poster-review")
    check('class="files"' in page and "My-Poster-final.png" in page and 'action="/chair/w/poster-review/attach"' in page,
          "workshop page shows attachments and an Attach form")
    s, _, _ = multipart("/chair/w/poster-review/attach", {"csrf": chair.csrf}, [("files", "My Poster (final).png", img, "image/png")], chair.cookie)
    rd = call(tok["gemini"], "ws_read", {"id": "poster-review"})
    check(s == 303 and [a["name"] for a in rd["attachments"]][-1] == "My-Poster-final-2.png", "same name attached twice gets -2, never overwrites")
    s, _, page = multipart("/chair/create", {"csrf": chair.csrf, "brief": "KEEP-THIS-BRIEF"}, [("files", "virus.exe", b"MZ", "application/octet-stream")], chair.cookie)
    check(s == 400 and "attach images" in page and "KEEP-THIS-BRIEF" in page, "unsupported file type refused, brief shown back")
    s, _, page = multipart("/chair/create", {"csrf": chair.csrf, "brief": "x"}, [("files", "big.png", b"\x89PNG" + b"0" * (10 * 1024 * 1024 + 1), "image/png")], chair.cookie)
    check(s == 400 and "over 10 MB" in page, "a file over 10 MB is refused")
    for who in ("chatgpt", "claude", "gemini"):
        call(tok[who], "ws_submit", {"id": "poster-review", "round": 1, "submission": {"move": "pass", "reason": "ok"}})
    s, _, _ = multipart("/chair/w/poster-review/decide", {"csrf": chair.csrf, "n": "1", "ruling": "Round 2: compare these.", "then": "next"},
                        [("files", "v2.png", img, "image/png")], chair.cookie)
    rd = call(tok["claude"], "ws_read", {"id": "poster-review"})
    check(s == 303 and rd["current_round"]["round"] == 2 and any(a["name"] == "v2.png" and a["round"] == 2 for a in rd["attachments"]),
          "ruling + attachment: next round opens with the file attached to it")

    s, _, _ = multipart("/chair/w/poster-review/decide", {"csrf": chair.csrf, "n": "1", "ruling": "Round 2: compare these.", "then": "next"}, [], chair.cookie)
    rd = call(tok["claude"], "ws_read", {"id": "poster-review"})
    check(s == 303 and rd["current_round"]["round"] == 2, "the same ruling sent twice (double tap) is a no-op, not an error")

    # --- one-box start: just the brief
    s, h, _ = chair.post("/chair/create", {"brief": "# Stress test the chair page\n\nBreak it if you can."})
    wid1 = (h.get("Location") or "").rsplit("/", 1)[-1]
    rd = call(tok["gemini"], "ws_read", {"id": wid1}) if wid1 else {}
    check(s == 303 and wid1 == "002-stress-test-the-chair-page" and rd.get("title") == "Stress test the chair page"
          and rd.get("participants") == ["chatgpt", "claude", "gemini"] and "respond to the brief" in rd["current_round"]["prompt"],
          f"one box: title from the first line, everyone invited, numbered ID ({wid1})")
    s, _, page = chair.post("/chair/create", {"brief": "   "})
    check(s == 400, "an empty box is refused")
    for who in ("chatgpt", "claude", "gemini"):
        call(tok[who], "ws_submit", {"id": wid1, "round": 1, "submission": {"move": "pass", "reason": "ok"}})
    s, _, _ = chair.post(f"/chair/w/{wid1}/decide", {"n": "1", "ruling": "Done.", "then": "close"})
    lst = call(tok["claude"], "ws_list", {})
    check(s == 303 and all(w["id"] != wid1 for w in lst["workshops"]), "one box: rule and close")

    # --- automatic IDs
    s, h, _ = chair.post("/chair/create", {"title": "neat.adversaries v0.1 — security and design review", "id": "",
                                           "brief": "b", "prompt": "p", "p_gemini": "on", "src_gemini": "remote-brain"})
    check(s == 303 and h.get("Location") == "/chair/w/003-neat-adversaries-v0-1-security",
          f"blank ID gets the next number and a slug ({h.get('Location')})")

    # --- a fresh participant changes the room rules
    s, _, _ = chair.post("/chair/create", {"title": "Mixed", "id": "009-mixed", "brief": "b", "prompt": "p",
                                           "p_claude": "on", "src_claude": "remote-brain,archive", "extra": "fresh"})
    rd = call(tok["claude"], "ws_read", {"id": "009-mixed"})
    check("Remote Brain: NOT everyone" in rd["citation_rules"], "with a fresh model, Remote Brain becomes ask-the-chair")
    r = call(tok["claude"], "ws_submit", {"id": "009-mixed", "round": 1, "submission": {
        "move": "critique", "verdict": "keep", "strongest_attack": "x",
        "facts": [{"claim": "c", "source_type": "remote-brain", "source": "memory/profile.md"}]}})
    check(r.get("accepted") is False, "Remote Brain citation refused in a mixed room")
    s, _, page = chair.post("/chair/w/009-mixed/manual", {"who": "fresh", "json": json.dumps(
        {"move": "critique", "verdict": "replace", "strongest_attack": "outsider view", "counter_proposal": "z"})})
    check(s == 303, "chair enters the fresh model's submission by hand")
    r = call(tok["gemini"], "ws_read", {"id": "009-mixed"})
    check("not a participant" in r.get("error", ""), "a model not invited can't read the workshop")
    s, _, page = chair.get("/chair/w/009-mixed")
    check("CLAUDE" not in page and "outsider view" not in page, "one still missing: no auto-unseal")
    s, _, _ = chair.post("/chair/w/009-mixed/unseal", {})
    s, _, page = chair.get("/chair/w/009-mixed")
    check(s == 200 and "outsider view" in page, "chair can still unseal by hand without waiting")
    s, _, _ = chair.post("/chair/w/009-mixed/close", {})
    lst = call(tok["claude"], "ws_list", {})
    check(all(w["id"] != "009-mixed" for w in lst["workshops"]), "closed workshops drop off ws_list")


    # Discovery: a single proposal survives two identical submissions and wins.
    wid = "robin"
    path = "/chair/w/" + wid
    s, _, page = chair.get("/chair")
    check('name="discovery" checked' in page and "Neon" in page, "default chair protocol credits Neon")
    s, _, _ = chair.post("/chair/create", {"id": wid, "brief": "Report attendance", "discovery": "on"})
    check(s == 303, "start discovery")

    def read():
        return call(tok["claude"], "ws_read", {"id": wid})

    def send(who, n, **fields):
        return call(tok[who], "ws_submit", {"id": wid, "round": n, "submission": fields})

    def advance(n):
        status, _, _ = chair.post(path + "/decide", {"n": str(n), "ruling": "Compare cost and time", "then": "next"})
        check(status == 303, f"advance after {n}")

    check(not send("claude", 1, move="critique", verdict="keep", strongest_attack="x")["accepted"],
          "no verdicts before discovery")
    send("gemini", 1, move="discover", options=["Hosted <service>", "Hosted <service>"],
         facts=[{"claim": "HIDDEN-FACT", "source_type": "private", "source": "ask Joe"}])
    check("Hosted" not in json.dumps(read()), "discovery sealed")
    send("claude", 1, move="discover", options=["Script"])
    send("chatgpt", 1, move="discover", options=["Script"])
    check(not read()["earlier_rounds"], "no discovery attribution during chair handoff")
    s, _, page = chair.get(path)
    check("proposed once" in page and "Hosted &lt;service&gt;" in page and "HIDDEN-FACT" in page,
          "chair sees escaped, attributed singleton and private evidence")
    advance(1)
    rd = read()
    check(rd["current_round"]["candidates"] == {"C1": "Hosted <service>", "C2": "Script"}
          and not rd["earlier_rounds"], "full deduplicated pool without votes or sources of proposals")
    review = dict(move="evaluate", preferred="C1", why="quickest", assessments={"C2": "custom"})
    check(not send("claude", 2, **review)["accepted"], "cannot skip singleton")
    review["assessments"]["C1"] = "lowest setup time"
    check(not send("claude", 2, **dict(review, preferred="C3"))["accepted"], "unknown winner rejected")
    send("gemini", 2, **review)
    check("quickest" not in json.dumps(read()), "other evaluations stay sealed")
    send("claude", 2, **review)
    send("chatgpt", 2, **review)
    history = json.dumps(read()["earlier_rounds"])
    check("HIDDEN-FACT" not in history and history.count("**Preferred:** C1") == 3
          and "Hosted <service>" in history, "singleton wins and private fact stays private")
    for n, stage in [(3, "Adversarial review"), (4, "Final recommendation")]:
        advance(n - 1)
        check(read()["current_round"]["phase"] == stage, stage)
        for who in ("gemini", "chatgpt", "claude"):
            send(who, n, move="critique", verdict="keep", strongest_attack="C1 has recurring costs")
    s, _, _ = chair.post(path + "/decide", {"n": "4", "ruling": "Adopt C1", "then": "close"})
    check(s == 303 and read()["status"] == "closed", "Joe closes after recommendations")


if __name__ == "__main__":
    main()
