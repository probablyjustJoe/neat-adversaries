#!/usr/bin/env python3
"""Real-browser check of the sign-in page (needs Playwright + Chromium):

    python3 tests/test_browser_signin.py

Submits the owner password in Chromium and confirms the browser follows the redirect back to the
app's callback with a code. Guards against a Content-Security-Policy that blocks it, which
plain HTTP tests can't see (Dec 14, 2026: form-action 'self' silently stalled Claude's sign-in).
"""
import os,sys,subprocess,time,secrets,tempfile,asyncio,base64,hashlib,json,urllib.parse
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import test_e2e as t
env=dict(os.environ,OWNER_PASSWORD=t.PASSWORD,SECRET_KEY=secrets.token_hex(32),DATA_DIR=tempfile.mkdtemp(),PORT=str(t.PORT),PUBLIC_URL=f"http://127.0.0.1:{t.PORT}",PARTICIPANT_HOSTS="claude.test=claude")
p=subprocess.Popen([sys.executable,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','server.py')],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL); time.sleep(1)
ru="https://claude.test/cb"
s,_,b=t.req("POST","/register",{"redirect_uris":[ru],"client_name":"Claude"}); cid=json.loads(b)["client_id"]
v=secrets.token_urlsafe(32); ch=base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
q=urllib.parse.urlencode({"client_id":cid,"redirect_uri":ru,"response_type":"code","code_challenge":ch,"code_challenge_method":"S256","state":"s1"})
from playwright.async_api import async_playwright
async def m():
    async with async_playwright() as pw:
        b=await pw.chromium.launch(); pg=await b.new_page()
        seen=[]; blocked=[]
        pg.on("request", lambda r: seen.append(r.url))
        pg.on("console", lambda msg: blocked.append(msg.text) if "Content Security Policy" in msg.text else None)
        await pg.route("https://claude.test/**", lambda route: route.fulfill(status=200, body="callback reached"))
        await pg.goto(f"http://127.0.0.1:{t.PORT}/authorize?{q}")
        await pg.fill("input[name=password]", t.PASSWORD)
        await pg.click("button")
        await pg.wait_for_timeout(1500)
        hit=[u for u in seen if u.startswith("https://claude.test/cb")]
        ok = bool(hit) and "code=" in hit[0] and not blocked
        print(("PASS" if ok else "FAIL") + " browser follows the sign-in redirect to the app with a code", blocked[:1])
        if not ok:
            sys.exit(1)
        await b.close()
try:
    asyncio.run(m())
finally:
    p.terminate()
