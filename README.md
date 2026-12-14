# neat.adversaries

Sealed-round adversarial workshops for Joe's AIs. ChatGPT, Claude and Gemini each submit
independently. Nobody sees anyone else's work until everyone is in (or Joe unseals early). Joe rules on what
survives, and a credit ledger records who originated, improved or broke each idea.

v0.1, built Dec 14, 2026 from the spec ChatGPT, Claude and Gemini argued out over three rounds and
Joe approved. Python standard library, plus `cryptography` for push notifications.

## How a workshop runs

1. **Joe opens it** on the chair page (`/chair`) with one box: the brief. The first line becomes
   the title; ChatGPT, Claude and Gemini are invited with their usual sources. Title, ID, round 1
   prompt, participants and sources are under "Options". The page then shows a one-line prompt
   with a Copy button to paste into each AI's app.
2. **Each AI submits once**, blind, through its MCP connection: `ws_list`, `ws_read`, `ws_submit`.
   A submission is either a **Pass** (with a one-line reason) or a **critique**: verdict
   (keep / revise / kill / replace), strongest attack, facts (each with a source), hypotheses
   (each with a test), taste, and a counter-proposal for revise or replace. The server checks a
   submission before locking it: a rejected one can be fixed and resent, an accepted one is final.
3. **It unseals by itself** when the last participant submits (Joe can also unseal early). The
   server writes a side-by-side `DIGEST.md`, and everyone can read it.
4. **Joe rules** in one box: what he writes is the ruling and the next round's prompt. "Send to
   round N" opens the next round; "Rule and close" ends the workshop. Credit-ledger lines
   (`idea | originated | improved | flaw caught by | outcome`) are optional, under the box.

Joe creates, rules, advances and closes; the server unseals a round on its own only when every participant has submitted (Joe can also unseal early). Only Joe's rulings go to Remote Brain. This server never touches Remote Brain.

## The chair app

`/chair` installs as a home-screen app: in Safari, Share → Add to Home Screen, then open it from the
icon and tap **Turn on notifications** (iPhone needs iOS 16.4+ and the home-screen app for this).
You get a notification when a round unseals because everyone is in, and one reminder when a round
has been open 3 hours (`REMIND_AFTER_HOURS`) with someone missing. The VAPID key is derived from
`SECRET_KEY`; phone subscriptions live in the data repo at `push/subscriptions.json`. The chair
sign-in lasts 30 days.

## Attachments

Joe can attach photos, screenshots, text and code when he starts a workshop, when he sends a ruling
to the next round, or any time from the workshop page. Phone photos (HEIC included) become JPEGs of at
most 2048 px in the browser before upload. Files live in the data repo under
`workshops/<id>/files/`; `ws_read` lists them and `ws_file` returns images as images and text with
line numbers. A model that can't see an image is told to say so rather than guess.

## Deploys

Railway auto-deploys pushes to `main` with **Wait for CI** on: `.github/workflows/tests.yml` runs the
tests first, and a failing push is skipped while the previous version keeps running.

## Rules the server enforces

- **The seal.** Only this server holds the token for the records repo
  (`neat-adversaries-data`). No AI has GitHub access to it. While a round is open, `ws_read`
  never shows another participant's work, or whether they've submitted.
- **Identity.** A participant's name comes from the app it signed in through (chatgpt.com,
  claude.ai, Google's sign-in hosts), fixed at sign-in with Joe's password. A model can't submit
  as another model.
- **Citations, per source.** A source can be quoted only if everyone in the room can reach it.
  With Gemini in the room, the conversation archive becomes "ask the chair". With a fresh
  model in the room, Remote Brain does too. The server rejects facts that break this. It can't
  catch a model paraphrasing private material without citing it, so that part is still on the
  models (and the chair).
- **Show me both** is a request a participant can make. Only Joe commissions it.
- **On demand only.** No scheduled participation in v0.1.

## Records layout (`neat-adversaries-data`)

```
workshops/<id>/workshop.json        state: participants, sources, rounds, rulings
workshops/<id>/brief.md
workshops/<id>/rounds/r<N>/<who>.json   one immutable file per submission
workshops/<id>/rounds/r<N>/DIGEST.md    written on unseal
workshops/<id>/RULINGS.md
workshops/<id>/LEDGER.md
```

## Setup (one time)

### 1. Records repo
Create **`neat-adversaries-data`**: **Private**, and tick **Add a README** so it has a `main` branch.
Don't give any AI app access to it, ever.

### 2. Token for the records repo
GitHub → profile picture → **Settings** → **Developer settings** → **Personal access tokens** →
**Fine-grained tokens** → **Generate new token**.

| Field | Value |
|---|---|
| Token name | `neat-adversaries-data` |
| Expiration | 90 days |
| Repository access | **Only select repositories** → `neat-adversaries-data` |
| Permissions → Contents | **Read and write** |

Copy it straight into Railway (step 3). Don't paste it into a chat.

### 3. Railway service
In the existing Railway project: **New → GitHub Repo → `probablyjustJoe/neat-adversaries`**.

- **Settings → Source:** under **Branch connected to production**, click **Disconnect** next to
  `main` (not the repo's Disconnect). It then reads "Connect Environment to Branch": manual deploys only.
- **Settings → Deploy:** **Custom Start Command** `python server.py`, **Healthcheck Path** `/health`.
  Railway ignores `railway.json` for new services (Config as Code is deprecated), so set these by hand.
- **Settings → Networking:** **Generate Domain** (port `8080` if asked).
- **Variables:**

| Variable | Value |
|---|---|
| `GITHUB_TOKEN` | the token from step 2 |
| `OWNER_PASSWORD` | the password you'll type on sign-in pages (12+ characters) |
| `SECRET_KEY` | a new random value, 32+ characters: `openssl rand -hex 32` |

Deploy, then open `https://<domain>/health`. It should say `"github_token_set": true`.

### 4. Connect the AIs
Add `https://<domain>/mcp` as a custom connector in each app. Each sign-in page names the
participant it's signing in ("join your workshops as **claude**"). Check the name, then enter the
owner password.

- **Claude:** Settings → Connectors → Add custom connector.
- **ChatGPT:** add it as a custom connector/app in Settings (developer mode if your account needs it).
- **Gemini:** gemini.google.com → Settings → Connected Apps → Custom apps. If sign-in finishes but
  Gemini never saves the app, set `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET` in Railway (long
  random values) and enter them under Advanced features, the same workaround as Gemini RB.

### 5. Chair page
Open `https://<domain>/chair` and sign in with the owner password.

## Signing out / cutting access
Change `SECRET_KEY` to sign out every app and the chair. Revoke the GitHub token to cut the
server off from the records.

## Tests
```
python3 tests/test_e2e.py            # records in a temporary local folder
python3 tests/test_e2e.py --github   # records through a stand-in GitHub contents API
```
Both walk a whole workshop: three sign-ins, the seal, rejected-then-fixed submissions, the
citation rule, unsealing, digest, ruling, ledger, a mixed room with a fresh model, and closing.
`tests/test_failures.py` injects storage failures mid-unseal, mid-ruling and mid-create, races a
submission against Unseal, and checks that chair-only pointers stay out of the shared digest.
