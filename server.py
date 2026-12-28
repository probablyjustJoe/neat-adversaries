#!/usr/bin/env python3
"""neat.adversaries v0.1: sealed-round adversarial workshops for Joe's AIs.

One small MCP server plus a chair page. Python standard library only, like the
ChatGPT History and Gemini RB services it borrows its sign-in code from.

Participants (ChatGPT, Claude, Gemini) get three tools:
  ws_list    workshops with a round waiting on you
  ws_read    the brief, the current round's prompt, the citation rules for this room,
             your own submission, and every UNSEALED round (peers' work stays hidden
             until Joe unseals)
  ws_submit  your sealed submission for the open round. Checked first, then locked:
             a rejected submission can be fixed and resent; an accepted one is final.

Joe (the chair) uses /chair in a browser: create a workshop, watch who has submitted,
unseal, rule (with credit-ledger lines), open the next round, close. Nothing in Git by hand.

Endpoints
  POST /mcp                      MCP, needs a Bearer access token
  GET  /.well-known/...          OAuth metadata (RFC 9728 / 8414)
  POST /register                 dynamic client registration (RFC 7591)
  GET/POST /authorize            sign-in page: Joe enters OWNER_PASSWORD
  POST /token                    code -> tokens, refresh -> tokens
  GET/POST /chair...             the chair page (its own sign-in, same password)
  GET  /health

Environment
  OWNER_PASSWORD   required, 12+ characters
  SECRET_KEY       required, 32+ characters. Changing it signs out every app and the chair.
  GITHUB_TOKEN     fine-grained token for the DATA repo only (Contents: read and write)
  DATA_REPO        default probablyjustJoe/neat-adversaries-data
  DATA_BRANCH      default main
  DATA_DIR         optional: store records in this local folder instead of GitHub (tests)
  PUBLIC_URL       defaults to https://$RAILWAY_PUBLIC_DOMAIN
  PARTICIPANT_HOSTS  redirect host -> participant, default below
  OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET  optional fixed client for Gemini's "Advanced" sign-in

Who is who
  A participant's identity is fixed when it signs in, from the app's redirect address
  (chatgpt.com -> chatgpt, claude.ai -> claude, Google's oauth-redirect hosts -> gemini).
  Only those hosts are accepted, and nothing is issued without Joe's password, so a model
  can't submit under another model's name.

The seal
  Only this server holds the data-repo token. No AI gets GitHub access to that repo.
  While a round is open, ws_read never returns another participant's submission, or even
  whether they have submitted.
"""
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVER_NAME = "neat-adversaries"
SERVER_VERSION = "0.2.0"
DEFAULT_PROTOCOL = "2025-06-18"

ACCESS_TTL = 3600
REFRESH_TTL = 90 * 24 * 3600
CODE_TTL = 300
CHAIR_TTL = 30 * 24 * 3600     # the chair app on Joe's phone stays signed in for 30 days
MAX_BODY = 256 * 1024
MAX_UPLOAD = 30 * 1024 * 1024        # one chair form with attachments
MAX_FILE = 10 * 1024 * 1024          # one attachment
MAX_FILES = 12                       # attachments per form

OWNER_PASSWORD = os.environ.get("OWNER_PASSWORD", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "").encode()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
DATA_REPO = os.environ.get("DATA_REPO", "probablyjustJoe/neat-adversaries-data")
DATA_BRANCH = os.environ.get("DATA_BRANCH", "main")
DATA_DIR = os.environ.get("DATA_DIR", "")
GITHUB_API = os.environ.get("GITHUB_API", "https://api.github.com").rstrip("/")
STATIC_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "")
STATIC_CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "")
_domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "")
PUBLIC_URL = os.environ.get("PUBLIC_URL", f"https://{_domain}" if _domain else "http://localhost:8080").rstrip("/")
RESOURCE = PUBLIC_URL + "/mcp"
SCOPE = "workshops"
SECURE_COOKIE = PUBLIC_URL.startswith("https://")

_DEFAULT_HOSTS = ("chatgpt.com=chatgpt,claude.ai=claude,claude.com=claude,"
                  "oauth-redirect.googleusercontent.com=gemini,"
                  "oauth-redirect-sandbox.googleusercontent.com=gemini,"
                  "oauth-redirect-test.googleusercontent.com=gemini")
PARTICIPANT_HOSTS = {}
for pair in os.environ.get("PARTICIPANT_HOSTS", _DEFAULT_HOSTS).split(","):
    if "=" in pair:
        h, who = pair.split("=", 1)
        PARTICIPANT_HOSTS[h.strip().lower()] = who.strip().lower()

# What each participant can reach by default. Joe can change it per workshop.
# Nov 28, 2026: Gemini is kept off the conversation archive.
DEFAULT_SOURCES = {
    "chatgpt": ["remote-brain", "archive"],
    "claude": ["remote-brain", "archive"],
    "gemini": ["remote-brain"],
}
SOURCE_LABELS = {"remote-brain": "Remote Brain", "archive": "Conversation History (archive)"}
SOURCE_TYPES = {"remote-brain", "archive", "public", "repo", "workshop", "private"}
VERDICTS = ("keep", "revise", "kill", "replace")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,23}$")
LIMITS = {"strongest_attack": 4000, "counter_proposal": 8000, "reason": 300, "claim": 1500,
          "source": 500, "test": 1500, "taste": 1500, "show_me_both": 1500, "notes": 4000}


# ---------------------------------------------------------------- storage

class StoreError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Exists(StoreError):
    def __init__(self):
        super().__init__(409, "already exists")


class GitHubStore:
    """Files in the private data repo, through the GitHub contents API."""

    def _call(self, method, path, body=None, raw=False):
        url = f"{GITHUB_API}/repos/{DATA_REPO}/{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {GITHUB_TOKEN}",
            "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": SERVER_NAME,
            **({"Content-Type": "application/json"} if data else {}),
        })
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read() if raw else json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("message", "")
            except Exception:
                msg = ""
            raise StoreError(e.code, msg or e.reason)

    @staticmethod
    def _q(path):
        return urllib.parse.quote(path, safe="/")

    def get(self, path):
        """(text, sha) or (None, None)."""
        try:
            meta = self._call("GET", f"contents/{self._q(path)}?ref={urllib.parse.quote(DATA_BRANCH)}")
        except StoreError as e:
            if e.status == 404:
                return None, None
            raise
        if not isinstance(meta, dict) or meta.get("type") != "file":
            return None, None
        return base64.b64decode(meta.get("content") or "").decode("utf-8"), meta["sha"]

    def get_bytes(self, path):
        """Raw bytes (any size up to GitHub's limit) or None."""
        try:
            return self._call("GET", f"contents/{self._q(path)}?ref={urllib.parse.quote(DATA_BRANCH)}", raw=True)
        except StoreError as e:
            if e.status == 404:
                return None
            raise

    def put(self, path, text, message, sha=None, create_only=False):
        data = text if isinstance(text, bytes) else text.encode("utf-8")
        body = {"message": message, "branch": DATA_BRANCH, "content": base64.b64encode(data).decode()}
        if sha:
            body["sha"] = sha
        try:
            out = self._call("PUT", f"contents/{self._q(path)}", body)
        except StoreError as e:
            # Creating without a sha over an existing file fails: that's the duplicate lock.
            if create_only and e.status == 422:
                raise Exists()
            raise
        return out["content"]["sha"]

    def listdir(self, path):
        try:
            items = self._call("GET", f"contents/{self._q(path)}?ref={urllib.parse.quote(DATA_BRANCH)}")
        except StoreError as e:
            if e.status == 404:
                return []
            raise
        return sorted(i["name"] for i in items) if isinstance(items, list) else []


class LocalStore:
    """Same interface on a local folder (tests and local runs)."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.lock = threading.Lock()

    def _p(self, path):
        full = os.path.abspath(os.path.join(self.root, path))
        if not full.startswith(self.root + os.sep):
            raise StoreError(400, "bad path")
        return full

    def get(self, path):
        p = self._p(path)
        if not os.path.isfile(p):
            return None, None
        text = open(p, encoding="utf-8").read()
        return text, hashlib.sha1(text.encode()).hexdigest()

    def get_bytes(self, path):
        p = self._p(path)
        return open(p, "rb").read() if os.path.isfile(p) else None

    def put(self, path, text, message, sha=None, create_only=False):
        p = self._p(path)
        data = text if isinstance(text, bytes) else text.encode("utf-8")
        with self.lock:
            if os.path.exists(p):
                if create_only or sha is None:
                    raise Exists()
                cur = hashlib.sha1(open(p, "rb").read()).hexdigest()
                if cur != sha:
                    raise StoreError(409, "file changed")
            elif sha is not None:
                raise StoreError(409, "file vanished")
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        return hashlib.sha1(data).hexdigest()

    def listdir(self, path):
        p = self._p(path) if path else self.root
        return sorted(os.listdir(p)) if os.path.isdir(p) else []


STORE = LocalStore(DATA_DIR) if DATA_DIR else GitHubStore()
_ws_lock = threading.Lock()   # serializes read-modify-write of workshop.json


# ---------------------------------------------------------------- workshops

def wpath(wid, *parts):
    return "/".join(["workshops", wid, *parts])


IMAGE_TYPES = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp", ".gif": "image/gif"}
TEXT_EXT = (".txt", ".md", ".py", ".js", ".ts", ".json", ".csv", ".tsv", ".html", ".css", ".yml", ".yaml",
            ".toml", ".xml", ".svg", ".sh", ".sql", ".log", ".ini", ".cfg", ".c", ".h", ".swift", ".kt", ".java")


def file_kind(name):
    ext = os.path.splitext(name.lower())[1]
    if ext in IMAGE_TYPES:
        return "image", IMAGE_TYPES[ext]
    if ext in TEXT_EXT:
        return "text", "text/plain; charset=utf-8"
    return None, None


def clean_name(name):
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    stem, ext = os.path.splitext(base)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", stem).strip("-.")[:60] or "file"
    return stem + ext.lower()


def check_uploads(uploads):
    """Refuse bad attachments before anything is written."""
    uploads = [(n, b) for n, b in uploads if b]
    if len(uploads) > MAX_FILES:
        raise ValueError(f"Attach at most {MAX_FILES} files at a time.")
    for name, data in uploads:
        name = clean_name(name)
        kind, _ = file_kind(name)
        if not kind:
            raise ValueError(f"{name}: attach images (JPEG, PNG, WebP, GIF) or text and code files. "
                             "For a PDF, attach screenshots of the pages.")
        if len(data) > MAX_FILE:
            raise ValueError(f"{name} is over {MAX_FILE // (1024 * 1024)} MB.")
        if kind == "text":
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                raise ValueError(f"{name} isn't a text file.")
    return uploads


def stage_files(wid, uploads, round_n, existing=()):
    """Write attachment blobs and return their entries for workshop.json. Writing the blobs first means
    workshop.json (the one save that counts) never points at a file that isn't there."""
    taken, out = set(existing), []
    for name, data in check_uploads(uploads):
        name = clean_name(name)
        kind, mime = file_kind(name)
        stem, ext = os.path.splitext(name)
        i = 2
        while name in taken or STORE.get_bytes(wpath(wid, "files", name)) is not None:
            name, i = f"{stem}-{i}{ext}", i + 1
        taken.add(name)
        STORE.put(wpath(wid, "files", name), data, f"{wid}: attach {name}", create_only=True)
        out.append({"name": name, "kind": kind, "type": mime.split(";")[0], "size": len(data), "round": round_n, "added": _now()})
    return out


def attach(wid, uploads):
    """Attach files to an open workshop's current round (chair page 'Attach' form)."""
    ws, _ = load_ws(wid)
    if ws.get("status") != "open":
        raise ValueError("This workshop is closed.")
    entries = stage_files(wid, uploads, current_round(ws)["n"], [x["name"] for x in ws.get("files", [])])
    if not entries:
        raise ValueError("Pick a file to attach.")
    with _ws_lock:
        ws, sha = load_ws(wid)
        ws.setdefault("files", []).extend(entries)
        save_ws(ws, sha, f"{wid}: attached {', '.join(e['name'] for e in entries)}")


def parse_multipart(body, ctype):
    """multipart/form-data -> (fields, [(filename, bytes)]). Standard library email parser."""
    import email.parser
    import email.policy
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + ctype.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        raise ValueError("bad upload")
    fields, files = {}, []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not name:
            continue
        fname = part.get_filename()
        data = part.get_payload(decode=True) or b""
        if fname is not None:
            if data:
                files.append((fname, data))
        else:
            fields.setdefault(name, data.decode("utf-8", "replace"))
    return fields, files


def load_ws(wid):
    if not ID_RE.match(wid or ""):
        raise ValueError("Unknown workshop id.")
    text, sha = STORE.get(wpath(wid, "workshop.json"))
    if text is None:
        raise ValueError(f"No workshop {wid!r}.")
    return json.loads(text), sha


def save_ws(ws, sha, message):
    return STORE.put(wpath(ws["id"], "workshop.json"), json.dumps(ws, indent=2, ensure_ascii=False) + "\n",
                     message, sha=sha)


def all_ws():
    out = []
    for wid in STORE.listdir("workshops"):
        if ID_RE.match(wid):
            try:
                out.append(load_ws(wid)[0])
            except Exception as e:
                print(f"skipping workshop {wid}: {e}", file=sys.stderr, flush=True)
    return out


def current_round(ws):
    return ws["rounds"][-1] if ws.get("rounds") else None


def citation_rules(ws):
    """Per source: quotable only if every participant in the room can reach it."""
    people = ws["participants"]
    rules = {}
    for src, label in SOURCE_LABELS.items():
        holders = [p for p, srcs in people.items() if src in srcs]
        rules[src] = {
            "label": label,
            "quotable": len(holders) == len(people) and len(people) > 0,
            "missing": sorted(p for p in people if p not in holders),
        }
    return rules


def rules_text(ws):
    lines = []
    for src, r in citation_rules(ws).items():
        if r["quotable"]:
            lines.append(f"- {r['label']}: everyone here can reach it. Cite it with source_type "
                         f"'{src}' and a file path or quote.")
        else:
            lines.append(f"- {r['label']}: NOT everyone here can reach it (missing: "
                         f"{', '.join(r['missing'])}). Don't quote or paraphrase its contents. Use "
                         f"source_type 'private' with a one-line pointer for Joe, e.g. 'archive, ask the chair'.")
    lines.append("- Public sources (links), files in a repo everyone can read, and earlier unsealed "
                 "workshop rounds can always be cited.")
    return "\n".join(lines)


# ---------------------------------------------------------------- submissions

def _s(v, field, required=False):
    if v is None or (isinstance(v, str) and not v.strip()):
        if required:
            raise ValueError(f"'{field}' is required.")
        return ""
    if not isinstance(v, str):
        raise ValueError(f"'{field}' must be text.")
    v = v.strip()
    lim = LIMITS.get(re.sub(r"\[\d+\]", "", field).split(".")[-1], 4000)
    if len(v) > lim:
        raise ValueError(f"'{field}' is {len(v)} characters; the limit is {lim}.")
    return v


def _list(v, field):
    if v is None:
        return []
    if not isinstance(v, list):
        raise ValueError(f"'{field}' must be a list.")
    if len(v) > 20:
        raise ValueError(f"'{field}' has more than 20 items.")
    return v


# The candidate set freezes with the first unseal, under the submission lock.
# Only exact repeats share an ID. Similar wording can hide different constraints.
def collect_candidates(ws):
    origins = {}
    for who in sorted(ws["participants"]):
        sub = read_sub(ws["id"], 1, who)
        if sub and sub["move"] == "discover":
            for idea in sub["options"]:
                origins.setdefault(idea, []).append(who)
    return {f"C{i}": {"option": idea, "originators": origins[idea]}
            for i, idea in enumerate(sorted(origins), 1)}


def phase(ws, n):
    if ws.get("protocol") != "discovery-v1":
        return ""
    return {1: "Discovery", 2: "Evaluation", 3: "Adversarial review"}.get(n, "Final recommendation")


def instructions(n):
    if n == 1:
        return ("Neon (Gemini) proposed protecting options raised once. Independently generate feasible options from the brief before ranking anything. "
                "Consider a different approach outside the obvious choices. Submit unranked, "
                "self-contained options without names, votes or arguments from authority.")
    if n == 2:
        return ("Independently assess every ID against the same constraints. Give a tradeoff or "
                "reason for each, then name your preferred ID (or none) and why. "
                "Neon (Gemini) proposed protecting options raised once through evaluation. "
                "Frequency is not evidence of merit.")
    if n == 3:
        return ("Challenge the evaluations. Identify the strongest rejected alternative by ID, "
                "what could overturn the favorite and how to check it. Flag any unsupported omission.")
    return ("Recommend an outcome by ID or explain why none qualifies. Address the strongest "
            "objection, unresolved dissent and what evidence would change your recommendation.")


def template(ws, n):
    if phase(ws, n) and n == 1:
        return {"move": "discover", "options": [""]}
    if phase(ws, n) and n == 2:
        return {"move": "evaluate", "assessments": {k: "" for k in ws["candidates"]},
                "preferred": "", "why": ""}
    return {"move": "critique", "verdict": "revise", "strongest_attack": "",
            "facts": [], "hypotheses": [], "taste": [], "counter_proposal": ""}


def validate(sub, ws):
    """Return a clean submission or raise ValueError with a fixable message."""
    if not isinstance(sub, dict):
        raise ValueError("Send the submission as an object.")
    move = sub.get("move")
    if move == "pass":
        return {"move": "pass", "reason": _s(sub.get("reason"), "reason", required=True)}
    n = current_round(ws)["n"] if ws.get("protocol") == "discovery-v1" else 0
    if n == 1:
        if move != "discover":
            raise ValueError("Submit discover with unranked options, or pass.")
        options = [_s(x, "option", True) for x in _list(sub.get("options"), "options")]
        if not options:
            raise ValueError("Provide at least one option or pass.")
        return {"move": move, "options": list(dict.fromkeys(options)), **evidence(sub, ws)}
    if n == 2:
        pool = ws["candidates"]
        reviews = sub.get("assessments")
        if move != "evaluate" or not isinstance(reviews, dict) or set(reviews) != set(pool):
            raise ValueError("Evaluate every candidate ID exactly once or pass. See ws_read.")
        preferred = _s(sub.get("preferred"), "preferred", True)
        if preferred != "none" and preferred not in pool:
            raise ValueError("Choose an existing ID or 'none'.")
        return {"move": move, "assessments": {k: _s(reviews[k], k, True) for k in pool},
                "preferred": preferred, "why": _s(sub.get("why"), "why", True), **evidence(sub, ws)}
    if move != "critique":
        raise ValueError("'move' must be 'critique' or 'pass'.")
    verdict = sub.get("verdict")
    if verdict not in VERDICTS:
        raise ValueError(f"'verdict' must be one of {', '.join(VERDICTS)}.")
    attack = _s(sub.get("strongest_attack"), "strongest_attack", required=True)
    details = evidence(sub, ws)
    counter = _s(sub.get("counter_proposal"), "counter_proposal", required=verdict in ("revise", "replace"))
    return {
        "move": "critique", "verdict": verdict,
        "strongest_attack": attack,
        **details,
        "counter_proposal": counter,
        "show_me_both": _s(sub.get("show_me_both"), "show_me_both"),
        "notes": _s(sub.get("notes"), "notes"),
    }


def evidence(sub, ws):
    rules = citation_rules(ws)
    facts = []
    for i, f in enumerate(_list(sub.get("facts"), "facts")):
        if not isinstance(f, dict):
            raise ValueError(f"facts[{i}] must be an object with claim, source_type and source.")
        st = f.get("source_type")
        if st not in SOURCE_TYPES:
            raise ValueError(f"facts[{i}].source_type must be one of {', '.join(sorted(SOURCE_TYPES))}.")
        if st in rules and not rules[st]["quotable"]:
            raise ValueError(
                f"facts[{i}] cites {rules[st]['label']}, which {', '.join(rules[st]['missing'])} can't "
                f"reach. Rewrite it without quoting or paraphrasing that source, set source_type to "
                f"'private', and put a short pointer for Joe in 'source' (e.g. 'archive, ask the chair').")
        facts.append({"claim": _s(f.get("claim"), f"facts[{i}].claim", True), "source_type": st,
                      "source": _s(f.get("source"), f"facts[{i}].source", True)})
    hyps = []
    for i, h in enumerate(_list(sub.get("hypotheses"), "hypotheses")):
        if not isinstance(h, dict):
            raise ValueError(f"hypotheses[{i}] must be an object with claim and test.")
        hyps.append({"claim": _s(h.get("claim"), f"hypotheses[{i}].claim", True),
                     "test": _s(h.get("test"), f"hypotheses[{i}].test", True)})
    taste = [_s(t, f"taste[{i}]", True) for i, t in enumerate(_list(sub.get("taste"), "taste"))]
    return {"facts": facts, "hypotheses": hyps, "taste": taste}


def render_sub(who, s, chair=False):
    out = [f"### {who}"]
    if s["move"] == "pass":
        out.append(f"**Pass.** {s['reason']}")
        return "\n".join(out)
    if s["move"] == "discover":
        out.extend(f"- {idea}" for idea in s["options"])
    elif s["move"] == "evaluate":
        out.extend(f"- {k}: {review}" for k, review in s["assessments"].items())
        out.append(f"**Preferred:** {s['preferred']} — {s['why']}")
    else:
        out.append(f"**Verdict:** {s['verdict']}")
        out.append(f"**Strongest attack:** {s['strongest_attack']}")
    shown = [f for f in s["facts"] if chair or f["source_type"] != "private"]
    held = len(s["facts"]) - len(shown)
    if shown:
        out.append("**Facts:**")
        out += [f"- {f['claim']} — _{f['source_type']}: {f['source']}_" for f in shown]
    if held:
        out.append(f"_{held} chair-only pointer{'s' if held > 1 else ''} withheld (ask Joe)._")
    if s["hypotheses"]:
        out.append("**Hypotheses:**")
        out += [f"- {h['claim']} — _test: {h['test']}_" for h in s["hypotheses"]]
    if s["taste"]:
        out.append("**Taste:**")
        out += [f"- {t}" for t in s["taste"]]
    if s.get("counter_proposal"):
        out.append(f"**Counter-proposal:** {s['counter_proposal']}")
    if s.get("show_me_both"):
        out.append(f"**Asks Joe for 'show me both':** {s['show_me_both']}")
    if s.get("notes"):
        out.append(f"**Notes:** {s['notes']}")
    return "\n".join(out)


def read_sub(wid, n, who):
    text, _ = STORE.get(wpath(wid, "rounds", f"r{n}", f"{who}.json"))
    return json.loads(text) if text else None


def submitters(ws, n):
    names = STORE.listdir(wpath(ws["id"], "rounds", f"r{n}"))
    return sorted(x[:-5] for x in names if x.endswith(".json") and x[:-5] in ws["participants"])


def build_digest(ws, rnd, chair=False):
    """The round's digest. The shared copy (DIGEST.md) withholds 'private' chair-only pointers;
    chair=True renders them for Joe's page."""
    n = rnd["n"]
    subs = {p: read_sub(ws["id"], n, p) for p in sorted(ws["participants"])}
    lines = [f"# {ws['title']} — Round {n} digest", "",
             f"Unsealed {local_time(rnd.get('unsealed', ''))}. {sum(1 for s in subs.values() if s)} of "
             f"{len(subs)} participants submitted.", ""]
    if n == 1 and phase(ws, n):
        lines += [f"{k}: {v['option']} — {', '.join(v['originators'])}"
                  for k, v in ws["candidates"].items()]
        lines.append("")
    crit = {p: s for p, s in subs.items() if s and s["move"] == "critique"}
    if crit:
        lines += ["| | " + " | ".join(crit) + " |", "|---|" + "---|" * len(crit)]
        cell = lambda v: (v or "—").replace("|", "\\|").replace("\n", " ")[:400]
        for label, key in (("Verdict", "verdict"), ("Strongest attack", "strongest_attack"),
                           ("Counter-proposal", "counter_proposal")):
            lines.append(f"| **{label}** | " + " | ".join(cell(s[key]) for s in crit.values()) + " |")
        lines.append("")
    for p, s in subs.items():
        lines.append(render_sub(p, s, chair) if s else f"### {p}\n_No submission._")
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- MCP tools

def ws_list(who):
    out = []
    for ws in all_ws():
        if who not in ws["participants"] or ws.get("status") != "open":
            continue
        rnd = current_round(ws)
        item = {"id": ws["id"], "title": ws["title"], "round": rnd["n"] if rnd else None,
                "round_status": rnd["status"] if rnd else None}
        if rnd and rnd["status"] == "open":
            item["you_submitted"] = read_sub(ws["id"], rnd["n"], who) is not None
        out.append(item)
    return {"you_are": who, "workshops": out}


def ws_read(who, id):
    ws, _ = load_ws(id)
    if who not in ws["participants"]:
        return {"error": "You're not a participant in this workshop."}
    ws = heal(ws, full=False)
    brief, _ = STORE.get(wpath(id, "brief.md"))
    rnd = current_round(ws)
    past = []
    for r in ws["rounds"]:
        if r["status"] == "open":
            continue
        d, _ = STORE.get(wpath(id, "rounds", f"r{r['n']}", "DIGEST.md"))
        past.append({"round": r["n"], "prompt": r.get("prompt", ""), "digest": d or "",
                     "ruling": r.get("ruling", "")})
    out = {
        "you_are": who, "id": id, "title": ws["title"], "status": ws.get("status"),
        "brief": brief or "", "participants": sorted(ws["participants"]),
        "citation_rules": rules_text(ws),
        "earlier_rounds": past,
        "server_code": ("If this workshop reviews neat.adversaries itself, read the running code with ws_source "
                        "(no GitHub needed). Cite it as source_type 'repo' with the file and line."),
    }
    if ws.get("files"):
        out["attachments"] = [{"name": x["name"], "kind": x["kind"], "size": x["size"], "round": x["round"]}
                              for x in ws["files"]]
        out["attachments_note"] = ("Joe attached these. Open them all at once with ws_file(id) before submitting. "
                                   "If you can't see an image, say so in your submission; don't guess what it shows. "
                                   "Cite them as source_type 'workshop' with the file name.")
    if rnd:
        out["current_round"] = {"round": rnd["n"], "status": rnd["status"], "prompt": rnd.get("prompt", "")}
        n = rnd["n"]
        if phase(ws, n):
            cur = out["current_round"]
            cur.update(phase=phase(ws, n), instructions=instructions(n),
                       submission_template=template(ws, n))
            if n >= 2:
                cur["candidates"] = {k: v["option"] for k, v in ws["candidates"].items()}
            if ws["status"] == "open" and (n == 1 or (n == 2 and rnd["status"] == "open")):
                # Release the discovery record after evaluations lock, without
                # exposing proposal frequency or originators during scoring.
                out["earlier_rounds"] = []
                cur["discovery_record"] = "Originators and counts withheld until evaluation unseals."
        if rnd["status"] == "open":
            mine = read_sub(id, rnd["n"], who)
            out["current_round"]["your_submission"] = mine
            out["current_round"]["note"] = (
                "This round is sealed. You can't see other participants' work until everyone is in (it then unseals by itself) or Joe unseals it. "
                "Submit once with ws_submit; a rejected submission can be fixed and resent, an accepted one is final.")
    return out


def ws_submit(who, id, round, submission):
    ws, _ = load_ws(id)
    if who not in ws["participants"]:
        return {"error": "You're not a participant in this workshop."}
    rnd = current_round(ws)
    if not rnd or rnd["status"] != "open" or ws.get("status") != "open":
        return {"error": "No round is open for submissions in this workshop."}
    if round != rnd["n"]:
        return {"error": f"Round {round} isn't open. The open round is {rnd['n']}."}
    try:
        clean = validate(submission, ws)          # check first...
    except ValueError as e:
        return {"error": f"Not accepted, fix and resend: {e}", "accepted": False}
    clean.update(participant=who, round=rnd["n"], submitted=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    with _ws_lock:                                 # ...then lock, re-checking under the same lock unseal uses
        ws, _ = load_ws(id)
        now = current_round(ws)
        if not now or now["n"] != rnd["n"] or now["status"] != "open" or ws.get("status") != "open":
            return {"error": "That round closed before your submission landed. Nothing was saved.", "accepted": False}
        try:
            STORE.put(wpath(id, "rounds", f"r{rnd['n']}", f"{who}.json"),
                      json.dumps(clean, indent=2, ensure_ascii=False) + "\n",
                      f"{id} r{rnd['n']}: {who} submitted", create_only=True)
        except Exists:
            return {"error": "You already submitted to this round. Submissions are final.", "accepted": False}
    try:
        unsealed = maybe_auto_unseal(id)
    except StoreError as e:     # the submission is saved; the round heals on the next read or reminder pass
        print(f"auto-unseal {id}: {e}", file=sys.stderr, flush=True)
        unsealed = False
    if unsealed and phase(ws, round) == "Discovery":
        return {"accepted": True, "round": round, "unsealed": True,
                "next": "Discovery complete. Joe sets evaluation criteria. Read the pool when round 2 opens."}
    if unsealed:
        return {"accepted": True, "round": rnd["n"], "unsealed": True,
                "next": "You were the last one in, so the round is unsealed. Read the digest with ws_read. Joe rules next."}
    return {"accepted": True, "round": rnd["n"],
            "next": "Sealed. The round unseals by itself when everyone is in; then Joe rules."}


def maybe_auto_unseal(wid):
    """Unseal the open round once every participant has submitted. Returns True if it did."""
    with _ws_lock:
        ws, sha = load_ws(wid)
        rnd = current_round(ws)
        if not rnd or rnd["status"] != "open" or ws.get("status") != "open":
            return False
        if set(submitters(ws, rnd["n"])) < set(ws["participants"]):
            return False
        _unseal(ws, sha, rnd, auto=True)
    notify_later(f"{ws['title']}: everyone's in", f"Round {rnd['n']} is unsealed and ready for your call.",
                 f"/chair/w/{wid}", tag=f"ready-{wid}-{rnd['n']}")
    return True


def _unseal(ws, sha, rnd, auto=False):
    """Flip the round to unsealed first (no submission can land after that), then write the
    digest. If the digest write fails, ensure_files() rewrites it on the next page view or read."""
    wid = ws["id"]
    rnd["status"], rnd["unsealed"] = "unsealed", _now()
    if phase(ws, rnd["n"]) == "Discovery":
        ws["candidates"] = collect_candidates(ws)
    if auto:
        rnd["auto_unsealed"] = True
    save_ws(ws, sha, f"{wid} r{rnd['n']}: unsealed" + (" (everyone in)" if auto else ""))
    try:
        write_if_changed(wpath(wid, "rounds", f"r{rnd['n']}", "DIGEST.md"), build_digest(ws, rnd), f"{wid} r{rnd['n']}: digest")
    except StoreError as e:     # the round is unsealed either way; ensure_files() writes the digest later
        print(f"digest {wid} r{rnd['n']}: {e}", file=sys.stderr, flush=True)


def write_if_changed(path, text, message):
    old, sha = STORE.get(path)
    if old != text:
        STORE.put(path, text, message, sha=sha)


def rulings_md(ws):
    out = f"# {ws['title']} — Joe's rulings\n"
    for r in ws["rounds"]:
        if r.get("ruling"):
            out += f"\n## Round {r['n']} ({local_time(r['ruled'])})\n\n{r['ruling']}\n"
    return out


def ledger_md(ws):
    rows = [(r["n"], e) for r in ws["rounds"] for e in r.get("ledger", [])]
    if not rows:
        return None
    return ("| Round | Idea | Originated by | Improved by | Flaw caught by | Outcome |\n|---|---|---|---|---|---|\n" +
            "".join(f"| {n} | " + " | ".join(str(e[k]).replace("|", "/") for k in ("idea", "originated", "improved", "flaw", "outcome")) + " |\n"
                    for n, e in rows))


def heal(ws, full=True):
    """Finish anything a storage hiccup left half-done: unseal a full round, write missing files.
    Never raises; returns the (possibly reloaded) workshop."""
    try:
        if maybe_auto_unseal(ws["id"]):
            ws, _ = load_ws(ws["id"])
        ensure_files(ws, full)
    except StoreError as e:
        print(f"heal {ws['id']}: {e}", file=sys.stderr, flush=True)
    return ws


def ensure_files(ws, full=True):
    """Rebuild the derived files (digests, RULINGS.md, LEDGER.md) from workshop.json if a write
    was interrupted. workshop.json is the single source of truth; this makes every retry safe."""
    wid = ws["id"]
    for r in ws["rounds"]:
        if r["status"] != "open":
            p = wpath(wid, "rounds", f"r{r['n']}", "DIGEST.md")
            if STORE.get(p)[0] is None:
                STORE.put(p, build_digest(ws, r), f"{wid} r{r['n']}: digest (repaired)")
    if not full:
        return
    if any(r.get("ruling") for r in ws["rounds"]):
        write_if_changed(wpath(wid, "RULINGS.md"), rulings_md(ws), f"{wid}: rulings")
    led = ledger_md(ws)
    if led:
        write_if_changed(wpath(wid, "LEDGER.md"), led, f"{wid}: ledger")


CODE_DIR = os.path.dirname(os.path.abspath(__file__))
SOURCE_EXT = (".py", ".md", ".txt", ".json", ".js", ".webmanifest", ".yml", ".toml")


def source_files():
    out = []
    data = os.path.abspath(DATA_DIR) if DATA_DIR else None
    for root, dirs, files in os.walk(CODE_DIR):
        if data and (os.path.abspath(root) + os.sep).startswith(data + os.sep):
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") or d == ".github")
        dirs[:] = [d for d in dirs if d not in ("__pycache__", "node_modules")]
        for f in sorted(files):
            if f.endswith(SOURCE_EXT) and not f.startswith(".env"):
                out.append(os.path.relpath(os.path.join(root, f), CODE_DIR).replace(os.sep, "/"))
    return out


ALL_FILES_CAP = 15 * 1024 * 1024     # bytes returned by one "all attachments" call


def ws_file(who, id, name="", start=1, lines=5000):
    """An attachment: images as MCP image content, text with line numbers. No name: all of them at once."""
    ws, _ = load_ws(id)
    if who not in ws["participants"]:
        return None, {"error": "You're not a participant in this workshop."}
    if not name:
        files = ws.get("files", [])
        if not files:
            return None, {"error": "This workshop has no attachments."}
        content, used, left = [], 0, []
        for x in files:
            if used + x["size"] > ALL_FILES_CAP:
                left.append(x["name"])
                continue
            part, err = ws_file(who, id, x["name"])
            if part:
                content += part
                used += x["size"]
        if left:
            content.append({"type": "text", "text": "Too big to send together; open these one at a time: " + ", ".join(left)})
        return content, None
    entry = next((x for x in ws.get("files", []) if x["name"] == name), None)
    if not entry:
        names = ", ".join(x["name"] for x in ws.get("files", [])) or "none"
        return None, {"error": f"No attachment {name!r}. Attachments: {names}"}
    data = STORE.get_bytes(wpath(id, "files", name))
    if data is None:
        return None, {"error": "That attachment is missing from storage. Tell Joe."}
    if entry["kind"] == "image":
        return [{"type": "text", "text": f"{name} — image attached by Joe for round {entry['round']}. "
                 "If this image doesn't come through for you, say so in your submission."},
                {"type": "image", "data": base64.b64encode(data).decode(), "mimeType": entry["type"]}], None
    text = data.decode("utf-8", "replace").splitlines()
    start, lines = max(1, int(start or 1)), max(1, min(int(lines or 5000), 5000))
    end = min(len(text), start + lines - 1)
    more = f" Next page: ws_file(id='{id}', name='{name}', start={end + 1})." if end < len(text) else " End of file."
    body = "\n".join(f"{i:5d}  {text[i - 1]}" for i in range(start, end + 1))
    return [{"type": "text", "text": f"{name} — lines {start}-{end} of {len(text)}.{more}\n\n{body}"}], None


def ws_source(who, path="", start=1, lines=5000):
    """This server's own code, exactly the version running now (for reviews of neat.adversaries itself)."""
    commit = os.environ.get("RAILWAY_GIT_COMMIT_SHA", "")[:7] or "local"
    files = source_files()
    if not path:
        return {"commit": commit, "files": files,
                "note": "Call ws_source with a path, e.g. server.py. Long files come in pages: pass start."}
    if path not in files:
        return {"error": f"No such file. Files: {', '.join(files)}"}
    with open(os.path.join(CODE_DIR, path), encoding="utf-8") as fh:
        text = fh.read().splitlines()
    start = max(1, int(start or 1))
    lines = max(1, min(int(lines or 5000), 5000))
    end = min(len(text), start + lines - 1)
    body = "\n".join(f"{i:5d}  {text[i - 1]}" for i in range(start, end + 1))
    more = f" Next page: ws_source(path='{path}', start={end + 1})." if end < len(text) else " End of file."
    return {"text": f"{path} @ {commit} — lines {start}-{end} of {len(text)}.{more}\n\n{body}"}


RO = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
TOOLS = [
    {"name": "ws_list",
     "description": "List open neat.adversaries workshops you're in, and whether the open round is waiting on you.",
     "inputSchema": {"type": "object", "properties": {}}, "annotations": RO},
    {"name": "ws_read",
     "description": ("Read a workshop: the brief, the current round's prompt, this room's citation rules, "
                     "your own submission, and released rounds with Joe's rulings. Discovery attribution is held until evaluation unseals. Other "
                     "participants' work in the open round stays hidden."),
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
     "annotations": RO},
    {"name": "ws_file",
     "description": ("Open the files Joe attached to a workshop (ws_read lists them under 'attachments'). Leave "
                     "name out to get every attachment in one call (preferred). Images come back as images; text "
                     "and code come back whole, with line numbers."),
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}, "name": {"type": "string"}, "start": {"type": "integer"}, "lines": {"type": "integer"}},
         "required": ["id"]},
     "annotations": RO},
    {"name": "ws_source",
     "description": ("Read the neat.adversaries server's own source code, exactly the version running now "
                     "(server.py, README.md, tests/...). Use it when a workshop reviews this server and you "
                     "can't fetch GitHub. No path lists the files. A path returns the whole file in one call "
                     "(leave start and lines out) — please don't page through it."),
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"}, "start": {"type": "integer"}, "lines": {"type": "integer"}}},
     "annotations": RO},
    {"name": "ws_submit",
     "description": (
         "Follow ws_read current_round.instructions and submission_template when present. "
         "Discovery takes move discover and options (list of strings). Evaluation takes move evaluate, "
         "assessments (ID to reason), preferred ID or 'none', and why. Both support facts, hypotheses, "
         "taste and the pass alternative. Otherwise submit "
         "{move:'pass', reason:'one line'} or {move:'critique', verdict:'keep|revise|kill|replace', "
         "strongest_attack, facts:[{claim, source_type, source}], hypotheses:[{claim, test}], "
         "taste:[...], counter_proposal (required for revise/replace), show_me_both (optional: ask Joe "
         "to commission competing versions), notes}. Facts need a source; source_type is one of "
         "remote-brain, archive, public, repo, workshop, private, and must follow the room's citation "
         "rules from ws_read. Checked before it's locked: fix and resend if rejected. Final once accepted."),
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}, "round": {"type": "integer"},
         "submission": {"type": "object"}}, "required": ["id", "round", "submission"]},
     "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}},
]
INSTRUCTIONS = (
    "neat.adversaries: Joe's sealed-round workshops. Read the brief and the room's citation rules "
    "with ws_read before submitting. Follow current_round.instructions and submission_template when present. Work independently. Don't manufacture objections or consensus: "
    "Pass (with a one-line reason) is a legitimate move. Separate facts (with sources) from hypotheses "
    "(with a test) and taste. Joe is the chair and makes every decision.")


def handle_rpc(msg, who):
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}
    method, mid = msg.get("method"), msg.get("id")
    if mid is None:
        return None
    if method == "initialize":
        proto = (msg.get("params") or {}).get("protocolVersion") or DEFAULT_PROTOCOL
        result = {"protocolVersion": proto, "capabilities": {"tools": {}},
                  "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                  "instructions": INSTRUCTIONS}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params") or {}
        name, args = p.get("name"), p.get("arguments") or {}
        try:
            if name == "ws_list":
                out = ws_list(who)
            elif name == "ws_read":
                out = ws_read(who, str(args.get("id", "")))
            elif name == "ws_file":
                try:
                    content, out = ws_file(who, str(args.get("id", "")), str(args.get("name", "")),
                                           int(args.get("start") or 1), int(args.get("lines") or 5000))
                except (TypeError, ValueError) as e:
                    content, out = None, {"error": str(e) or "start and lines must be numbers."}
                if content:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"content": content, "isError": False}}
            elif name == "ws_source":
                try:
                    out = ws_source(who, str(args.get("path") or ""), int(args.get("start") or 1), int(args.get("lines") or 5000))
                except (TypeError, ValueError):
                    out = {"error": "start and lines must be numbers."}
                if "text" in out:
                    return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": out["text"]}], "isError": False}}
            elif name == "ws_submit":
                rn = args.get("round")
                if not isinstance(rn, int):
                    try:
                        rn = int(rn)
                    except (TypeError, ValueError):
                        rn = -1
                sub = args.get("submission")
                if isinstance(sub, str):
                    try:
                        sub = json.loads(sub)
                    except json.JSONDecodeError:
                        pass
                out = ws_submit(who, str(args.get("id", "")), rn, sub)
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"Unknown tool {name}"}}
            result = {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=1)}],
                      "isError": "error" in out}
        except ValueError as e:
            result = {"content": [{"type": "text", "text": f"Error: {e}"}], "isError": True}
        except StoreError as e:
            result = {"content": [{"type": "text", "text": f"Storage error ({e.status}). Try again shortly."}],
                      "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


# ---------------------------------------------------------------- signed tokens

def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(payload, ttl):
    body = dict(payload, exp=int(time.time()) + ttl, n=secrets.token_hex(8))
    raw = _b64(json.dumps(body, separators=(",", ":")).encode())
    mac = _b64(hmac.new(SECRET_KEY, raw.encode(), hashlib.sha256).digest())
    return f"{raw}.{mac}"


def verify(token, typ):
    try:
        raw, mac = token.split(".")
        good = _b64(hmac.new(SECRET_KEY, raw.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(mac, good):
            return None
        body = json.loads(_unb64(raw))
    except Exception:
        return None
    if body.get("typ") != typ or body.get("exp", 0) < time.time():
        return None
    return body


def participant_for(uri):
    """The participant an app's redirect address belongs to, or None if it isn't allowed."""
    if not isinstance(uri, str) or any(ord(c) <= 32 or ord(c) == 127 for c in uri):
        return None
    try:
        u = urllib.parse.urlsplit(uri)
    except ValueError:
        return None
    host = (u.hostname or "").lower()
    if u.fragment or host not in PARTICIPANT_HOSTS:
        return None
    if host in ("localhost", "127.0.0.1"):
        return PARTICIPANT_HOSTS[host] if u.scheme in ("http", "https") else None
    if u.scheme != "https":
        return None
    if host.endswith(".googleusercontent.com") and not u.path.startswith(("/r/", "/a/")):
        return None
    return PARTICIPANT_HOSTS[host]


def lookup_client(client_id):
    if STATIC_CLIENT_ID and hmac.compare_digest(client_id.encode(), STATIC_CLIENT_ID.encode()):
        return {"name": "Gemini", "uris": None, "static": True, "who": "gemini"}
    return verify(client_id, "client")


def client_secret_for(client_id):
    return _b64(hmac.new(SECRET_KEY, b"client-secret:" + client_id.encode(), hashlib.sha256).digest())


def client_authenticated(client, client_id, given):
    if client.get("static"):
        return bool(STATIC_CLIENT_SECRET) and hmac.compare_digest(given.encode(), STATIC_CLIENT_SECRET.encode())
    if client.get("auth", "none") == "none":
        return True
    return hmac.compare_digest(given.encode(), client_secret_for(client_id).encode())


_fail_lock = threading.Lock()
_fails = {}          # client IP -> recent failure times
LOCK_WINDOW, LOCK_AFTER = 15 * 60, 8


def locked_out(ip):
    """Per-address lockout, so a stranger guessing passwords locks out only themselves."""
    with _fail_lock:
        now = time.time()
        for k in list(_fails):
            _fails[k] = [t for t in _fails[k] if now - t < LOCK_WINDOW]
            if not _fails[k]:
                del _fails[k]
        return len(_fails.get(ip, [])) >= LOCK_AFTER


def record_fail(ip):
    with _fail_lock:
        if len(_fails) < 10000:
            _fails.setdefault(ip, []).append(time.time())


_used, _used_lock = {}, threading.Lock()


def use_once(nonce):
    with _used_lock:
        now = time.time()
        for k in [k for k, t in _used.items() if now - t > CODE_TTL]:
            del _used[k]
        if nonce in _used:
            return False
        _used[nonce] = now
        return True


def password_ok(given):
    return bool(OWNER_PASSWORD) and hmac.compare_digest((given or "").encode(), OWNER_PASSWORD.encode())


# ---------------------------------------------------------------- push notifications (chair app)
#
# Web Push (RFC 8030) with VAPID (RFC 8292) and aes128gcm payloads (RFC 8291). Needs the
# `cryptography` package; without it the server runs and notifications are simply off.
# The VAPID key is derived from SECRET_KEY, so there is nothing extra to configure.

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    PUSH_OK = True
except ImportError:            # pragma: no cover
    PUSH_OK = False

SUBS_PATH = "push/subscriptions.json"
PUSH_HOSTS = (".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com")
REMIND_AFTER = int(os.environ.get("REMIND_AFTER_HOURS", "3")) * 3600
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_subs_lock = threading.Lock()
_reminded = set()


def vapid_key():
    d = int.from_bytes(hmac.new(SECRET_KEY, b"neat-adversaries vapid v1", hashlib.sha256).digest(), "big") % (_P256_N - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def vapid_public():
    if not PUSH_OK:
        return ""
    return _b64(vapid_key().public_key().public_bytes(serialization.Encoding.X962,
                                                      serialization.PublicFormat.UncompressedPoint))


def _hkdf(salt, ikm, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


def push_encrypt(payload, p256dh, auth):
    """RFC 8291 aes128gcm, one record."""
    ua_pub, secret = _unb64(p256dh), _unb64(auth)
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub)
    eph = ec.generate_private_key(ec.SECP256R1())
    as_pub = eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ikm = _hkdf(secret, eph.exchange(ec.ECDH(), ua_key), b"WebPush: info\x00" + ua_pub + as_pub, 32)
    salt = os.urandom(16)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    return salt + (4096).to_bytes(4, "big") + bytes([len(as_pub)]) + as_pub + AESGCM(cek).encrypt(nonce, payload + b"\x02", None)


def vapid_header(endpoint):
    u = urllib.parse.urlsplit(endpoint)
    seg = lambda o: _b64(json.dumps(o, separators=(",", ":")).encode())
    signing = seg({"typ": "JWT", "alg": "ES256"}) + "." + seg(
        {"aud": f"{u.scheme}://{u.netloc}", "exp": int(time.time()) + 12 * 3600,
         "sub": PUBLIC_URL if PUBLIC_URL.startswith("https://") else "mailto:chair@neat.industries"})
    r, s_ = decode_dss_signature(vapid_key().sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
    return f"vapid t={signing}.{_b64(r.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))}, k={vapid_public()}"


def push_endpoint_ok(url):
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return False
    host = (u.hostname or "").lower()
    return u.scheme == "https" and any(host.endswith(h) if h.startswith(".") else host == h for h in PUSH_HOSTS)


def load_subs():
    text, sha = STORE.get(SUBS_PATH)
    return (json.loads(text) if text else []), sha


def save_subscription(sub):
    ep, keys = sub.get("endpoint"), sub.get("keys") or {}
    if not (isinstance(ep, str) and push_endpoint_ok(ep) and keys.get("p256dh") and keys.get("auth")):
        raise ValueError("That isn't a browser push subscription.")
    with _subs_lock:
        subs, sha = load_subs()
        subs = [x for x in subs if x["endpoint"] != ep]
        subs.append({"endpoint": ep, "p256dh": str(keys["p256dh"]), "auth": str(keys["auth"]), "added": _now()})
        STORE.put(SUBS_PATH, json.dumps(subs, indent=2) + "\n", "push: device added", sha=sha)


def _post_push(endpoint, body, headers):
    """Returns the HTTP status. Separate so tests can capture pushes."""
    rq = urllib.request.Request(endpoint, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(rq, timeout=15) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def notify(title, body, url="/chair", tag=None):
    """Send a notification to every subscribed device. Never raises."""
    if not PUSH_OK:
        return 0
    try:
        subs, _ = load_subs()
    except Exception as e:
        print(f"push: can't load subscriptions: {e}", file=sys.stderr, flush=True)
        return 0
    payload = json.dumps({"title": title, "body": body, "url": url, "tag": tag or url}).encode()
    sent, gone = 0, []
    for x in subs:
        try:
            st = _post_push(x["endpoint"], push_encrypt(payload, x["p256dh"], x["auth"]), {
                "Authorization": vapid_header(x["endpoint"]), "Content-Encoding": "aes128gcm",
                "Content-Type": "application/octet-stream", "TTL": "86400", "Urgency": "high"})
            if st in (404, 410):
                gone.append(x["endpoint"])
            elif 200 <= st < 300:
                sent += 1
            else:
                print(f"push: {urllib.parse.urlsplit(x['endpoint']).hostname} said {st}", file=sys.stderr, flush=True)
        except Exception as e:
            print(f"push failed: {e}", file=sys.stderr, flush=True)
    if gone:
        try:
            with _subs_lock:
                cur, sha = load_subs()
                STORE.put(SUBS_PATH, json.dumps([x for x in cur if x["endpoint"] not in gone], indent=2) + "\n",
                          "push: removed expired device", sha=sha)
        except Exception as e:
            print(f"push: cleanup failed: {e}", file=sys.stderr, flush=True)
    return sent


def notify_later(*a, **k):
    threading.Thread(target=notify, args=a, kwargs=k, daemon=True).start()


def check_reminders(now=None):
    """Remind Joe once per round when it's been open REMIND_AFTER with someone still missing."""
    now = now or time.time()
    from datetime import datetime, timezone
    for ws in all_ws():
        rnd = current_round(ws)
        if ws.get("status") != "open" or not rnd or rnd["status"] != "open":
            continue
        try:
            if maybe_auto_unseal(ws["id"]):      # a round that filled up during a storage hiccup
                continue
        except StoreError:
            pass
        key = (ws["id"], rnd["n"])
        try:
            opened = datetime.strptime(rnd["opened"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (KeyError, ValueError):
            continue
        if key in _reminded or now - opened < REMIND_AFTER:
            continue
        missing = sorted(set(ws["participants"]) - set(submitters(ws, rnd["n"])))
        if missing:
            _reminded.add(key)
            notify(f"{ws['title']}: waiting on {', '.join(missing)}",
                   f"Round {rnd['n']} has been open {int((now - opened) // 3600)} hours. Paste the nudge to {', '.join(missing)}.",
                   f"/chair/w/{ws['id']}", tag=f"remind-{ws['id']}-{rnd['n']}")


def reminder_loop():
    while True:
        time.sleep(15 * 60)
        try:
            check_reminders()
        except Exception as e:
            print(f"reminders: {e}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- pages

CSS = """body{font:16px/1.45 -apple-system,system-ui,sans-serif;max-width:980px;margin:0 auto;padding:22px;color:#141410;background:#f6f5ef}
h1,h2,h3{font-family:"Archivo Narrow","Arial Narrow",sans-serif;letter-spacing:-.01em}h1 em,h2 em{color:#f04b0b;font-style:normal}
a{color:#141410}input,textarea,select{font:inherit;width:100%;box-sizing:border-box;padding:10px;border:2px solid #141410;border-radius:8px;background:#fffdf7;margin:4px 0 12px}
textarea{min-height:140px}button{font:inherit;font-weight:700;padding:10px 16px;border:2px solid #141410;border-radius:8px;background:#ffd6b9;cursor:pointer}
button.go{background:#f04b0b;color:#fff}.card{background:#fff;border:2px solid #141410;border-radius:12px;padding:14px 18px;margin:14px 0}
details.sub{border-top:1px solid #ddd;padding:8px 0}.files{display:flex;flex-wrap:wrap;align-items:flex-start;gap:8px;margin:10px 0}
.files img{width:96px;height:96px;object-fit:cover;border:2px solid #141410;border-radius:8px}.files a.doc{padding:8px 10px;border:2px solid #141410;border-radius:8px;background:#fff;font-size:.9em}details.sub h3{font-size:1em;margin:12px 0 4px}
.src{display:block;font-size:.85em;color:#5c5b55}summary{cursor:pointer;padding:6px 0}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:.85em;letter-spacing:.04em;text-transform:uppercase}
.ok{color:#1d7a3a;font-weight:700}.wait{color:#8a6d00;font-weight:700}.err{color:#b00020;font-weight:700}
pre{white-space:pre-wrap;background:#fffdf7;border:1px solid #c1c0b8;border-radius:8px;padding:12px;font:14px/1.45 ui-monospace,Menlo,monospace}
table{border-collapse:collapse}td,th{border:1px solid #c1c0b8;padding:6px 8px;text-align:left;vertical-align:top}
label{font-weight:700}.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1;min-width:180px}"""

AUTH_PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>neat.adversaries sign-in</title><style>{css}</style></head><body style="max-width:440px;margin-top:10vh">
<h2>neat.adversaries<em>.</em></h2><p>An app wants to join your workshops as <b>{who}</b>. It will return to:</p>
<p class="card"><b>{host}</b></p>{error}
<form method="post" action="/authorize">{hidden}<input type="password" name="password" placeholder="Owner password" autofocus required>
<button class="go" type="submit">Allow as {who}</button></form></body></html>"""


def esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
STATIC = {   # public path -> (file, content type)
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/chair/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/chair/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
    "/chair/icon-180.png": ("icon-180.png", "image/png"),
    "/chair/icon-192.png": ("icon-192.png", "image/png"),
    "/chair/icon-512.png": ("icon-512.png", "image/png"),
    "/chair/icon-maskable-512.png": ("icon-maskable-512.png", "image/png"),
    "/apple-touch-icon.png": ("icon-180.png", "image/png"),
}


FILE_INPUT = ('<label>Attach <span style="font-weight:400">(optional: photos, screenshots, text or code)</span></label>'
              '<input type="file" name="files" multiple accept="image/*,.txt,.md,.py,.js,.ts,.json,.csv,.html,.css,.yml,.yaml,.toml,.xml,.svg,.sh,.sql,.swift,.kt,.java">')
KEEP_FIELDS = (("brief", "What you wrote"), ("ruling", "Your call"), ("prompt", "Prompt"), ("json", "Submission"))


def kept_text(f):
    """Echo back anything long Joe typed, so a failed or expired form never loses it."""
    out = ""
    for k, label in KEEP_FIELDS:
        v = str(f.get(k, "") or "").strip() if isinstance(f, dict) else ""
        if v:
            out += (f'<label>{esc(label)} (not saved yet — copy it)</label>'
                    f'<textarea class="copy" readonly>{esc(v)}</textarea><button type="button" class="copybtn">Copy</button>')
    return out


VERDICT_COLORS = {"keep": "#2f7d32", "revise": "#8a6d00", "kill": "#b3261e", "replace": "#b3261e"}


def results_html(ws, rnd):
    """A round's results for the chair page, readable on a phone: one card per participant,
    chair-only pointers included (they're withheld from the shared DIGEST.md)."""
    n = rnd["n"]
    subs = {p: read_sub(ws["id"], n, p) for p in sorted(ws["participants"])}
    head = (f'<p>Unsealed {esc(local_time(rnd.get("unsealed", "")))}'
            f'{" (everyone was in)" if rnd.get("auto_unsealed") else ""}. '
            f'{sum(1 for v in subs.values() if v)} of {len(subs)} submitted.</p>')
    if phase(ws, n) and n <= 2:
        catalog = "".join(f'<li><b>{k}</b> {esc(v["option"])} · {esc(", ".join(v["originators"]))}'
                          + (" · proposed once" if len(v["originators"]) == 1 else "") + "</li>"
                          for k, v in ws["candidates"].items())
        cards = "".join(f'<pre>{esc(render_sub(p, v, chair=True))}</pre>' if v
                        else f'<p>{esc(p)} · no submission</p>' for p, v in subs.items())
        return head + "<ol>" + catalog + "</ol>" + cards
    summary = "".join(
        f'<li><b>{esc(p)}</b>: ' + ("—" if not v else "pass" if v["move"] == "pass" else
            f'<b style="color:{VERDICT_COLORS.get(v["verdict"], "#141410")}">{esc(v["verdict"])}</b>') + "</li>"
        for p, v in subs.items())
    cards = []
    for p, v in subs.items():
        if not v:
            cards.append(f'<details><summary><b>{esc(p)}</b> · no submission</summary></details>')
            continue
        if v["move"] == "pass":
            cards.append(f'<details><summary><b>{esc(p)}</b> · pass</summary><p>{esc(v["reason"])}</p></details>')
            continue
        body = [f'<h3>Strongest attack</h3><p>{esc(v["strongest_attack"])}</p>']
        if v.get("counter_proposal"):
            body.append(f'<h3>Counter-proposal</h3><p style="white-space:pre-wrap">{esc(v["counter_proposal"])}</p>')
        if v["facts"]:
            body.append("<h3>Facts</h3><ul>" + "".join(
                f'<li>{esc(x["claim"])} <span class="src">{"chair only · " if x["source_type"] == "private" else ""}'
                f'{esc(x["source_type"])}: {esc(x["source"])}</span></li>' for x in v["facts"]) + "</ul>")
        if v["hypotheses"]:
            body.append("<h3>Hypotheses</h3><ul>" + "".join(
                f'<li>{esc(x["claim"])} <span class="src">test: {esc(x["test"])}</span></li>' for x in v["hypotheses"]) + "</ul>")
        if v["taste"]:
            body.append("<h3>Taste</h3><ul>" + "".join(f"<li>{esc(t)}</li>" for t in v["taste"]) + "</ul>")
        if v.get("show_me_both"):
            body.append(f'<h3>Asks for “show me both”</h3><p>{esc(v["show_me_both"])}</p>')
        if v.get("notes"):
            body.append(f'<h3>Notes</h3><p>{esc(v["notes"])}</p>')
        cards.append(f'<details class="sub"><summary><b>{esc(p)}</b> · '
                     f'<b style="color:{VERDICT_COLORS.get(v["verdict"], "#141410")}">{esc(v["verdict"])}</b></summary>'
                     + "".join(body) + "</details>")
    return head + f"<ul>{summary}</ul>" + "".join(cards)


def page(title, body):
    return (f'<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
            f'<link rel="manifest" href="/chair/manifest.webmanifest"><link rel="apple-touch-icon" href="/chair/icon-180.png">'
            f'<meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="adversaries">'
            f'<meta name="theme-color" content="#141410"><script src="/chair/app.js" defer></script>'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body>'
            f'<p class="mono"><a href="/chair">neat.adversaries</a> · chair</p>{body}</body></html>')


# ---------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "neat-adversaries"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s %s\n" % (self.command, self.path.split("?")[0], args[1] if len(args) > 1 else ""))

    def send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.path.startswith(("/mcp", "/.well-known", "/register", "/token")):
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version")
            self.send_header("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Session-Id")
        else:
            self.send_header("X-Frame-Options", "DENY")
            # The sign-in form must be allowed to redirect to the app's callback (claude.ai,
            # chatgpt.com, Google). Browsers apply form-action to that redirect, so only the
            # chair pages get form-action 'self'.
            fa = "" if self.path.startswith("/authorize") else "form-action 'self'; "
            self.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src 'self' blob:; manifest-src 'self'; worker-src 'self'; connect-src 'self'; {fa}frame-ancestors 'none'")
            self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def html(self, body, code=200, headers=None):
        self.send(code, body, "text/html; charset=utf-8", headers)

    def body(self, limit=MAX_BODY):
        # Gemini sends request bodies with Transfer-Encoding: chunked (no Content-Length).
        # Same handling as the Gemini RB server.
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            out = b""
            while True:
                size_line = self.rfile.readline(64)
                try:
                    size = int(size_line.split(b";")[0].strip() or b"0", 16)
                except ValueError:
                    raise ValueError("bad chunk")
                if size < 0:
                    raise ValueError("bad chunk")
                if size == 0:
                    for _ in range(64):   # skip trailers, at most 64 lines
                        if self.rfile.readline(1024) in (b"\r\n", b"\n", b""):
                            return out
                    raise ValueError("too many trailers")
                if len(out) + size > limit:
                    raise ValueError("too large")
                out += self.rfile.read(size)
                self.rfile.readline(4)    # CRLF after each chunk
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("bad length")
        if n < 0 or n > limit:
            raise ValueError("bad length" if n < 0 else "too large")
        return self.rfile.read(n) if n else b""

    def form(self):
        ctype = self.headers.get("Content-Type", "")
        if ctype.lower().startswith("multipart/form-data") and self.path.startswith("/chair/"):
            fields, files = parse_multipart(self.body(limit=MAX_UPLOAD), ctype)
            fields["_files"] = files
            return fields
        raw = self.body()
        if "json" in ctype:
            out = json.loads(raw or b"{}")
            if not isinstance(out, dict):
                raise ValueError("expected an object")
            return out
        try:
            pairs = urllib.parse.parse_qsl(raw.decode(), keep_blank_values=True)
        except UnicodeDecodeError:
            raise ValueError("bad form encoding")
        out = {}
        for k, v in pairs:
            out.setdefault(k, v)           # first value wins; a repeated field never becomes a list
        return out

    def client_ip(self):
        """Railway's edge sets X-Real-IP to the client's address and replaces any copy the caller sends
        (docs.railway.com, Public Networking > Specs & Limits). Fallbacks: first X-Forwarded-For entry, peer."""
        real = (self.headers.get("X-Real-IP") or "").strip()
        xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return real or xff or self.client_address[0]

    def oauth_error(self, err, desc, code=400):
        self.send(code, {"error": err, "error_description": desc})

    # ---- routing
    def do_OPTIONS(self):
        self.send(204, b"", headers={"Access-Control-Allow-Methods": "GET, POST, OPTIONS"})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            self.send(200, {"ok": True, "version": SERVER_VERSION,
                            "store": "local" if DATA_DIR else "github", 
                            "github_token_set": bool(GITHUB_TOKEN)})
        elif path.startswith("/.well-known/oauth-protected-resource"):
            self.send(200, {"resource": RESOURCE, "authorization_servers": [PUBLIC_URL],
                            "bearer_methods_supported": ["header"], "scopes_supported": [SCOPE]})
        elif path.startswith(("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")):
            self.send(200, {
                "issuer": PUBLIC_URL, "authorization_endpoint": PUBLIC_URL + "/authorize",
                "token_endpoint": PUBLIC_URL + "/token", "registration_endpoint": PUBLIC_URL + "/register",
                "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "scopes_supported": [SCOPE]})
        elif path == "/authorize":
            self.authorize_page(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query)))
        elif path == "/mcp":
            self.send(405, {"error": "Use POST"}, headers={"Allow": "POST"})
        elif path == "/" :
            self.send(302, b"", "text/plain", headers={"Location": "/chair"})
        elif path in STATIC:
            name, ctype = STATIC[path]
            with open(os.path.join(STATIC_DIR, name), "rb") as fh:
                data = fh.read()
            self.send(200, data, ctype, headers={"Cache-Control": "no-cache" if name.endswith((".js", ".webmanifest")) else "max-age=86400"})
        elif path.startswith("/chair"):
            self.chair_get(path)
        else:
            self.send(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            if path == "/mcp":
                self.mcp()
            elif path == "/register":
                self.register()
            elif path == "/authorize":
                self.authorize_submit()
            elif path == "/token":
                self.token()
            elif path.startswith("/chair"):
                self.chair_post(path)
            else:
                self.send(404, {"error": "not found"})
        except (ValueError, json.JSONDecodeError, TypeError, AttributeError):
            self.close_connection = True          # don't reuse a connection whose body we may not have read
            self.send(400, {"error": "bad request"}, headers={"Connection": "close"})

    # ---- MCP
    def mcp(self):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        claims = verify(tok, "access") if tok else None
        if not claims or claims.get("aud") != RESOURCE or not claims.get("who"):
            meta = PUBLIC_URL + "/.well-known/oauth-protected-resource"
            return self.send(401, {"error": "invalid_token"},
                             headers={"WWW-Authenticate": f'Bearer realm="{SERVER_NAME}", resource_metadata="{meta}"'})
        try:
            msg = json.loads(self.body() or b"null")
        except json.JSONDecodeError:
            return self.send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
        who = claims["who"]
        if isinstance(msg, list):
            replies = [r for r in (handle_rpc(m, who) for m in msg) if r is not None]
            return self.send(200, replies) if replies else self.send(202)
        reply = handle_rpc(msg, who)
        self.send(202) if reply is None else self.send(200, reply)

    # ---- OAuth
    def register(self):
        data = self.form()
        uris = data.get("redirect_uris") or []
        if not isinstance(uris, list) or not uris:
            return self.oauth_error("invalid_redirect_uri", "redirect_uris required.")
        whos = {participant_for(u) if isinstance(u, str) else None for u in uris}
        if None in whos or len(whos) != 1:
            return self.oauth_error("invalid_redirect_uri", "Redirect host not allowed for this server.")
        who = whos.pop()
        name = str(data.get("client_name") or who)[:80]
        method = data.get("token_endpoint_auth_method") or "none"
        if method not in ("none", "client_secret_post", "client_secret_basic"):
            method = "none"
        client_id = sign({"typ": "client", "uris": uris, "name": name, "who": who, "auth": method}, 10 * 365 * 24 * 3600)
        out = {"client_id": client_id, "client_name": name, "redirect_uris": uris,
               "token_endpoint_auth_method": method, "grant_types": ["authorization_code", "refresh_token"],
               "response_types": ["code"], "client_id_issued_at": int(time.time())}
        if method != "none":
            out["client_secret"] = client_secret_for(client_id)
            out["client_secret_expires_at"] = 0
        self.send(201, out)

    def _check_authz(self, p):
        client = lookup_client(p.get("client_id", ""))
        if not client:
            return None, None, "Unknown app. Remove the connector and add it again."
        ru = p.get("redirect_uri", "")
        if client.get("static"):
            if participant_for(ru) != "gemini":
                return None, None, "Redirect address not allowed for this app."
            who = "gemini"
        else:
            if ru not in client["uris"]:
                return None, None, "Redirect address doesn't match this app's registration."
            who = client["who"]
        if p.get("response_type") != "code":
            return None, None, "Unsupported response type."
        if p.get("code_challenge_method") != "S256" or not p.get("code_challenge"):
            return None, None, "This server requires PKCE (S256)."
        res = p.get("resource")
        if res and res.rstrip("/") not in (RESOURCE, PUBLIC_URL):
            return None, None, "Wrong resource."
        return client, who, None

    def authorize_page(self, p, error=""):
        client, who, err = self._check_authz(p)
        if err:
            return self.html(f"<p>{esc(err)}</p>", 400)
        keep = ["client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method",
                "state", "scope", "resource"]
        hidden = "".join(f'<input type="hidden" name="{k}" value="{esc(p[k])}">' for k in keep if p.get(k))
        u = urllib.parse.urlsplit(p["redirect_uri"])
        host = u.hostname + (u.path if (u.hostname or "").endswith(".googleusercontent.com") else "")
        self.html(AUTH_PAGE.format(css=CSS, who=esc(who), host=esc(f"{client['name']} · {host}"), hidden=hidden,
                                   error=f'<p class="err">{esc(error)}</p>' if error else ""))

    def authorize_submit(self):
        p = self.form()
        client, who, err = self._check_authz(p)
        if err:
            return self.html(f"<p>{esc(err)}</p>", 400)
        if locked_out(self.client_ip()):
            return self.authorize_page(p, "Too many wrong passwords. Try again in 15 minutes.")
        if not password_ok(p.get("password")):
            record_fail(self.client_ip())
            print(f"authorize: wrong password from {self.client_ip()}", file=sys.stderr, flush=True)
            time.sleep(1)
            return self.authorize_page(p, "Wrong password.")
        code = sign({"typ": "code", "cid": hashlib.sha256(p["client_id"].encode()).hexdigest(),
                     "ru": p["redirect_uri"], "cc": p["code_challenge"], "who": who}, CODE_TTL)
        q = {"code": code}
        if p.get("state"):
            q["state"] = p["state"]
        sep = "&" if "?" in p["redirect_uri"] else "?"
        self.send(302, b"", "text/plain", headers={"Location": p["redirect_uri"] + sep + urllib.parse.urlencode(q)})

    def _issue(self, cid_hash, who):
        access = sign({"typ": "access", "aud": RESOURCE, "cid": cid_hash, "who": who}, ACCESS_TTL)
        refresh = sign({"typ": "refresh", "cid": cid_hash, "who": who}, REFRESH_TTL)
        self.send(200, {"access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL,
                        "refresh_token": refresh, "scope": SCOPE})

    def token(self):
        p = self.form()
        cid, given = p.get("client_id", ""), p.get("client_secret", "")
        basic = self.headers.get("Authorization", "")
        if basic.lower().startswith("basic "):
            try:
                u, _, s = base64.b64decode(basic[6:]).decode().partition(":")
                cid, given = urllib.parse.unquote(u), urllib.parse.unquote(s)
            except Exception:
                pass
        client = lookup_client(cid)
        if not client or not client_authenticated(client, cid, given):
            return self.oauth_error("invalid_client", "Unknown client.", 401)
        cid_hash = hashlib.sha256(cid.encode()).hexdigest()
        grant = p.get("grant_type")
        if grant == "authorization_code":
            code = verify(p.get("code", ""), "code")
            if not code or code["cid"] != cid_hash or code["ru"] != p.get("redirect_uri"):
                return self.oauth_error("invalid_grant", "Code invalid or expired.")
            if not use_once(code["n"]):
                return self.oauth_error("invalid_grant", "Code already used.")
            verifier = p.get("code_verifier", "")
            if not verifier or not hmac.compare_digest(_b64(hashlib.sha256(verifier.encode()).digest()), code["cc"]):
                return self.oauth_error("invalid_grant", "PKCE check failed.")
            return self._issue(cid_hash, code["who"])
        if grant == "refresh_token":
            rt = verify(p.get("refresh_token", ""), "refresh")
            if not rt or rt["cid"] != cid_hash:
                return self.oauth_error("invalid_grant", "Refresh token invalid or expired.")
            return self._issue(cid_hash, rt["who"])
        self.oauth_error("unsupported_grant_type", "Use authorization_code or refresh_token.")

    # ---- chair: session
    def chair_session(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "chair":
                return verify(v, "chair")
        return None

    def chair_login_page(self, error="", keep=""):
        self.html(page("Chair sign-in", f'<h1>neat.adversaries<em>.</em></h1>'
                       f'{f"<p class=err>{esc(error)}</p>" if error else ""}'
                       + (f"<p class=err>You were signed out, so that didn't save.</p>{keep}" if keep else "") +
                       f'<form method="post" action="/chair/login"><input type="password" name="password" '
                       f'placeholder="Owner password" autofocus required><button class="go">Sign in</button></form>'))

    def csrf_field(self, sess):
        return f'<input type="hidden" name="csrf" value="{esc(sess["n"])}">'

    def redirect(self, where):
        self.send(303, b"", "text/plain", headers={"Location": where})

    # ---- chair: GET
    def chair_get(self, path):
        sess = self.chair_session()
        if not sess:
            return self.chair_login_page()
        try:
            if path in ("/chair", "/chair/"):
                return self.chair_home(sess)
            m = re.match(r"^/chair/w/([a-z0-9-]+)$", path)
            if m:
                return self.chair_workshop(sess, m.group(1))
            m = re.match(r"^/chair/w/([a-z0-9-]+)/f/([A-Za-z0-9._-]+)$", path)
            if m:
                ws, _ = load_ws(m.group(1))
                entry = next((x for x in ws.get("files", []) if x["name"] == m.group(2)), None)
                data = STORE.get_bytes(wpath(ws["id"], "files", entry["name"])) if entry else None
                if data is None:
                    return self.send(404, {"error": "not found"})
                kind, mime = file_kind(entry["name"])
                return self.send(200, data, mime, headers={"Content-Disposition": f'inline; filename="{entry["name"]}"',
                                                           "Content-Security-Policy": "sandbox; default-src 'none'"})
        except ValueError as e:
            return self.html(page("Not found", f"<p class=err>{esc(e)}</p>"), 404)
        except StoreError as e:
            return self.html(page("Storage error", f"<p class=err>Storage error ({e.status}): {esc(e)}. Reload in a minute.</p>"), 502)
        self.send(404, {"error": "not found"})

    def chair_home(self, sess):
        rows = []
        workshops = all_ws()
        for ws in sorted(workshops, key=lambda w: w.get("created", ""), reverse=True):
            rnd = current_round(ws)
            state = "closed" if ws.get("status") != "open" else (
                f"round {rnd['n']} · {rnd['status']}" if rnd else "no rounds")
            if rnd and rnd["status"] == "open" and ws.get("status") == "open":
                state += f" · {len(submitters(ws, rnd['n']))}/{len(ws['participants'])} in"
            rows.append(f'<tr><td><a href="/chair/w/{esc(ws["id"])}">{esc(ws["title"])}</a></td>'
                        f'<td class="mono">{esc(ws["id"])}</td><td>{esc(state)}</td></tr>')
        table = ("<table><tr><th>Workshop</th><th>ID</th><th>State</th></tr>" + "".join(rows) + "</table>") if rows else "<p>No workshops yet.</p>"
        ready = [ws for ws in workshops if ws.get("status") == "open" and current_round(ws)
                 and current_round(ws)["status"] == "unsealed"]
        needs = ("<div class='card'><h2>Needs your call<em>.</em></h2><ul>" + "".join(
            f'<li><a href="/chair/w/{esc(w["id"])}"><b>{esc(w["title"])}</b></a> · round {current_round(w)["n"]}</li>'
            for w in ready) + "</ul></div>") if ready else ""
        push = (f'<div class="card" id="push" data-key="{esc(vapid_public())}" data-csrf="{esc(sess["n"])}">'
                f'<p id="push-status">Get a notification when a round is ready for your call.</p>'
                f'<button type="button" class="go" id="push-on">Turn on notifications</button> '
                f'<button type="button" id="push-test" hidden>Send a test</button></div>') if PUSH_OK else ""
        boxes = "".join(
            f'<div><label><input type="checkbox" name="p_{n}" checked style="width:auto"> {n}</label>'
            f'<input name="src_{n}" value="{esc(",".join(s))}"></div>' for n, s in DEFAULT_SOURCES.items())
        self.html(page("neat.adversaries", f"""{needs}<h1>Workshops<em>.</em></h1>{table}
<div class="card"><h2>New workshop<em>.</em></h2><form method="post" action="/chair/create" enctype="multipart/form-data">{self.csrf_field(sess)}
<label><input type="checkbox" name="discovery" checked style="width:auto"> Discover options before critique</label>
<p>Start with the problem and constraints. Keep proposed solutions out of the brief and files.
Each member evaluates the full list independently, including ideas raised once (Neon, Gemini).
Then challenge the results and make final recommendations. Uncheck for direct critique.</p>
<label>What should they work on? <span style="font-weight:400">(first line becomes the title)</span></label>
<textarea name="brief" required placeholder="Adversarial test of the server&#10;&#10;Find the weakest parts of ..."></textarea>
<label>Attach <span style="font-weight:400">(optional: photos, screenshots, text or code)</span></label><input type="file" name="files" multiple accept="image/*,.txt,.md,.py,.js,.ts,.json,.csv,.html,.css,.yml,.yaml,.toml,.xml,.svg,.sh,.sql,.swift,.kt,.java">
<details><summary>Options</summary>
<label>Title <span style="font-weight:400">(blank = first line)</span></label><input name="title" maxlength="120">
<label>ID <span style="font-weight:400">(blank = next number)</span></label><input name="id" pattern="[a-z0-9][a-z0-9-]{{1,47}}" placeholder="auto">
<label>Round 1 prompt <span style="font-weight:400">(blank = respond to the brief)</span></label><textarea name="prompt"></textarea>
<p><b>Participants</b> and the sources each can reach (comma-separated: remote-brain, archive). A source is
quotable only if everyone in the room can reach it.</p><div class="row">{boxes}</div>
<label>Fresh or other participants (comma-separated names, no sources; you enter their submissions by hand)</label>
<input name="extra" placeholder="fresh"></details>
<button class="go">Start</button></form></div>
{push}<form method="post" action="/chair/logout">{self.csrf_field(sess)}<button>Sign out</button></form>"""))

    def chair_workshop(self, sess, wid):
        ws, _ = load_ws(wid)
        ws = heal(ws)
        brief, _ = STORE.get(wpath(wid, "brief.md"))
        rnd = current_round(ws)
        csrf = self.csrf_field(sess)
        parts = []
        rules = citation_rules(ws)
        rule_html = "".join(f'<li>{esc(r["label"])}: ' + ('<span class=ok>quotable</span>' if r["quotable"]
                            else f'<span class=wait>ask the chair</span> (missing: {esc(", ".join(r["missing"]))})') + "</li>"
                            for r in rules.values())
        parts.append(f'<h1>{esc(ws["title"])}<em>.</em></h1><p class="mono">{esc(wid)} · {esc(ws.get("status"))}</p>'
                     f'<p>Participants: {esc(", ".join(sorted(ws["participants"])))}</p><ul>{rule_html}</ul>'
                     f'<details><summary>Brief</summary><pre>{esc(brief)}</pre></details>')
        if ws.get("files"):
            parts.append('<div class="files">' + "".join(
                (f'<a href="/chair/w/{esc(wid)}/f/{esc(x["name"])}"><img src="/chair/w/{esc(wid)}/f/{esc(x["name"])}" alt="{esc(x["name"])}"></a>'
                 if x["kind"] == "image" else f'<a class="doc" href="/chair/w/{esc(wid)}/f/{esc(x["name"])}">{esc(x["name"])}</a>')
                for x in ws["files"]) + '</div>')
        if ws.get("status") == "open":
            parts.append(f'<details><summary>Attach files</summary><form method="post" action="/chair/w/{esc(wid)}/attach" '
                         f'enctype="multipart/form-data">{csrf}{FILE_INPUT}<button>Attach</button></form></details>')
        for r in ws["rounds"]:
            n = r["n"]
            block = [f'<div class="card"><h2>Round {n}<em>.</em></h2><p class="mono">{esc(r["status"])}</p>'
                     f'<details><summary>Prompt</summary><pre>{esc(r.get("prompt", ""))}</pre></details>']
            if phase(ws, n):
                block.append(f"<h3>{phase(ws, n)}</h3><p>{esc(instructions(n))}</p>")
            if r["status"] == "open":
                done = set(submitters(ws, n))
                block.append("<ul>" + "".join(
                    f'<li>{esc(p)}: ' + ('<span class=ok>submitted</span>' if p in done else '<span class=wait>waiting</span>') + "</li>"
                    for p in sorted(ws["participants"])) + "</ul>")
                if ws.get("status") == "open":
                    nudge = f"Check neat.adversaries workshop {wid} and submit your part of round {n}."
                    block.append(f'<label>Paste this to whoever’s still waiting</label>'
                                 f'<textarea class="copy" readonly rows="2">{esc(nudge)}</textarea>'
                                 f'<button type="button" class="copybtn">Copy</button>'
                                 f'<p style="font-weight:400">It unseals by itself once everyone is in.</p>')
                    block.append(f'<details><summary>Unseal now without waiting</summary>'
                                 f'<form method="post" action="/chair/w/{esc(wid)}/unseal">{csrf}'
                                 f'<button>Unseal round {n}</button></form></details>')
                    manual = [p for p in sorted(ws["participants"]) if p not in done]
                    if manual:
                        opts = "".join(f"<option>{esc(p)}</option>" for p in manual)
                        block.append(
                            f'<details><summary>Enter a submission by hand (fresh model, or yourself)</summary>'
                            f'<form method="post" action="/chair/w/{esc(wid)}/manual">{csrf}<select name="who">{opts}</select>'
                            f'<label>Submission JSON (same fields as ws_submit)</label><textarea name="json" required>'
                            f'{esc(json.dumps(template(ws, n)))}'
                            f'</textarea><button>Lock it in</button></form></details>')
            else:
                block.append(results_html(ws, r))
                if r.get("ruling"):
                    block.append(f'<h3>Your ruling</h3><pre>{esc(r["ruling"])}</pre>')
                elif ws.get("status") == "open":
                    hint = "what survives, what’s cut, what they do next"
                    if phase(ws, n) and n < 4:
                        hint = "Next: " + phase(ws, n + 1) + ". "
                        hint += ("Set neutral criteria only. All options carry forward. Avoid names and counts."
                                 if n == 1 else "Keep dissent visible. State what to test.")
                    block.append(
                        f'<form method="post" action="/chair/w/{esc(wid)}/decide" enctype="multipart/form-data">{csrf}<input type="hidden" name="n" value="{n}">'
                        f'<label>Your call <span style="font-weight:400">({hint})</span></label>'
                        f'<textarea name="ruling" required></textarea>{FILE_INPUT}'
                        f'<details><summary>Credit ledger (optional)</summary>'
                        f'<label>One line each: idea | originated by | improved by | flaw caught by | outcome</label>'
                        f'<textarea name="ledger" placeholder="Swap as climax | claude | chatgpt | — | kept"></textarea></details>'
                        f'<button class="go" name="then" value="next">Send to round {n + 1}</button> '
                        f'<button name="then" value="close">Rule and close</button></form>')
            block.append("</div>")
            parts.append("".join(block))
        if ws.get("status") == "open" and rnd and rnd["status"] == "ruled":
            parts.append(f'<div class="card"><h2>Next round<em>.</em></h2><form method="post" action="/chair/w/{esc(wid)}/next">{csrf}'
                         f'<label>Round {rnd["n"] + 1} prompt / revised draft</label><textarea name="prompt" required></textarea>'
                         f'<button class="go">Open round {rnd["n"] + 1}</button></form></div>')
        ledger = ledger_md(ws)
        if ledger:
            parts.append(f'<div class="card"><h2>Credit ledger<em>.</em></h2><pre>{esc(ledger)}</pre></div>')
        if ws.get("status") == "open":
            parts.append(f'<form method="post" action="/chair/w/{esc(wid)}/close">{csrf}<button>Close workshop</button></form>')
        self.html(page(ws["title"], "".join(parts)))

    # ---- chair: POST
    def chair_post(self, path):
        if path == "/chair/login":
            f = self.form()
            if locked_out(self.client_ip()):
                return self.chair_login_page("Too many wrong passwords. Try again in 15 minutes.")
            if not password_ok(f.get("password")):
                record_fail(self.client_ip())
                print(f"chair: wrong password from {self.client_ip()}", file=sys.stderr, flush=True)
                time.sleep(1)
                return self.chair_login_page("Wrong password.")
            tok = sign({"typ": "chair"}, CHAIR_TTL)
            cookie = f"chair={tok}; Path=/chair; HttpOnly; SameSite=Strict; Max-Age={CHAIR_TTL}" + ("; Secure" if SECURE_COOKIE else "")
            return self.send(303, b"", "text/plain", headers={"Location": "/chair", "Set-Cookie": cookie})
        sess = self.chair_session()
        f = self.form()
        if not sess:
            return self.chair_login_page(keep=kept_text(f))
        if not hmac.compare_digest(str(f.get("csrf", "")), sess["n"]):
            return self.html(page("Expired", "<p class=err>That form expired. Go back and reload.</p>" + kept_text(f)), 400)
        if path == "/chair/logout":
            return self.send(303, b"", "text/plain", headers={
                "Location": "/chair", "Set-Cookie": "chair=; Path=/chair; Max-Age=0; HttpOnly; SameSite=Strict"})
        if path in ("/chair/push/subscribe", "/chair/push/test"):
            try:
                if path.endswith("subscribe"):
                    save_subscription(f.get("sub") if isinstance(f.get("sub"), dict) else {})
                    return self.send(200, {"ok": True})
                return self.send(200, {"sent": notify("neat.adversaries", "Test notification. You're all set.", "/chair", tag="test")})
            except ValueError as e:
                return self.send(400, {"error": str(e)})
            except StoreError as e:
                return self.send(502, {"error": f"Storage error ({e.status}). Try again in a minute."})
        try:
            if path == "/chair/create":
                return self.redirect(f"/chair/w/{chair_create(f)}")
            m = re.match(r"^/chair/w/([a-z0-9-]+)/(unseal|rule|next|close|manual|decide|attach)$", path)
            if not m:
                return self.send(404, {"error": "not found"})
            wid, action = m.groups()
            {"unseal": chair_unseal, "rule": chair_rule, "next": chair_next,
             "close": chair_close, "manual": chair_manual, "decide": chair_decide,
             "attach": lambda w, f: attach(w, f.get("_files") or [])}[action](wid, f)
            return self.redirect(f"/chair/w/{wid}")
        except ValueError as e:
            return self.html(page("Problem", f"<p class=err>{esc(e)}</p>{kept_text(f)}<p><a href='/chair'>Back to workshops</a></p>"), 400)
        except StoreError as e:
            return self.html(page("Storage error", f"<p class=err>Storage error ({e.status}): {esc(e)}. "
                                  f"It's safe to go back and try again.</p>{kept_text(f)}"), 502)


# ---------------------------------------------------------------- chair actions

def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def local_time(stamp):
    """A stored UTC stamp shown in Joe's time zone (Indianapolis), falling back to UTC."""
    try:
        from datetime import datetime, timezone
        from zoneinfo import ZoneInfo
        dt = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return dt.astimezone(ZoneInfo(os.environ.get("DISPLAY_TZ", "America/Indiana/Indianapolis"))).strftime("%b %-d, %Y %-I:%M %p %Z")
    except Exception:
        return (stamp or "").replace("T", " ").replace("Z", " UTC")


def next_id(title):
    """Next free number plus a short slug of the title, e.g. 002-v0-1-security-review."""
    nums = [int(m.group(1)) for w in STORE.listdir("workshops") if (m := re.match(r"^(\d+)(?:-|$)", w))]
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    slug = "-".join(slug.split("-")[:5])[:32].strip("-") or "workshop"
    return f"{(max(nums) + 1 if nums else 1):03d}-{slug}"


def title_from(text):
    """First non-empty line of the brief, without Markdown heading marks, cut at a word near 80 chars."""
    line = next((l.strip() for l in text.splitlines() if l.strip()), "")
    line = re.sub(r"^#+\s*", "", line).strip(" *_")
    if len(line) > 80:
        line = line[:80].rsplit(" ", 1)[0].rstrip(" ,;:-") + "…"
    return line


def chair_create(f):
    brief = str(f.get("brief", "")).strip()
    if not brief:
        raise ValueError("Write what they should work on.")
    check_uploads(f.get("_files") or [])
    title = (str(f.get("title", "")).strip() or title_from(brief))[:120]
    prompt = str(f.get("prompt", "")).strip() or "Round 1: respond to the brief."
    wid = str(f.get("id", "")).strip().lower() or next_id(title)
    if not ID_RE.match(wid):
        raise ValueError("ID: lowercase letters, digits and dashes, 2-48 characters. Or leave it blank.")
    if not any(k.startswith("p_") for k in f) and not str(f.get("extra", "")).strip():
        f = dict(f, **{f"p_{n}": "on" for n in DEFAULT_SOURCES},
                 **{f"src_{n}": ",".join(v) for n, v in DEFAULT_SOURCES.items()})
    people = {}
    for n in DEFAULT_SOURCES:
        if f.get(f"p_{n}"):
            srcs = [s.strip() for s in str(f.get(f"src_{n}", "")).split(",") if s.strip()]
            bad = [s for s in srcs if s not in SOURCE_LABELS]
            if bad:
                raise ValueError(f"Unknown source(s) for {n}: {', '.join(bad)}")
            people[n] = srcs
    for n in [x.strip().lower() for x in str(f.get("extra", "")).split(",") if x.strip()]:
        if not NAME_RE.match(n) or n in people:
            raise ValueError(f"Bad or duplicate participant name: {n}")
        people[n] = []
    if not people:
        raise ValueError("Pick at least one participant.")
    with _ws_lock:
        if STORE.get(wpath(wid, "workshop.json"))[0] is not None:
            raise ValueError(f"Workshop {wid} already exists.")
        _, bsha = STORE.get(wpath(wid, "brief.md"))      # left over from an interrupted create?
        STORE.put(wpath(wid, "brief.md"), brief + "\n", f"{wid}: brief", sha=bsha)
        files = stage_files(wid, f.get("_files") or [], 1)
        ws = {"id": wid, "title": title, "created": _now(), "status": "open", "participants": people,
              "rounds": [{"n": 1, "status": "open", "opened": _now(), "prompt": prompt}], "files": files}
        if f.get("discovery") == "on":
            ws["protocol"] = "discovery-v1"
        STORE.put(wpath(wid, "workshop.json"), json.dumps(ws, indent=2, ensure_ascii=False) + "\n",
                  f"{wid}: created, round 1 open", create_only=True)
    return wid


def chair_unseal(wid, f):
    with _ws_lock:
        ws, sha = load_ws(wid)
        rnd = current_round(ws)
        if ws.get("status") != "open" or not rnd or rnd["status"] != "open":
            raise ValueError("No open round to unseal.")
        _unseal(ws, sha, rnd)


def chair_manual(wid, f):
    who = str(f.get("who", ""))
    try:
        sub = json.loads(str(f.get("json", "")))
    except json.JSONDecodeError as e:
        raise ValueError(f"That isn't valid JSON: {e}")
    ws, _ = load_ws(wid)
    rnd = current_round(ws)
    out = ws_submit(who, wid, rnd["n"] if rnd else -1, sub)
    if not out.get("accepted"):
        raise ValueError(out.get("error", "Not accepted."))


def chair_rule(wid, f, then=None):
    """Record the ruling. With then='next' or 'close', the next round opens (ruling as its prompt)
    or the workshop closes in the same single save, so a storage hiccup can't leave it half-done."""
    ruling = str(f.get("ruling", "")).strip()
    if not ruling:
        raise ValueError("Write a ruling.")
    entries = []
    for line in str(f.get("ledger", "")).splitlines():
        if not line.strip():
            continue
        cells = [c.strip() for c in line.split("|")]
        if len(cells) != 5:
            raise ValueError(f"Ledger line needs 5 parts separated by '|': {line}")
        entries.append(cells)
    uploads = check_uploads(f.get("_files") or [])
    ws0, _ = load_ws(wid)                      # same ruling sent twice (double tap, reload): already done
    done = next((r for r in ws0["rounds"] if str(r["n"]) == str(f.get("n"))), None)
    if done and done.get("ruling") == ruling and not uploads:
        return
    if uploads and then != "next":
        raise ValueError("Attachments go with 'Send to next round'. To close, remove them.")
    with _ws_lock:
        ws, sha = load_ws(wid)
        rnd = current_round(ws)
        if ws.get("status") != "open" or not rnd or rnd["status"] != "unsealed" or str(rnd["n"]) != str(f.get("n")):
            raise ValueError("Rule on the latest unsealed round.")
        if then == "next" and phase(ws, rnd["n"]) == "Discovery" and not ws["candidates"]:
            raise ValueError("No candidates to evaluate. Close and reopen with a revised brief.")
        if uploads:
            ws.setdefault("files", []).extend(
                stage_files(wid, uploads, rnd["n"] + 1, [x["name"] for x in ws.get("files", [])]))
        rnd["status"], rnd["ruled"], rnd["ruling"] = "ruled", _now(), ruling
        if entries:
            rnd["ledger"] = [dict(zip(("idea", "originated", "improved", "flaw", "outcome"), e)) for e in entries]
        msg = f"{wid} r{rnd['n']}: ruled"
        if then == "next":
            ws["rounds"].append({"n": rnd["n"] + 1, "status": "open", "opened": _now(), "prompt": ruling})
            msg += f", round {rnd['n'] + 1} open"
        elif then == "close":
            ws["status"], ws["closed"] = "closed", _now()
            msg += ", closed"
        save_ws(ws, sha, msg)                              # the decision is durable from here
    heal(ws)                                               # RULINGS.md / LEDGER.md; never raises


def chair_next(wid, f):
    prompt = str(f.get("prompt", "")).strip()
    if not prompt:
        raise ValueError("Write the next round's prompt.")
    with _ws_lock:
        ws, sha = load_ws(wid)
        rnd = current_round(ws)
        if ws.get("status") != "open" or not rnd or rnd["status"] != "ruled":
            raise ValueError("Rule on the current round before opening the next one.")
        if phase(ws, rnd["n"]) == "Discovery" and not ws["candidates"]:
            raise ValueError("No candidates to evaluate. Close and reopen with a revised brief.")
        ws["rounds"].append({"n": rnd["n"] + 1, "status": "open", "opened": _now(), "prompt": prompt})
        save_ws(ws, sha, f"{wid}: round {rnd['n'] + 1} open")


def chair_decide(wid, f):
    """One box: the ruling. 'next' also opens the next round with the ruling as its prompt."""
    chair_rule(wid, f, then="close" if f.get("then") == "close" else "next")


def chair_close(wid, f):
    with _ws_lock:
        ws, sha = load_ws(wid)
        ws["status"], ws["closed"] = "closed", _now()
        save_ws(ws, sha, f"{wid}: closed")


def main():
    if len(OWNER_PASSWORD) < 12 or len(SECRET_KEY) < 32:
        sys.exit("Set OWNER_PASSWORD (12+ characters) and SECRET_KEY (32+ characters).")
    if not DATA_DIR and not GITHUB_TOKEN:
        sys.exit("Set GITHUB_TOKEN (data repo only), or DATA_DIR for a local run.")
    port = int(os.environ.get("PORT", "8080"))
    print(f"{SERVER_NAME} {SERVER_VERSION} on :{port} public={PUBLIC_URL} "
          f"store={'local:' + DATA_DIR if DATA_DIR else 'github:' + DATA_REPO}", flush=True)
    if PUSH_OK:
        threading.Thread(target=reminder_loop, daemon=True).start()
    else:
        print("push notifications off: install the cryptography package", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
