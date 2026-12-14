#!/usr/bin/env python3
"""A tiny stand-in for GitHub's contents API, for testing the GitHub-backed store.

Follows the behavior the server depends on:
  GET  /repos/<o>/<r>/contents/<path>   file -> {type:file, content(base64), sha}; dir -> list; else 404
  PUT  /repos/<o>/<r>/contents/<path>   no sha + file exists -> 422; sha mismatch -> 409; else write
Requires "Authorization: Bearer <token>" matching FAKE_TOKEN.
"""
import base64
import hashlib
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FILES = {}
LOCK = threading.Lock()
TOKEN = os.environ.get("FAKE_TOKEN", "test-token")
REPO = os.environ.get("FAKE_REPO", "probablyjustJoe/neat-adversaries-data")


def sha(data):
    return hashlib.sha1(data).hexdigest()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def out(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def path_of(self):
        u = urllib.parse.urlsplit(self.path)
        prefix = f"/repos/{REPO}/contents/"
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.out(401, {"message": "Bad credentials"})
            return None
        if not u.path.startswith(prefix):
            self.out(404, {"message": "Not Found"})
            return None
        return urllib.parse.unquote(u.path[len(prefix):]).strip("/")

    def do_GET(self):
        p = self.path_of()
        if p is None:
            return
        with LOCK:
            if p in FILES:
                t = FILES[p]
                if "raw" in (self.headers.get("Accept") or ""):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(t)))
                    self.end_headers()
                    return self.wfile.write(t)
                return self.out(200, {"type": "file", "path": p, "sha": sha(t),
                                      "content": base64.b64encode(t).decode() if len(t) <= 1024 * 1024 else "",
                                      "encoding": "base64" if len(t) <= 1024 * 1024 else "none"})
            kids = {k[len(p) + 1:].split("/")[0] for k in FILES if k.startswith(p + "/")}
            if kids:
                return self.out(200, [{"name": k, "type": "dir"} for k in sorted(kids)])
        self.out(404, {"message": "Not Found"})

    def do_PUT(self):
        p = self.path_of()
        if p is None:
            return
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        text = base64.b64decode(body["content"])
        with LOCK:
            if p in FILES:
                if not body.get("sha"):
                    return self.out(422, {"message": "Invalid request.\n\n\"sha\" wasn't supplied."})
                if body["sha"] != sha(FILES[p]):
                    return self.out(409, {"message": f"{p} does not match {body['sha']}"})
            elif body.get("sha"):
                return self.out(404, {"message": "Not Found"})
            FILES[p] = text
        self.out(201, {"content": {"path": p, "sha": sha(text)}})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
