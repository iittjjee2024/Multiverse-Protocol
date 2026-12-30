"""Minimal JSON HTTP helpers on top of urllib (avoids an extra dependency)."""
import json
import urllib.request


def _req(url, data=None, method="GET"):
    body = json.dumps(data).encode() if data is not None else (b"{}" if method == "POST" else None)
    r = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as resp:
        return json.loads(resp.read() or b"null")


def get(url):
    return _req(url)


def post(url, data=None):
    return _req(url, data, "POST")
