"""Shared helpers for the added tests. `fake_scan` runs the REAL scanner (HTML parsing, detection, scoring, database writes)
but replaces only the network: requests.get returns the HTML you give it. This is how hostile pages and API outages are simulated
without touching the internet. Tests that need real Chromium use the existing `server`/`run_demo` helpers instead."""
import pytest
from urllib.parse import urlparse
from database import db
from scanner import website_scanner as ws

class FakeResp:
    def __init__(self, body="", status=200, headers=None): self.status_code, self.headers, self.encoding, self._b = status, headers or {}, "utf-8", body.encode()
    def iter_content(self, n): yield self._b

@pytest.fixture
def no_browser():
    db.set_setting("browser_enabled", "0"); yield; db.set_setting("browser_enabled", "1")

@pytest.fixture
def clean_keys(monkeypatch):
    for k in ("vt_api_key", "gsb_api_key"): db.set_setting(k, "")
    monkeypatch.delenv("VT_API_KEY", raising=False); monkeypatch.delenv("GSB_API_KEY", raising=False); yield
    for k in ("vt_api_key", "gsb_api_key"): db.set_setting(k, "")

@pytest.fixture
def fake_scan(monkeypatch, no_browser):
    """fake_scan(html, url=..., pages={url: (body, status, headers)}, demo=False, reputation=[...], is_safe=callable) -> scan id"""
    def run(html="<html></html>", url="https://site.test/", pages=None, demo=False, reputation=None, is_safe=None):
        calls = []; pages = pages or {url: (html, 200, {})}
        def get(u, **kw):
            calls.append(u); b, st, h = pages[u] if u in pages else ("", 404, {}); return FakeResp(b, st, h)
        monkeypatch.setattr(ws.requests, "get", get)
        monkeypatch.setattr(ws.uv, "is_safe", is_safe or (lambda u, d=False: (True, "")))
        monkeypatch.setattr(ws.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no network in tests")))
        monkeypatch.setattr(ws.reputation, "check", lambda *a, **k: reputation if reputation is not None else [])
        sid = db.run("INSERT INTO scans(url,started,status,mode) VALUES(?,?,?,?)", (url, ws.now(), "Running", "demo" if demo else "live"))
        ws.start(sid, url, demo); run.calls = calls; return sid
    return run

def titles(sid): return [r["title"] for r in db.q("SELECT title FROM scan_findings WHERE scan_id=?", (sid,))]
def finding(sid, t): return db.q("SELECT * FROM scan_findings WHERE scan_id=? AND title=?", (sid, t), True)
def scan(sid): return db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
def failed_scan(url="https://down.test/", status="Failed", summary="Scan failed: connection refused"):
    return db.run("INSERT INTO scans(url,started,status,mode,summary) VALUES(?,?,?,?,?)", (url, ws.now(), status, "live", summary))
