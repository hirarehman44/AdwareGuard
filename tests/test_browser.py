"""These tests launch a REAL Chromium through Playwright and scan the local demo pages."""
import json
from conftest import needs_browser, run_demo
from database import db
pytestmark = needs_browser
def bi(sid): return db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True)
def finds(sid): return [r["title"] for r in db.q("SELECT title FROM scan_findings WHERE scan_id=?", (sid,))]
def test_javascript_is_executed(server):
    sid = run_demo(server, "normal"); b = bi(sid)
    assert b["status"] == "completed" and b["js_executed"] == 1 and "Text written by JavaScript" in b["text_sample"]  # text exists only if JS ran
def test_popup_observed_with_attribution(server):
    sid = run_demo(server, "popup"); assert bi(sid)["popup_count"] >= 1
    assert any("observed in browser" in t for t in finds(sid))
    assert any("called from" in e["evidence"] and e["source"] == "browser" for e in db.q("SELECT * FROM scan_events WHERE scan_id=? AND label LIKE 'Popup%'", (sid,)))
def test_http_redirect_chain_recorded(server):
    sid = run_demo(server, "redirect")
    assert len(db.q("SELECT * FROM scan_events WHERE scan_id=? AND source='browser' AND evidence LIKE 'HTTP 30%'", (sid,))) >= 4
def test_client_side_redirect(server):
    assert "Client-side redirect (observed in browser)" in finds(run_demo(server, "jsredirect"))
def test_third_party_requests_stored_with_timestamps(server):
    sid = run_demo(server, "ads")
    rows = db.q("SELECT * FROM network_requests WHERE scan_id=? AND origin='browser' AND third_party=1", (sid,))
    assert {"popads.net", "propellerads.com"} <= {r["domain"] for r in rows} and all(r["ts"] for r in rows)
    assert all(r["blocked"] == 1 for r in rows)  # demo mode never contacts external hosts
def test_events_are_time_ordered(server):
    ts = [e["ts"] for e in db.q("SELECT ts FROM scan_events WHERE scan_id=? AND source='browser' ORDER BY id", (run_demo(server, "ads"),))]
    assert ts == sorted(ts) and len(ts) >= 3
def test_browser_ssrf_guard(server):
    from scanner import browser_inspector as bi_
    r = bi_.inspect(server + "/demo/normal", "127.0.0.1", False, 10, 20, 1, lambda: False, set())  # NOT demo mode: loopback must be refused
    assert any("SSRF" in e[1] for e in r["events"]) or r["blocked"]
def test_results_displayed(server, client):
    sid = run_demo(server, "popup"); html = client.get(f"/scan/{sid}").get_data(as_text=True)
    assert "Browser inspection (Playwright" in html and "JavaScript executed" in html and "Popup opened by page script" in html
def test_cancel(server):
    from scanner import browser_inspector as b
    assert b.inspect(server + "/demo/normal", "127.0.0.1", True, 10, 20, 3, lambda: True, set())["cancelled"]
