"""Member 2 / Part B7: the six demo scenarios stay intact, labelled, offline, and out of the dashboard statistics."""
import pytest
from urllib.parse import urlparse
from conftest import run_demo, needs_browser
from helpers import fake_scan, no_browser, clean_keys, titles, scan
from database import db
import app as appmod
from scanner import website_scanner as ws

SIX = ["normal", "ads", "iframe", "jsredirect", "popup", "redirect"]
def live_total(): return appmod.sc()

def test_six_scenarios_are_present_and_labelled(client):
    assert sorted(appmod.DEMOS) == sorted(SIX); html = client.get("/simulation").get_data(as_text=True)
    assert html.count("DEMO MODE") >= 1 and all(f"/simulation/run/{k}" in html for k in SIX)
    for k in SIX: assert client.get(f"/demo/{k}", follow_redirects=False).status_code in (200, 302)
    assert client.post("/simulation/run/not-a-demo").status_code == 404

@pytest.mark.parametrize("name,expect", [("normal", []), ("popup", ["Popup-related script pattern"]), ("iframe", ["Hidden third-party iframe"]), ("jsredirect", ["Redirect-related script pattern"]), ("redirect", ["Excessive redirect chain"]),
                                        ("ads", ["Direct download link", "Known advertising network: popads.net", "Known advertising network: propellerads.com", "Known advertising network: ad.doubleclick.net"])])
def test_each_demo_produces_its_genuine_static_findings(server, no_browser, name, expect):
    sid = run_demo(server, name); s = scan(sid); assert s["status"] == "Completed" and s["mode"] == "demo" and sorted(titles(sid)) == sorted(expect)

@needs_browser
@pytest.mark.parametrize("name,expect", [("popup", "Popup opened by page script (observed in browser)"), ("jsredirect", "Client-side redirect (observed in browser)")])
def test_browser_observed_demo_findings(server, name, expect): assert expect in titles(run_demo(server, name))

@needs_browser
def test_normal_demo_is_safe_and_js_ran(server):
    sid = run_demo(server, "normal"); assert scan(sid)["classification"] == "Safe" and scan(sid)["score"] == 0 and db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True)["js_executed"] == 1

def test_demo_scans_do_not_contaminate_dashboard_or_history(server, no_browser, client):
    before = live_total(); h0 = client.get("/history").get_data(as_text=True)
    ids = [run_demo(server, n) for n in SIX]; assert live_total() == before
    page = client.get("/").get_data(as_text=True); hist = client.get("/history").get_data(as_text=True)
    assert "/demo/" not in page and all(f"/scan/{i}\"" not in hist for i in ids)
    run = client.get("/simulation").get_data(as_text=True); assert f"/scan/{ids[-1]}" in run  # but they do appear in the lab's own list
    assert "DEMO MODE" in client.get(f"/scan/{ids[0]}").get_data(as_text=True)

def test_demo_never_contacts_external_hosts_even_with_keys_set(server, monkeypatch, clean_keys, no_browser):
    """Spy on every outbound HTTP call (page fetch AND reputation) made while running all six demos with API keys configured."""
    db.set_setting("vt_api_key", "k1"); db.set_setting("gsb_api_key", "k2"); import requests; seen = []
    real_get, real_post = requests.get, requests.post
    monkeypatch.setattr(requests, "get", lambda u, **k: (seen.append(u), real_get(u, **k))[1]); monkeypatch.setattr(requests, "post", lambda u, **k: (seen.append(u), real_post(u, **k))[1])
    for n in SIX: sid = run_demo(server, n); assert all(r["status"] == "unavailable" and "demo mode" in r["detail"].lower() for r in db.q("SELECT * FROM domain_reputation WHERE scan_id=?", (sid,)))
    assert seen and {urlparse(u).hostname for u in seen} == {"127.0.0.1"}

def test_demo_static_fetch_refuses_to_follow_a_redirect_to_another_host(fake_scan):
    """Hardening: previously demo mode trusted every hop. A demo page that redirected off-host would have been fetched."""
    pages = {"http://127.0.0.1:5077/demo/x": ("", 302, {"Location": "http://evil.example/steal"})}
    sid = fake_scan(pages=pages, url="http://127.0.0.1:5077/demo/x", demo=True)
    assert fake_scan.calls == ["http://127.0.0.1:5077/demo/x"] and "Redirect to blocked destination" in titles(sid)
    h = db.q("SELECT * FROM redirect_hops WHERE scan_id=?", (sid,), True); assert h["blocked"] == 1 and "never contacts external" in h["note"]

@needs_browser
def test_demo_browser_requests_to_external_hosts_are_not_sent(server):
    rows = db.q("SELECT * FROM network_requests WHERE scan_id=? AND origin='browser' AND third_party=1", (run_demo(server, "ads"),))
    assert rows and all(r["blocked"] == 1 and "not fetched in demo mode" in r["note"] for r in rows)
