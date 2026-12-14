"""Member 2: Website Comparison. Scans are produced by the real scanner against the local demo pages; no comparison data is fabricated."""
import pytest
from conftest import run_demo
from helpers import no_browser, failed_scan
from database import db
from scanner import compare as C
import app as appmod

@pytest.fixture
def ads_iframe(server, no_browser): return run_demo(server, "ads"), run_demo(server, "iframe")

def test_compare_real_scans(ads_iframe):
    a, b = ads_iframe; c = C.compare(a, b)
    assert c["both_completed"] and c["a"]["score"] == 45 and c["a"]["classification"] == "Suspicious" and c["b"]["score"] == 20 and c["b"]["classification"] == "Safe"
    assert {f["title"] for f in c["findings"]["only_a"]} >= {"Direct download link", "Known advertising network: popads.net"}
    assert [f["title"] for f in c["findings"]["only_b"]] == ["Hidden third-party iframe"] and not c["findings"]["common"]
    assert c["domains"]["only_a"] == ["ad.doubleclick.net", "popads.net", "propellerads.com"] and c["domains"]["only_b"] == ["tracker.demo-example.org"] and not c["domains"]["shared"]
    assert any("A scored 25 point(s) higher" in s for s in c["summary"]) and any("different bands" in s for s in c["summary"])
    assert any("no cause" in s.lower() for s in c["summary"])  # no causal claims

def test_numbers_match_database(ads_iframe):
    a, b = ads_iframe; c = C.compare(a, b)
    for side, sid in ((c["a"], a), (c["b"], b)):
        assert side["score"] == db.q("SELECT score FROM scans WHERE id=?", (sid,), True)["score"] and len(side["findings"]) == db.q("SELECT COUNT(*) n FROM scan_findings WHERE scan_id=?", (sid,), True)["n"]

def test_same_scan_twice_has_no_differences(ads_iframe):
    a, _ = ads_iframe; c = C.compare(a, a); assert not c["findings"]["only_a"] and not c["findings"]["only_b"] and len(c["findings"]["common"]) == len(c["a"]["findings"]) and any("same score" in s for s in c["summary"])

def test_browser_unavailable_is_reported_not_compared(ads_iframe):
    c = C.compare(*ads_iframe); assert any("browser inspection unavailable" in n for n in c["notes"])
    row = next(r for r in c["behaviours"] if r["label"] == "Popups opened"); assert row["a"] is None and row["b"] is None and not row["differs"]

def test_failed_scan_is_handled(ads_iframe):
    a, _ = ads_iframe; f = failed_scan(); c = C.compare(a, f)
    assert not c["both_completed"] and c["partial"] and c["b"]["score"] is None and any("Failed" in n and "connection refused" in n for n in c["notes"])
    assert any("could not be compared" in s for s in c["summary"]) and not any("scored" in s for s in c["summary"])  # no invented score comparison
    html = appmod.app.test_client().get(f"/compare/{a}/{f}").get_data(as_text=True); assert "Scan Failed" in html and "—" in html

def test_running_scan_page_autorefreshes(ads_iframe):
    r = failed_scan(status="Running", summary=""); html = appmod.app.test_client().get(f"/compare/{ads_iframe[0]}/{r}").get_data(as_text=True)
    assert "still running" in html and "location.reload" in html

def test_comparison_page_renders(client, ads_iframe):
    html = client.get("/compare/%d/%d" % ads_iframe).get_data(as_text=True)
    for s in ("Website comparison", "DEMO MODE", "Known advertising network: popads.net", "tracker.demo-example.org", "does not make it harmful", "never shown as clean"): assert s in html
    assert client.get("/compare/999999/1").status_code == 404 and client.get("/api/compare/999999/1").status_code == 404
    j = client.get("/api/compare/%d/%d" % ads_iframe).get_json(); assert j["a"]["score"] == 45

def test_compare_page_and_navigation(client):
    html = client.get("/compare").get_data(as_text=True); assert "Scan and compare" in html and 'href="/compare"' in html
    assert client.get("/compare/go?a=x&b=1").status_code == 302 and "/compare/3/4" in client.get("/compare/go?a=3&b=4").headers["Location"]

@pytest.fixture
def public_dns(monkeypatch):
    """Hostnames resolve to a public address (tests must not depend on live DNS); IP literals still go through the real resolver, so SSRF rules are genuinely exercised."""
    import socket, ipaddress
    real = socket.getaddrinfo
    def fake(host, *a, **k):
        try: ipaddress.ip_address(host.strip("[]")); return real(host, *a, **k)
        except ValueError: return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
    monkeypatch.setattr(appmod.uv.socket, "getaddrinfo", fake)

def test_api_validates_both_urls_with_ssrf_rules(client, public_dns):
    r = client.post("/api/compare", json={"url_a": "https://example.com", "url_b": "http://169.254.169.254/"}); assert r.status_code == 400 and "Second website" in r.get_json()["error"] and "SSRF" in r.get_json()["error"]
    r = client.post("/api/compare", json={"url_a": "http://127.0.0.1/", "url_b": "https://example.com"}); assert r.status_code == 400 and "First website" in r.get_json()["error"]
    r = client.post("/api/compare", json={"url_a": "", "url_b": "x.com"}); assert r.status_code == 400 and "First website address is empty" in r.get_json()["error"]
    assert client.post("/api/compare", data="notjson").status_code == 400
    r = client.post("/api/compare", json={"url_a": "https://100.64.0.1/", "url_b": "https://example.com"}); assert r.status_code == 400 and "First website" in r.get_json()["error"]  # carrier-grade NAT range is also refused

def test_api_launches_two_normal_scans(monkeypatch, client):
    launched = []; monkeypatch.setattr(appmod.uv, "is_safe", lambda u, d=False: (True, "")); monkeypatch.setattr(appmod, "launch", lambda u, demo: launched.append((u, demo)) or len(launched))
    r = client.post("/api/compare", json={"url_a": "one.test", "url_b": "https://two.test"}); assert r.get_json() == {"a": 1, "b": 2} and launched == [("https://one.test", False), ("https://two.test", False)]

def test_compare_end_to_end_through_api_threads_and_polling(monkeypatch, no_browser, client):
    """The exact flow the page's JavaScript uses: POST /api/compare -> two background scans -> poll status -> result page.
    Only the network is faked (two hostile/benign HTML pages); scanning, scoring, storage and comparison are the real code."""
    import time
    from helpers import FakeResp
    from scanner import website_scanner as ws
    pages = {"https://clean.test": "<h1>hi</h1>", "https://shady.test/": '<script>eval("1")</script><iframe src="https://t.other.test/" width=0 height=0></iframe><a href="/x.exe">x</a>'}
    monkeypatch.setattr(ws.requests, "get", lambda u, **k: FakeResp(pages[u])); monkeypatch.setattr(ws.uv, "is_safe", lambda u, d=False: (True, "")); monkeypatch.setattr(appmod.uv, "is_safe", lambda u, d=False: (True, ""))
    monkeypatch.setattr(ws.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError())); monkeypatch.setattr(ws.reputation, "check", lambda *a, **k: [])
    r = client.post("/api/compare", json={"url_a": "clean.test", "url_b": "https://shady.test/"}); assert r.status_code == 200; a, b = r.get_json()["a"], r.get_json()["b"]
    for _ in range(100):
        sa, sb = (client.get(f"/api/scan/{i}/status").get_json() for i in (a, b))
        if sa["done"] and sb["done"]: break
        time.sleep(0.1)
    assert sa["done"] and sb["done"]
    c = client.get(f"/api/compare/{a}/{b}").get_json(); assert c["both_completed"] and c["a"]["score"] == 0 and c["a"]["classification"] == "Safe" and c["b"]["score"] == 45 and c["b"]["classification"] == "Suspicious"
    assert {f["title"] for f in c["findings"]["only_b"]} == {"Hidden third-party iframe", "Obfuscation-style JavaScript pattern", "Direct download link"} and c["domains"]["only_b"] == ["t.other.test"]
    assert "B scored 45 point(s) higher" in client.get(f"/compare/{a}/{b}").get_data(as_text=True)
