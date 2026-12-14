"""Member 2: redirect chain visualisation, domain investigation, evidence export, timeline."""
import io, json, zipfile, hashlib, pytest
from conftest import run_demo, needs_browser
from helpers import fake_scan, no_browser, clean_keys, failed_scan, scan, titles
from database import db
from scanner import evidence

def lane(sid, k): return evidence.redirect_chain(sid)["lanes"][k]

# ---- redirect chain
def test_http_chain_recorded_in_order_with_status(server, no_browser):
    sid = run_demo(server, "redirect"); hops = lane(sid, "static")["hops"]
    assert [h["kind"] for h in hops] == ["http"] * 4 + ["final"] and [h["status"] for h in hops] == [302, 302, 302, 302, 200]
    assert [h["to_url"].rsplit("/", 1)[1] for h in hops[:4]] == ["r1", "r2", "r3", "r4"] and hops[0]["from_url"].endswith("/demo/redirect") and hops[4]["from_url"].endswith("/r4")
    assert [h["seq"] for h in hops] == sorted(h["seq"] for h in hops) and all(h["ts"] for h in hops)

@needs_browser
def test_browser_lane_and_client_side_navigation_are_distinct(server):
    sid = run_demo(server, "redirect"); b = lane(sid, "browser")["hops"]; assert len(b) >= 4 and all(h["kind"] == "http" and h["status"] == 302 for h in b)
    sid = run_demo(server, "jsredirect"); ch = evidence.redirect_chain(sid)
    assert ch["lanes"]["static"]["hops"][0]["kind"] == "final" and "No HTTP redirect" in ch["lanes"]["static"]["note"]  # the server sent no redirect...
    cs = [h for h in ch["lanes"]["browser"]["hops"] if h["kind"] == "client-side"]; assert len(cs) == 1 and cs[0]["to_url"].endswith("/demo/normal") and cs[0]["status"] is None  # ...the page did
    assert "initiating script not determined" in cs[0]["note"]

@needs_browser
def test_chain_page_renders_both_kinds(server, client):
    sid = run_demo(server, "jsredirect"); html = client.get(f"/scan/{sid}/redirects").get_data(as_text=True)
    assert "CLIENT-SIDE" in html and "FINAL · HTTP 200" in html and "DEMO MODE" in html
    html = client.get(f"/scan/{run_demo(server, 'redirect')}/redirects").get_data(as_text=True); assert html.count("HTTP 302") >= 8 and "START" in html

def test_blocked_destination_is_highlighted(fake_scan, client):
    blocked = lambda u, d=False: (False, "Blocked: private/internal address (SSRF protection).") if "internal.test" in u else (True, "")
    sid = fake_scan(pages={"https://site.test/": ("", 302, {"Location": "http://internal.test/admin"})}, is_safe=blocked); hops = lane(sid, "static")["hops"]
    assert hops[0]["blocked"] == 1 and hops[0]["to_url"] == "http://internal.test/admin" and "SSRF" in hops[0]["note"] and not [h for h in hops if h["kind"] == "final" and h["blocked"]]
    html = client.get(f"/scan/{sid}/redirects").get_data(as_text=True); assert "BLOCKED" in html and "internal.test/admin" in html

def test_endless_redirects_are_marked_incomplete_not_invented(fake_scan, client):
    pages = {f"https://site.test/{i}": ("", 302, {"Location": f"https://site.test/{i+1}"}) for i in range(20)}
    sid = fake_scan(pages=pages, url="https://site.test/0"); kinds = [h["kind"] for h in lane(sid, "static")["hops"]]
    assert kinds.count("http") == 8 and kinds[-1] == "truncated" and "final" not in kinds
    assert "INCOMPLETE" in client.get(f"/scan/{sid}/redirects").get_data(as_text=True)

def test_incomplete_or_unavailable_evidence_is_stated(client, no_browser, server):
    f = failed_scan(); ch = evidence.redirect_chain(f); assert not ch["lanes"]["static"]["available"] and "ended as Failed" in ch["lanes"]["static"]["note"] and not ch["lanes"]["browser"]["available"]
    html = client.get(f"/scan/{f}/redirects").get_data(as_text=True); assert "No redirect evidence" in html and "Browser inspection did not run" in html and "FINAL" not in html
    ok = run_demo(server, "normal"); assert "answered directly with HTTP 200" in lane(ok, "static")["note"]  # a scan with no redirects says so rather than showing nothing

def test_browser_inspection_unavailable_is_reported(server, monkeypatch):
    monkeypatch.setenv("CHROMIUM_PATH", "/nonexistent/chrome"); sid = run_demo(server, "popup")
    assert scan(sid)["status"] == "Completed" and "browser inspection unavailable" in scan(sid)["coverage"]
    b = lane(sid, "browser"); assert not b["available"] and "unavailable" in b["note"].lower() and b["hops"] == []

def test_legacy_scan_hops_reconstructed_from_events_and_flagged():
    sid = db.run("INSERT INTO scans(url,started,status,mode) VALUES('https://old.test/','2026-01-01T00:00:00','Completed','live')")
    for ts, ev, src in (("2026-01-01T00:00:01", "301 https://old.test/ -> https://new.test/", "static"), ("2026-01-01T00:00:02.100", "HTTP 301: https://old.test/ -> https://new.test/", "browser"), ("2026-01-01T00:00:03.200", "client-side navigation to https://x.test/ (script/meta refresh; initiating script not determined)", "browser")):
        db.run("INSERT INTO scan_events(scan_id,ts,label,evidence,source) VALUES(?,?,?,?,?)", (sid, ts, "Redirect observed", ev, src))
    ch = evidence.redirect_chain(sid); assert ch["reconstructed"] and ch["lanes"]["static"]["hops"][0]["status"] == 301 and ch["lanes"]["browser"]["hops"][1]["kind"] == "client-side"
    assert ch["lanes"]["browser"]["hops"][1]["from_url"] == ""  # unknown source is left blank, not guessed

def test_redirect_api(client, server, no_browser):
    j = client.get(f"/api/scan/{run_demo(server, 'redirect')}/redirects").get_json(); assert j["stats"]["static_http"] == 4 and j["lanes"]["static"]["hops"][0]["status"] == 302 and client.get("/api/scan/999999/redirects").status_code == 404

# ---- third-party domain investigation
def test_domain_investigation_uses_collected_data(server, no_browser):
    d = {x["domain"]: x for x in evidence.domain_investigation(run_demo(server, "ads"))}
    p = d["popads.net"]; assert p["tp"] == 1 and p["status"] == "known ad network (indicator)" and p["n"] == 1 and p["types"] == ["script"] and p["html_references"] == 1 and p["browser_requests"] == 0
    assert [f["title"] for f in p["related_findings"]] == ["Known advertising network: popads.net"] and "No per-domain reputation" in p["reputation_note"] and p["events"]
    assert "127.0.0.1" not in d  # ads.html references only external hosts, so no first-party request exists to list

def test_third_party_alone_is_never_labelled_malicious(fake_scan):
    sid = fake_scan('<script src="https://cdn.neutral.test/lib.js"></script><img src="https://img.neutral.test/a.png">'); d = {x["domain"]: x for x in evidence.domain_investigation(sid)}
    assert d["cdn.neutral.test"]["tp"] == 1 and d["cdn.neutral.test"]["status"] == "third-party" and "malicious" not in str(d).lower() and d["cdn.neutral.test"]["related_findings"] == []

def test_hidden_iframe_domain_is_linked_to_its_finding(server, no_browser):
    d = {x["domain"]: x for x in evidence.domain_investigation(run_demo(server, "iframe"))}; t = d["tracker.demo-example.org"]
    assert t["status"] == "suspicious" and t["findings"] == ["Hidden third-party iframe"] and t["types"] == ["iframe"]

def test_empty_domains_handled(server, no_browser, client):
    sid = run_demo(server, "iframe"); db.run("DELETE FROM network_requests WHERE scan_id=?", (sid,)); assert evidence.domain_investigation(sid) == []
    html = client.get(f"/scan/{sid}").get_data(as_text=True); assert "No third-party domains were observed" in html and client.get("/api/scan/999999/domains").status_code == 404

@needs_browser
def test_radar_and_domain_card_show_browser_requests(server, client):
    sid = run_demo(server, "ads"); html = client.get(f"/scan/{sid}").get_data(as_text=True)
    assert 'id="radar"' in html and "Third-party domain investigation" in html and "popads.net" in html and "blocked" in html
    d = {x["domain"]: x for x in evidence.domain_investigation(sid)}; p = d["popads.net"]; assert p["browser_requests"] >= 1 and p["blocked"] >= 1 and p["html_references"] == 1
    assert d["127.0.0.1"]["tp"] == 0 and d["127.0.0.1"]["status"] == "first-party" and d["127.0.0.1"]["browser_requests"] >= 1  # the page itself, observed by Chromium

# ---- timeline
@needs_browser
def test_timeline_is_chronological_and_labelled(server, client):
    sid = run_demo(server, "popup"); tl = evidence.timeline(sid); ts = [e["ts"] for e in tl]
    assert ts == sorted(ts) and {e["source"] for e in tl} == {"static", "browser"}
    assert {"popup", "load"} <= {e["category"] for e in tl} and all(e["meaning"] for e in tl)
    assert {"network", "blocked"} & {e["category"] for e in evidence.timeline(run_demo(server, "ads"))}  # third-party requests show up as network events
    st = next(e for e in tl if e["source"] == "static" and e["category"] == "popup"); assert "nothing was executed" in st["meaning"]
    html = client.get(f"/scan/{sid}").get_data(as_text=True); assert "Static (HTML analysis)" in html and "do not prove which script caused them" in html

# ---- evidence export
def test_evidence_json_contains_genuine_records(server, no_browser, client):
    sid = run_demo(server, "ads"); r = client.get(f"/scan/{sid}/evidence.json"); assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    j = json.loads(r.data); s = scan(sid)
    assert j["scan"]["id"] == sid and j["scan"]["url"] == s["url"] and j["scan"]["score"] == s["score"] == 45 and j["scan"]["classification"] == "Suspicious" and j["scan"]["started"] == s["started"]
    assert len(j["findings"]) == db.q("SELECT COUNT(*) n FROM scan_findings WHERE scan_id=?", (sid,), True)["n"] == 4 and len(j["network_requests"]) == db.q("SELECT COUNT(*) n FROM network_requests WHERE scan_id=?", (sid,), True)["n"]
    assert {d["domain"] for d in j["third_party_domains"]} == {"popads.net", "propellerads.com", "ad.doubleclick.net"} and len(j["timeline"]) == db.q("SELECT COUNT(*) n FROM scan_events WHERE scan_id=?", (sid,), True)["n"]
    assert j["score_breakdown"]["total"] == 45 and j["redirects"]["lanes"]["static"]["hops"][0]["kind"] == "final" and {r["source"] for r in j["reputation"]} == {"VirusTotal", "Google Safe Browsing"}
    m = " ".join(j["missing_evidence"]); assert "DEMO MODE" in m and "Browser inspection" in m and "Reputation check unavailable" in m  # gaps are stated, not hidden
    assert client.get("/scan/999999/evidence.json").status_code == 404 and client.get("/scan/999999/evidence.zip").status_code == 404

def test_failed_scan_export_lists_missing_evidence(client):
    f = failed_scan(); j = client.get(f"/scan/{f}/evidence.json").get_json(); assert j["scan"]["status"] == "Failed" and j["findings"] == [] and any("did not complete" in m and "connection refused" in m for m in j["missing_evidence"])

def test_api_keys_never_appear_in_exports_pages_or_pdf(client, clean_keys, no_browser, server):
    """Even if a key somehow ended up in a stored reputation message, no output may reveal it."""
    key = "SUPER-SECRET-KEY-777"; db.set_setting("vt_api_key", key); sid = run_demo(server, "normal")
    db.run("INSERT INTO domain_reputation(scan_id,domain,source,status,detail,checked) VALUES(?,?,?,?,?,?)", (sid, "x.com", "Google Safe Browsing", "unavailable", f"failed url=...?key={key}", "now"))
    assert key not in client.get(f"/scan/{sid}/evidence.json").get_data(as_text=True)
    z = zipfile.ZipFile(io.BytesIO(client.get(f"/scan/{sid}/evidence.zip").data)); assert all(key.encode() not in z.read(n) for n in z.namelist() if n != "report.pdf")
    page = client.get(f"/scan/{sid}").get_data(as_text=True); assert key not in page and "[key hidden]" in page
    assert key not in client.get(f"/api/scan/{sid}/domains").get_data(as_text=True) and key not in client.get(f"/api/scan/{sid}/redirects").get_data(as_text=True)
    import subprocess, tempfile, os, shutil
    if shutil.which("pdftotext"):
        f = os.path.join(tempfile.mkdtemp(), "r.pdf"); open(f, "wb").write(client.get(f"/report/{sid}.pdf").data)
        txt = subprocess.run(["pdftotext", f, "-"], capture_output=True, text=True).stdout; assert key not in txt and "[key hidden]" in txt

def test_evidence_zip_package(client, server, no_browser):
    sid = run_demo(server, "redirect"); r = client.get(f"/scan/{sid}/evidence.zip"); assert r.status_code == 200 and r.mimetype == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.data)); names = set(z.namelist()); assert {"evidence.json", "network_requests.csv", "timeline.csv", "redirect_hops.csv", "manifest.json", "README.txt", "report.pdf"} <= names
    man = json.loads(z.read("manifest.json")); assert {f["name"] for f in man["files"]} == names - {"manifest.json"}
    for f in man["files"]: assert hashlib.sha256(z.read(f["name"])).hexdigest() == f["sha256"] and f["bytes"] == len(z.read(f["name"]))
    assert z.read("report.pdf").startswith(b"%PDF") and "Missing or limited evidence" in z.read("README.txt").decode() and len(z.read("redirect_hops.csv").decode().strip().splitlines()) == 1 + 5  # header + 4 http + final
    assert json.loads(z.read("evidence.json"))["scan"]["id"] == sid

# ---- existing PDF report still works and gained the new sections
def test_pdf_report_still_downloads(client, server, no_browser):
    sid = run_demo(server, "ads"); r = client.get(f"/report/{sid}.pdf"); assert r.status_code == 200 and r.mimetype == "application/pdf" and r.data.startswith(b"%PDF") and client.get("/report/999999.pdf").status_code == 404
