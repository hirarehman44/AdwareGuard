"""Member 1: static HTML/JS analysis, risk scoring. Network is faked (see helpers.fake_scan); detection code is the real scanner."""
import pytest
from helpers import fake_scan, no_browser, titles, finding, scan
from scanner import risk_engine

def page(body): return f"<!doctype html><title>t</title>{body}"

def test_clean_page_has_no_findings(fake_scan):
    sid = fake_scan(page("<h1>Hello</h1><p>Nothing here</p>")); assert scan(sid)["status"] == "Completed" and titles(sid) == [] and scan(sid)["classification"] == "Safe"

@pytest.mark.parametrize("tag", ['<iframe src="https://ads.other.test/x" width="0" height="0"></iframe>', '<iframe src="https://ads.other.test/x" style="visibility:hidden"></iframe>',
    '<iframe src="//ads.other.test/x" style="position:absolute;left:-9999px"></iframe>', '<iframe src="https://ads.other.test/x" hidden></iframe>', '<iframe src="https://ads.other.test/x" style="width:0px;height:0px"></iframe>'])
def test_hidden_third_party_iframe_variants(fake_scan, tag):
    sid = fake_scan(page(tag)); f = finding(sid, "Hidden third-party iframe")
    assert f and "ads.other.test" in f["evidence"] and f["points"] == 20

@pytest.mark.parametrize("tag", ['<iframe src="https://other.test/video" width="560" height="315"></iframe>', '<iframe src="https://site.test/inner" width="0" height="0"></iframe>', '<iframe src="https://x.other.test/" style="min-width:0;width:300px"></iframe>'])
def test_visible_or_same_site_iframes_are_not_flagged(fake_scan, tag):
    assert "Hidden third-party iframe" not in titles(fake_scan(page(tag)))

def test_popup_patterns(fake_scan):
    assert finding(fake_scan(page("<script>setTimeout(function(){window.open('/x')},500)</script>")), "Popup-related script pattern")
    assert finding(fake_scan(page('<a href="javascript:window.open(\'/x\')">go</a>')), "Popup-related script pattern")

def test_obfuscation_lists_distinct_indicators(fake_scan):
    sid = fake_scan(page("<script>var _0xabcd=1;eval(atob('YQ=='));new Function('return 1')();</script>")); f = finding(sid, "Obfuscation-style JavaScript pattern")
    assert f and all(x in f["evidence"].lower() for x in ("eval(", "atob(", "_0xabcd")) and f["points"] == 10

def test_redirect_script_pattern_and_meta_refresh(fake_scan):
    assert finding(fake_scan(page("<script>window.location.href='https://x.test/'</script>")), "Redirect-related script pattern")["points"] == 5
    sid = fake_scan(page('<meta http-equiv="refresh" content="0; url=https://elsewhere.test/landing">')); f = finding(sid, "Meta refresh redirect")
    assert f["severity"] == "Medium" and "elsewhere.test" in f["evidence"] and f["points"] == 10
    assert finding(fake_scan(page('<meta http-equiv="refresh" content="5; url=/home">')), "Meta refresh redirect")["points"] == 5
    assert "Redirect-related script pattern" not in titles(fake_scan(page("<script>if(a==b){c()}</script>")))  # == is a comparison, not an assignment

def test_download_links_collected(fake_scan):
    sid = fake_scan(page('<a href="/a.exe">a</a><a href="/b.apk">b</a><a href="/doc.pdf">pdf</a>')); f = finding(sid, "Direct download link")
    assert "a.exe" in f["evidence"] and "b.apk" in f["evidence"] and "doc.pdf" not in f["evidence"] and f["description"].startswith("2 link")

def test_suspicious_external_resources(fake_scan):
    sid = fake_scan(page('<script src="http://203.0.113.9/p.js"></script><script src="http://cdn.other.test/x.js"></script>'))
    assert finding(sid, "Resource loaded from a raw IP address") and finding(sid, "Insecure external script on HTTPS page")
    assert "Insecure external script on HTTPS page" not in titles(fake_scan(page('<script src="https://cdn.other.test/x.js"></script>')))

def test_known_ad_network_is_an_indicator_not_a_verdict(fake_scan):
    sid = fake_scan(page('<script src="https://popads.net/pop.js"></script>')); f = finding(sid, "Known advertising network: popads.net")
    assert f["kind"] == "indicator" and f["points"] == 10 and scan(sid)["classification"] == "Safe"

def test_redirect_chain_findings_and_blocked_hop(fake_scan):
    pages = {"https://site.test/": ("", 302, {"Location": "https://other.test/a"}), "https://other.test/a": (page("ok"), 200, {})}
    sid = fake_scan(pages=pages, url="https://site.test/"); assert "Cross-domain redirect" in titles(sid)
    blocked = lambda u, d=False: (False, "Blocked: private/internal address (SSRF protection).") if "internal.test" in u else (True, "")
    sid = fake_scan(pages={"https://site.test/": ("", 302, {"Location": "http://internal.test/admin"})}, is_safe=blocked)
    assert finding(sid, "Redirect to blocked destination") and scan(sid)["status"] == "Completed"

def test_reputation_threat_adds_confirmed_finding(fake_scan):
    rep = [dict(source="VirusTotal", status="malicious", detail="{'malicious': 5}", checked="now"), dict(source="Google Safe Browsing", status="unavailable", detail="HTTP 403", checked="now")]
    sid = fake_scan(page("hi"), reputation=rep); f = finding(sid, "VirusTotal reports a threat")
    assert f and f["kind"] == "confirmed" and f["points"] == 40 and "Google Safe Browsing reports a threat" not in titles(sid)  # unavailable is never a threat

# ---- risk assessment
def test_bands_and_cap():
    assert [risk_engine.classify(x) for x in (0, 29, 30, 69, 70, 100)] == ["Safe", "Safe", "Suspicious", "Suspicious", "High Risk", "High Risk"]
    assert risk_engine.assess([{"points": 60}, {"points": 60}]) == (100, "High Risk")

def test_same_behaviour_is_not_counted_twice():
    f = [dict(title="static", points=5, group="client_redirect"), dict(title="observed", points=15, group="client_redirect"), dict(title="other", points=10)]
    b = risk_engine.breakdown(f); assert b["total"] == 25 and [r["counted"] for r in b["rows"]] == [0, 15, 10] and "already counted" in b["rows"][0]["note"]

def test_static_and_observed_redirect_share_one_group(fake_scan):
    sid = fake_scan(page("<script>location.href='/next'</script>"))
    from database import db
    assert db.q("SELECT grp FROM scan_findings WHERE scan_id=? AND title LIKE 'Redirect-related%'", (sid,), True)["grp"] == "client_redirect"

def test_score_page_shows_breakdown(fake_scan, client):
    sid = fake_scan(page('<script>eval("1")</script><a href="/x.exe">x</a>')); html = client.get(f"/scan/{sid}").get_data(as_text=True)
    assert "How this score was calculated" in html and "Obfuscation-style JavaScript pattern" in html
