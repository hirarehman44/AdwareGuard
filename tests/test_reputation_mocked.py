"""Member 1: VirusTotal / Google Safe Browsing handling. These use MOCKED HTTP responses (no network, no real keys), so they verify
request/response handling and error paths, NOT that a real API key is accepted by the real services."""
import json, pytest, requests
from helpers import fake_scan, no_browser, clean_keys, titles, scan
from database import db
from scanner import reputation as rep

KEY = "SECRET-KEY-abc123"
class R:
    def __init__(self, status=200, body=None, raw=None): self.status_code, self._b, self._raw = status, body, raw
    def json(self):
        if self._raw is not None: raise ValueError("not json")
        return self._b

def patch(monkeypatch, vt=None, gsb=None):
    seen = {}
    def get(url, **kw):
        seen["get"] = (url, kw)
        if isinstance(vt, Exception): raise vt
        return vt
    def post(url, **kw):
        seen["post"] = (url, kw)
        if isinstance(gsb, Exception): raise gsb
        return gsb
    monkeypatch.setattr(rep.requests, "get", get); monkeypatch.setattr(rep.requests, "post", post); return seen

def vt_ok(**s): return R(200, {"data": {"attributes": {"last_analysis_stats": dict(malicious=0, suspicious=0, harmless=70, **s)}}})

# ---- VirusTotal
def test_vt_no_key_is_unavailable_not_clean(clean_keys): r = rep.vt_check("a.com"); assert r["status"] == "unavailable" and "No API key" in r["detail"]
def test_vt_clean_malicious_suspicious(monkeypatch, clean_keys):
    patch(monkeypatch, vt=vt_ok()); assert rep.vt_check("a.com", KEY)["status"] == "clean"
    patch(monkeypatch, vt=R(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "suspicious": 0}}}})); assert rep.vt_check("a.com", KEY)["status"] == "malicious"
    patch(monkeypatch, vt=R(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 2}}}})); assert rep.vt_check("a.com", KEY)["status"] == "suspicious"
@pytest.mark.parametrize("code,word", [(401, "invalid"), (403, "refused"), (429, "rate limit"), (500, "service error"), (503, "service error")])
def test_vt_http_errors_are_unavailable(monkeypatch, clean_keys, code, word):
    patch(monkeypatch, vt=R(code, {})); r = rep.vt_check("a.com", KEY); assert r["status"] == "unavailable" and word in r["detail"].lower() and str(code) in r["detail"]
def test_vt_404_is_not_clean(monkeypatch, clean_keys):
    patch(monkeypatch, vt=R(404, {})); r = rep.vt_check("new.com", KEY)
    assert r["status"] == "unavailable" and "not a clean result" in r["detail"]
@pytest.mark.parametrize("exc,word", [(requests.Timeout("t"), "timed out"), (requests.ConnectionError("down"), "connect")])
def test_vt_network_failures(monkeypatch, clean_keys, exc, word): patch(monkeypatch, vt=exc); r = rep.vt_check("a.com", KEY); assert r["status"] == "unavailable" and word in r["detail"].lower()
@pytest.mark.parametrize("resp", [R(200, raw="<html>"), R(200, {}), R(200, {"data": None}), R(200, {"data": {"attributes": {}}}), R(200, [1, 2])])
def test_vt_malformed_reply_does_not_crash(monkeypatch, clean_keys, resp): patch(monkeypatch, vt=resp); r = rep.vt_check("a.com", KEY); assert r["status"] == "unavailable" and "unexpected format" in r["detail"]
def test_vt_sends_key_in_header_only(monkeypatch, clean_keys):
    seen = patch(monkeypatch, vt=vt_ok()); rep.vt_check("a.com", KEY); url, kw = seen["get"]; assert kw["headers"]["x-apikey"] == KEY and KEY not in url

# ---- Google Safe Browsing
def test_gsb_no_key(clean_keys): assert rep.gsb_check("http://a.com")["status"] == "unavailable"
def test_gsb_clean_vs_match(monkeypatch, clean_keys):
    patch(monkeypatch, gsb=R(200, {})); r = rep.gsb_check("http://a.com", KEY); assert r["status"] == "clean" and r["detail"] == "No match"
    patch(monkeypatch, gsb=R(200, {"matches": [{"threatType": "MALWARE"}, {"threatType": "SOCIAL_ENGINEERING"}]})); r = rep.gsb_check("http://a.com", KEY)
    assert r["status"] == "malicious" and "MALWARE" in r["detail"]
def test_gsb_invalid_key_reported_without_leaking_key(monkeypatch, clean_keys):
    patch(monkeypatch, gsb=R(400, {"error": {"message": f"API key not valid ({KEY}). Please pass a valid API key."}})); r = rep.gsb_check("http://a.com", KEY)
    assert r["status"] == "unavailable" and "400" in r["detail"] and KEY not in r["detail"]
@pytest.mark.parametrize("code", [403, 429, 500, 503])
def test_gsb_http_errors(monkeypatch, clean_keys, code): patch(monkeypatch, gsb=R(code, {})); r = rep.gsb_check("http://a.com", KEY); assert r["status"] == "unavailable" and str(code) in r["detail"]
def test_gsb_exception_text_never_contains_key(monkeypatch, clean_keys):
    patch(monkeypatch, gsb=requests.RequestException(f"HTTPSConnectionPool: url=/v4/threatMatches:find?key={KEY} failed")); r = rep.gsb_check("http://a.com", KEY)
    assert r["status"] == "unavailable" and KEY not in json.dumps(r)
@pytest.mark.parametrize("exc", [requests.Timeout("t"), requests.ConnectionError("c")])
def test_gsb_network_failures(monkeypatch, clean_keys, exc): patch(monkeypatch, gsb=exc); assert rep.gsb_check("http://a.com", KEY)["status"] == "unavailable"
def test_gsb_malformed(monkeypatch, clean_keys): patch(monkeypatch, gsb=R(200, raw="x")); assert rep.gsb_check("http://a.com", KEY)["status"] == "unavailable"

# ---- configuration: Settings (database) and environment variables
def test_key_from_environment_variable(monkeypatch, clean_keys):
    monkeypatch.setenv("VT_API_KEY", "env-key"); seen = patch(monkeypatch, vt=vt_ok()); rep.check("a.com", "http://a.com"); assert seen["get"][1]["headers"]["x-apikey"] == "env-key" and db.setting_source("vt_api_key") == "environment"
def test_key_from_settings_overrides_environment(monkeypatch, clean_keys):
    monkeypatch.setenv("VT_API_KEY", "env-key"); db.set_setting("vt_api_key", "db-key"); seen = patch(monkeypatch, vt=vt_ok()); rep.vt_check("a.com")
    assert seen["get"][1]["headers"]["x-apikey"] == "db-key" and db.setting_source("vt_api_key") == "settings"
def test_demo_mode_never_calls_services(monkeypatch, clean_keys):
    db.set_setting("vt_api_key", KEY); db.set_setting("gsb_api_key", KEY); seen = patch(monkeypatch, vt=vt_ok(), gsb=R(200, {}))
    out = rep.check("a.com", "http://a.com", demo=True); assert not seen and all(r["status"] == "unavailable" and "demo" in r["detail"] for r in out)
def test_settings_page_and_test_endpoint_never_expose_key(monkeypatch, clean_keys, client):
    db.set_setting("vt_api_key", KEY); html = client.get("/settings").get_data(as_text=True); assert KEY not in html and "saved in Settings" in html
    patch(monkeypatch, vt=R(401, {})); r = client.post("/api/settings/test/vt"); j = r.get_json(); assert r.status_code == 200 and j["ok"] is False and KEY not in r.get_data(as_text=True)
    patch(monkeypatch, vt=vt_ok()); assert client.post("/api/settings/test/vt").get_json()["status"] == "clean"
    assert client.post("/api/settings/test/nope").status_code == 404
def test_remove_saved_key_from_settings(clean_keys, client):
    db.set_setting("gsb_api_key", KEY); client.post("/settings", data={"timeout": "10", "clear_gsb": "on"}); assert db.setting_source("gsb_api_key") == ""

# ---- integration: a bad API reply must never break or fake a scan
@pytest.mark.parametrize("vt_reply", [R(200, raw="garbage"), R(500, {}), requests.Timeout("t")])
def test_scan_completes_when_reputation_api_misbehaves(monkeypatch, clean_keys, no_browser, vt_reply):
    """Real reputation.check + real scanner; only HTTP is mocked: the page fetch works, VirusTotal misbehaves, Safe Browsing says clean."""
    import scanner.website_scanner as ws
    from helpers import FakeResp
    db.set_setting("vt_api_key", KEY); db.set_setting("gsb_api_key", KEY)
    def get(url, **kw):
        if "virustotal" not in url: return FakeResp("<html></html>")
        if isinstance(vt_reply, Exception): raise vt_reply
        return vt_reply
    monkeypatch.setattr(ws.requests, "get", get)                       # same module object as reputation.requests
    monkeypatch.setattr(ws.requests, "post", lambda u, **k: R(200, {}))
    monkeypatch.setattr(ws.uv, "is_safe", lambda u, d=False: (True, ""))
    monkeypatch.setattr(ws.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    sid = db.run("INSERT INTO scans(url,started,status,mode) VALUES(?,?,?,?)", ("https://site.test/", ws.now(), "Running", "live")); ws.start(sid, "https://site.test/", False)
    assert scan(sid)["status"] == "Completed"
    vt = db.q("SELECT * FROM domain_reputation WHERE scan_id=? AND source='VirusTotal'", (sid,), True)
    gsb = db.q("SELECT * FROM domain_reputation WHERE scan_id=? AND source='Google Safe Browsing'", (sid,), True)
    assert vt["status"] == "unavailable" and gsb["status"] == "clean" and not any("threat" in t.lower() for t in titles(sid))
