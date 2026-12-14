"""Reputation lookups (VirusTotal domain report, Google Safe Browsing URL lookup).
Rules: never fabricate a result. 'clean' is only returned when the service answered and reported nothing;
anything else (no key, invalid key, timeout, rate limit, outage, malformed reply) is 'unavailable' with the reason.
API keys come from Settings (database) or the VT_API_KEY / GSB_API_KEY environment variables, and are
redacted from every message this module produces."""
import requests, datetime
from urllib.parse import quote
from database import db

VT_URL = "https://www.virustotal.com/api/v3/domains/"
GSB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

def _now(): return datetime.datetime.now().isoformat(timespec="seconds")
def _timeout():
    try: return max(2, min(60, int(db.setting("timeout", "10"))))
    except ValueError: return 10
def _redact(text, *keys):
    text = str(text)
    for k in keys:
        if k: text = text.replace(k, "[key hidden]")
    return text
def _row(source, status, detail): return dict(source=source, status=status, detail=detail, checked=_now())
def _exc(source, e, key):
    if isinstance(e, requests.Timeout): return _row(source, "unavailable", f"Request timed out after {_timeout()} s")
    if isinstance(e, requests.ConnectionError): return _row(source, "unavailable", "Could not connect to the service (network problem or service down)")
    return _row(source, "unavailable", _redact(type(e).__name__ + ": " + str(e), key)[:120])
def _http_reason(code):
    return {400: "request rejected", 401: "invalid or unauthorised API key", 403: "API key refused or API not enabled for this key", 404: "no record", 429: "rate limit or quota exceeded"}.get(code) or ("service error" if code >= 500 else "unexpected response")

def vt_check(domain, key=None):
    key = key if key is not None else db.setting("vt_api_key")
    if not key: return _row("VirusTotal", "unavailable", "No API key configured")
    try:
        r = requests.get(VT_URL + quote(domain, safe=""), headers={"x-apikey": key}, timeout=_timeout())
    except requests.RequestException as e: return _exc("VirusTotal", e, key)
    if r.status_code == 200:
        try: s = r.json()["data"]["attributes"]["last_analysis_stats"]; mal, sus = int(s.get("malicious", 0)), int(s.get("suspicious", 0))
        except (ValueError, KeyError, TypeError, AttributeError): return _row("VirusTotal", "unavailable", "VirusTotal replied with an unexpected format")
        return _row("VirusTotal", "malicious" if mal else "suspicious" if sus else "clean", str(s))
    if r.status_code == 404: return _row("VirusTotal", "unavailable", "VirusTotal has no record for this domain yet (HTTP 404); this is not a clean result")
    return _row("VirusTotal", "unavailable", f"HTTP {r.status_code}: {_http_reason(r.status_code)}")

def gsb_check(url, key=None):
    key = key if key is not None else db.setting("gsb_api_key")
    if not key: return _row("Google Safe Browsing", "unavailable", "No API key configured")
    body = {"client": {"clientId": "adwareguard", "clientVersion": "1.0"}, "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"], "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        r = requests.post(GSB_URL, params={"key": key}, json=body, timeout=_timeout())
    except requests.RequestException as e: return _exc("Google Safe Browsing", e, key)
    if r.status_code == 200:
        try: j = r.json(); matches = j.get("matches")
        except (ValueError, AttributeError): return _row("Google Safe Browsing", "unavailable", "Safe Browsing replied with an unexpected format")
        if matches: return _row("Google Safe Browsing", "malicious", "Match found: " + ", ".join(sorted({str(m.get("threatType", "?")) for m in matches if isinstance(m, dict)})))
        return _row("Google Safe Browsing", "clean", "No match")
    why = _http_reason(r.status_code)
    try: why += " - " + _redact(r.json()["error"]["message"], key)[:80]
    except Exception: pass
    return _row("Google Safe Browsing", "unavailable", f"HTTP {r.status_code}: {why}")

def check(domain, url, demo=False):
    """Returns one row per service. In demo mode nothing is sent anywhere."""
    if demo: return [_row(s, "unavailable", "Skipped: demo mode never contacts external services") for s in ("VirusTotal", "Google Safe Browsing")]
    return [vt_check(domain), gsb_check(url)]

def test_connection(which):
    """Used by Settings 'Test key': a real, harmless lookup that reports whether the configured key works."""
    return vt_check("example.com") if which == "vt" else gsb_check("https://example.com/")
