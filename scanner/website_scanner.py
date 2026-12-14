import re, json, ssl, socket, datetime, requests
from urllib.parse import urlparse, urljoin
from bs4 import BeautifulSoup
from database import db
from . import url_validator as uv, risk_engine, reputation, browser_inspector
STAGES = ["URL validation", "HTTP response inspection", "HTTPS & certificate inspection", "Domain reputation lookup", "HTML analysis", "JavaScript reference analysis",
          "Redirect analysis", "Third-party domain discovery", "Browser-based network inspection", "Adware behaviour analysis", "Risk assessment", "Final report generation"]
JOBS = {}
# Small local sample list of ad/popup networks. A match is an INDICATOR, not proof of malicious activity.
AD_DOMAINS = ["popads.net", "propellerads.com", "adsterra.com", "exoclick.com", "popcash.net", "onclickads.net", "clickadu.com", "doubleclick.net"]
POPUP_RE = re.compile(r"window\.open\s*\(|pop(?:under|up)\s*[:=(]", re.I)
OBFUSC_RE = re.compile(r"eval\s*\(|atob\s*\(|unescape\s*\(|String\.fromCharCode|new\s+Function\s*\(|(?:\\x[0-9a-f]{2}){8,}|\b_0x[0-9a-f]{4,}\b", re.I)
REDIR_JS_RE = re.compile(r"(?:window\.|document\.|top\.|self\.|parent\.)?location(?:\.href)?\s*=(?!=)|location\.(?:replace|assign)\s*\(", re.I)
IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DL_RE = re.compile(r"\.(exe|apk|msi|scr|bat|dmg|jar)(\?|$)", re.I)
MAXB = 2_000_000
class Cancelled(Exception): pass
def now(): return datetime.datetime.now().isoformat(timespec="seconds")
def base(h): return ".".join(h.split(".")[-2:]) if h else ""
def F(title, sev, kind, desc, ev, src, why, act, pts, group=None): return dict(title=title, severity=sev, kind=kind, description=desc, evidence=ev, source=src, reason=why, action=act, points=pts, group=group)
HIDE_STYLE_RE = re.compile(r"display:none|visibility:hidden|opacity:0(?![.\d])|(?<![-\w])(?:width|height):0(?:px)?(?![.\d%a-z])|(?:left|top):-\d{3,}", re.I)
def hidden_iframe(f):
    """True when an iframe is invisible by size, style or attribute (static markup only)."""
    st = (f.get("style") or "").replace(" ", "").lower(); tiny = lambda v: str(v if v is not None else "x").strip().lower().replace("px", "") in ("0", "1")
    return tiny(f.get("width")) or tiny(f.get("height")) or f.has_attr("hidden") or bool(HIDE_STYLE_RE.search(st))

def start(sid, url, demo):
    JOBS[sid] = {"stage": 0, "cancel": False, "msg": "Starting", "done": False}
    try: _scan(sid, url, demo)
    except Cancelled: db.run("UPDATE scans SET status='Cancelled' WHERE id=?", (sid,))
    except Exception as e: db.run("UPDATE scans SET status='Failed',summary=? WHERE id=?", (f"Scan failed: {str(e)[:150]}", sid))
    JOBS[sid]["done"] = True

def _scan(sid, url, demo):
    J = JOBS[sid]; findings, events, reqs, done, hops = [], [], [], [], []
    def ev(label, e=""): events.append((sid, now(), label, e, "static"))
    def step(i, msg=""):
        if J["cancel"]: raise Cancelled()
        J["stage"], J["msg"] = i, STAGES[i] + (": " + msg if msg else "")
    step(0); ok, why = uv.is_safe(url, demo)
    if not ok: db.run("UPDATE scans SET status='Blocked',summary=? WHERE id=?", (why, sid)); return
    done.append(0); host = urlparse(url).hostname; site = base(host)
    step(1); chain, cur, resp = [], url, None
    for _ in range(8):  # manual redirect following; every hop re-validated
        ok, why = uv.is_safe(cur, demo)
        if ok and demo and urlparse(cur).hostname != host: ok, why = False, "Demo mode never contacts external hosts."
        if not ok and hops and hops[-1]["to"] == cur: hops[-1].update(blocked=1, note=why)
        if not ok: findings.append(F("Redirect to blocked destination", "High", "suspicious", why, cur, cur, "Redirect target failed SSRF validation and was not followed.", "Do not visit.", 20)); break
        resp = requests.get(cur, timeout=int(db.setting("timeout", "10")), allow_redirects=False, stream=True, headers={"User-Agent": "AdwareGuard/1.0 (defensive scanner)"})
        chain.append((cur, resp.status_code))
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
            nxt = urljoin(cur, resp.headers["Location"]); ev("Redirect observed", f"{resp.status_code} {cur} -> {nxt}"); hops.append(dict(source="static", kind="http", ts=now(), status=resp.status_code, to=nxt, frm=cur, blocked=0, note="")); cur = nxt
        else: break
    else: hops.append(dict(source="static", kind="truncated", ts=now(), status=None, frm=cur, to="", blocked=0, note="Stopped following redirects after 8 hops."))
    if resp is not None and not (hops and hops[-1]["kind"] == "truncated"): hops.append(dict(source="static", kind="final", ts=now(), status=resp.status_code, frm=cur, to="", blocked=0, note=""))
    ev("Website loaded", f"{cur} (HTTP {resp.status_code if resp is not None else 'n/a'})"); done.append(1)
    html = b""
    if resp is not None and resp.status_code < 300:
        for chunk in resp.iter_content(65536):
            html += chunk
            if len(html) > MAXB: break
    html = html.decode((resp.encoding if resp is not None else None) or "utf-8", "ignore")
    step(2); pu = urlparse(cur)
    if pu.scheme != "https" and not demo: findings.append(F("Site not served over HTTPS", "Medium", "suspicious", "Traffic is unencrypted.", cur, host, "Final URL scheme is http.", "Avoid entering data.", 15))
    elif not demo:
        try:
            with socket.create_connection((pu.hostname, 443), 8) as s, ssl.create_default_context().wrap_socket(s, server_hostname=pu.hostname): pass
        except ssl.SSLError as e: findings.append(F("Certificate validation failed", "High", "suspicious", "TLS certificate could not be verified.", str(e)[:120], host, "SSL handshake error.", "Do not trust the site.", 20))
        except OSError: pass
    done.append(2); step(3); reps = reputation.check(site, cur, demo); done.append(3); step(4); step(4); soup = BeautifulSoup(html, "html.parser"); done.append(4); step(5)
    scripts = soup.find_all("script"); inline = "\n".join(s.get_text() for s in scripts if not s.get("src"))
    for s in scripts:
        if s.get("src"): ev("External script requested", urljoin(cur, s["src"]))
    m = POPUP_RE.search(inline) or POPUP_RE.search(" ".join(str(t.get("onclick")) for t in soup.find_all(onclick=True)) + " " + " ".join(a["href"] for a in soup.find_all("a", href=True) if a["href"].lower().startswith("javascript:")))
    if m:
        findings.append(F("Popup-related script pattern", "Medium", "suspicious", "Code that can open new windows was found (static analysis; nothing was executed).", m.group(0), "inline script/onclick/javascript: link", "window.open/popunder patterns are common in adware but also in legitimate sites; this is not confirmed malicious behaviour.", "Use a popup blocker.", 15)); ev("Popup-related behaviour detected", "Static pattern: " + m.group(0))
    o = sorted({x.group(0)[:40] for x in OBFUSC_RE.finditer(inline)})[:5]
    if o: findings.append(F("Obfuscation-style JavaScript pattern", "Low", "suspicious", "eval/atob/fromCharCode/escaped-string style code in an inline script (" + str(len(o)) + " distinct indicator(s)).", ", ".join(o), "inline script", "Can hide behaviour; also used by minifiers.", "Review script source.", 10))
    mr = soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)})
    if mr and re.search(r"url\s*=", mr.get("content", ""), re.I):
        tgt = urljoin(cur, re.split(r"url\s*=", mr["content"], maxsplit=1, flags=re.I)[1].strip(" '\""))
        xd = base(urlparse(tgt).hostname) != site
        findings.append(F("Meta refresh redirect", "Medium" if xd else "Low", "suspicious", "The HTML asks the browser to navigate to another address (static analysis; nothing was executed).", f"<meta http-equiv=refresh> -> {tgt}", "meta tag", "Meta refresh is used for redirects; legitimate sites use it too, but a different domain is a stronger indicator." if xd else "Same-domain meta refresh is common and weak evidence.", "Verify the destination.", 10 if xd else 5, "client_redirect")); ev("Redirect-related pattern detected", f"Static pattern: meta refresh to {tgt}")
    rj = REDIR_JS_RE.search(inline)
    if rj: findings.append(F("Redirect-related script pattern", "Low", "suspicious", "An inline script assigns location or calls location.replace/assign (static analysis; not executed).", rj.group(0), "inline script", "Common in adware redirects but also in ordinary navigation code; this is a pattern, not observed behaviour.", "Check where the script sends the visitor.", 5, "client_redirect")); ev("Redirect-related pattern detected", "Static pattern: " + rj.group(0))
    dls = [a["href"] for a in soup.find_all("a", href=True) if DL_RE.search(a["href"])]
    if dls: findings.append(F("Direct download link", "Medium", "suspicious", f"{len(dls)} link(s) point to an executable/archive file (not fetched).", ", ".join(dls[:3]), urljoin(cur, dls[0]), "Unexpected download links are a common adware vector.", "Do not download.", 15))
    for f in soup.find_all("iframe"):
        src = urljoin(cur, f.get("src", "")) if f.get("src") else ""; hidden = hidden_iframe(f)
        if hidden and src.startswith("http") and base(urlparse(src).hostname) != site:
            findings.append(F("Hidden third-party iframe", "High", "suspicious", "Invisible iframe loads external content.", f"iframe src={src} (hidden)", src, "Hidden and cross-origin.", "Treat with caution.", 20)); ev("Suspicious resource identified", src)
    ipres = sorted({urljoin(cur, t[a]) for t, a in [(x, "src") for x in scripts + soup.find_all("iframe")] if t.get(a) and IP_HOST_RE.match(urlparse(urljoin(cur, t[a])).hostname or "") and base(urlparse(urljoin(cur, t[a])).hostname) != site})
    if ipres and not demo: findings.append(F("Resource loaded from a raw IP address", "Low", "suspicious", "A script or frame is loaded from an IP address instead of a domain name.", ", ".join(ipres[:3]), ipres[0], "Legitimate services almost always use domain names; raw IPs are used to avoid reputation checks.", "Review the resource.", 10)); ev("Suspicious resource identified", ipres[0])
    mixed = sorted({urljoin(cur, x["src"]) for x in scripts if x.get("src") and urljoin(cur, x["src"]).startswith("http://") and base(urlparse(urljoin(cur, x["src"])).hostname) != site})
    if mixed and pu.scheme == "https": findings.append(F("Insecure external script on HTTPS page", "Low", "suspicious", "An external script is requested over unencrypted HTTP from another domain.", ", ".join(mixed[:3]), mixed[0], "Mixed content can be tampered with in transit.", "Avoid the site if unexpected.", 5))
    done.append(5); step(6); hosts = {base(urlparse(u).hostname) for u, _ in chain}
    if len(chain) > 3: findings.append(F("Excessive redirect chain", "Medium", "suspicious", f"{len(chain)} hops before the final page.", " -> ".join(u for u, _ in chain), host, "More than 3 hops is unusual.", "Inspect redirect targets.", 15))
    if len(hosts) > 1: findings.append(F("Cross-domain redirect", "Medium", "suspicious", "Redirected to a different registrable domain.", ", ".join(sorted(hosts)), host, "Final domain differs from the requested one.", "Verify the destination.", 10))
    done.append(6);
    step(7); seen = {}
    for tag, attr, rt in [("script", "src", "script"), ("iframe", "src", "iframe"), ("img", "src", "image"), ("link", "href", "stylesheet/link"), ("source", "src", "media"), ("embed", "src", "embed")]:
        for t in soup.find_all(tag, **{attr: True}):
            u = urljoin(cur, t[attr]); h = urlparse(u).hostname
            if h and u.startswith("http"):
                tp = int(base(h) != site); reqs.append((sid, h, u, rt, tp, "html", now(), "GET", None, 0, ""))
                if tp: seen.setdefault(h, []).append(rt)
    for h, t in seen.items(): ev("Third-party domain contacted", f"{h}: {len(t)} reference(s) in HTML (not fetched)")
    done.append(7); bi = None
    if db.setting("browser_enabled", "1") == "1":
        step(8, "launching Chromium via Playwright")
        static_scripts = {urljoin(cur, x["src"]) for x in scripts if x.get("src")}
        bi = browser_inspector.inspect(url, site, demo, int(db.setting("browser_timeout", "20")), int(db.setting("max_duration", "60")), 2.5 if demo else 4, lambda: J["cancel"], static_scripts)
        if bi["cancelled"]: raise Cancelled()
        for r in bi["events"]: events.append((sid, r[0], r[1], r[2], "browser"))
        for r in bi["requests"]: reqs.append((sid, r["domain"], r["url"], r["rtype"], r["third_party"], "browser", r["ts"], r["method"], r["status"], r["blocked"], r["note"]))
        if bi["ok"]:
            done.append(8)
            for r_ in bi["redirects"]: hops.append(dict(source="browser", kind="http", ts=r_["ts"], status=r_["status"], frm=r_["src"], to=r_["to"], blocked=0, note=""))
            for i_, n_ in enumerate(bi["navs"]):
                if n_.get("client_side"): hops.append(dict(source="browser", kind="client-side", ts=n_["ts"], status=None, frm=bi["navs"][i_ - 1]["url"], to=n_["url"], blocked=0, note="Navigation by page script or meta refresh; initiating script not determined."))
            for r_ in bi["requests"]:
                if r_["blocked"] and r_["rtype"] == "document": hops.append(dict(source="browser", kind="blocked", ts=r_["ts"], status=r_["status"], frm="", to=r_["url"], blocked=1, note=r_["note"]))
    else: step(8, "browser inspection disabled in Settings")
    step(9)
    for d, t in seen.items():
        if any(d == a or d.endswith("." + a) for a in AD_DOMAINS):
            findings.append(F(f"Known advertising network: {d}", "Low", "indicator", "Domain is on the local ad/popup-network sample list.", f"{d} via {', '.join(set(t))}", d, "List match is an indicator only, not confirmed malicious activity.", "Use an ad blocker if unwanted.", 10)); ev("Reputation match found", d + " (local list)")
    if len(seen) > 10: findings.append(F("Many third-party domains", "Low", "indicator", f"{len(seen)} external domains referenced.", ", ".join(list(seen)[:8]), site, "Raises tracking exposure.", "Review them.", 5))
    for r in reps:
        if r["status"] == "malicious": findings.append(F(f"{r['source']} reports a threat", "High", "confirmed", "External reputation service flagged this target.", r["detail"], r["source"], "Reported by third-party intelligence; such checks have limitations.", "Avoid the site.", 40))
    if bi and bi["ok"]:
        for h in bi["hook_calls"]:
            findings.append(F("Popup opened by page script (observed in browser)", "Medium", "observed", "The page called window.open() while loaded in a real browser.", f"window.open('{h['url'][:100]}') at {h['ts']} from {h['script']}", h["script"], "Observed at runtime; the script attribution comes from the JavaScript stack trace. Popups are also used legitimately, so this is not proof of adware.", "Use a popup blocker.", 20)); break
        if bi["popups"] and not bi["hook_calls"]: findings.append(F("Popup window opened (observed in browser)", "Medium", "observed", "A new window opened while the page was loaded.", "; ".join(p["url"] for p in bi["popups"])[:200], "browser", "Observed via browser popup event; opener not attributed.", "Use a popup blocker.", 15))
        cs = [n for n in bi["navs"] if n.get("client_side")]
        if cs: findings.append(F("Client-side redirect (observed in browser)", "Medium", "observed", "The page navigated itself after loading, without an HTTP redirect.", " -> ".join(n["url"] for n in cs)[:200], "page script or meta refresh", "Observed in the main frame; the initiating script was not determined.", "Verify the destination.", 15, "client_redirect"))
        known = set(seen)
        for d in sorted({r["domain"] for r in bi["requests"] if r["third_party"]} - known):
            seen.setdefault(d, ["runtime"])
            if any(d == a or d.endswith("." + a) for a in AD_DOMAINS): findings.append(F(f"Known advertising network contacted at runtime: {d}", "Low", "indicator", "Loaded dynamically (not present in the static HTML).", d, d, "List match is an indicator only.", "Use an ad blocker if unwanted.", 10)); events.append((sid, now(), "Reputation match found", d + " (local list, runtime)", "browser"))
        if bi["dynamic_scripts"]: findings.append(F("Script injected at runtime", "Low", "observed", f"{len(bi['dynamic_scripts'])} script(s) were added to the page by JavaScript.", ", ".join(bi["dynamic_scripts"])[:200], "page script", "Present in the rendered DOM but not in the downloaded HTML. Common for tag managers and ad loaders.", "Review the scripts.", 10))
        if bi["downloads"]: findings.append(F("Download attempt blocked", "Medium", "observed", "The page triggered a download request; it was blocked and nothing was saved.", "; ".join(bi["downloads"])[:200], "browser", "Downloads are never executed or saved.", "Do not download.", 15))
        if bi["blocked"]: findings.append(F("Request to internal address blocked", "High", "suspicious", "The page tried to reach a private/internal address.", "; ".join(bi["blocked"])[:200], "browser", "SSRF protection blocked it.", "Do not trust the site.", 20))
    done.append(9); step(10); score, cls = risk_engine.assess(findings); done.append(10); step(11)
    cov = f"{len(done) + 1}/12 stages completed; " + ("browser inspection completed" if bi and bi["ok"] else "browser inspection unavailable: " + ((bi or {}).get("error") or "disabled in Settings"))
    c = db.conn()
    with c:
        c.executemany("INSERT INTO scan_findings(scan_id,title,severity,kind,description,evidence,source,reason,action,points,grp) VALUES(?,?,?,?,?,?,?,?,?,?,?)", [(sid, f["title"], f["severity"], f["kind"], f["description"], f["evidence"], f["source"], f["reason"], f["action"], f["points"], f.get("group")) for f in findings])
        hops.sort(key=lambda h: (h["source"], h["ts"] or ""))
        c.executemany("INSERT INTO redirect_hops(scan_id,seq,ts,source,kind,status,from_url,to_url,blocked,note) VALUES(?,?,?,?,?,?,?,?,?,?)", [(sid, i, h["ts"], h["source"], h["kind"], h["status"], h["frm"], h["to"], h["blocked"], h["note"]) for i, h in enumerate(hops)])
        c.executemany("INSERT INTO network_requests(scan_id,domain,url,rtype,third_party,origin,ts,method,status,blocked,note) VALUES(?,?,?,?,?,?,?,?,?,?,?)", reqs)
        c.executemany("INSERT INTO scan_events(scan_id,ts,label,evidence,source) VALUES(?,?,?,?,?)", events)
        c.executemany("INSERT INTO domain_reputation(scan_id,domain,source,status,detail,checked) VALUES(?,?,?,?,?,?)", [(sid, site, r["source"], r["status"], r["detail"], r["checked"]) for r in reps])
        if bi: c.execute("INSERT INTO browser_inspection VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (sid, "completed" if bi["ok"] else "unavailable", bi["error"], int(bi["js_executed"]), bi["final_url"], bi["title"], bi["text_sample"], len(bi["popups"]), len(bi["requests"]), sum(r["blocked"] for r in bi["requests"]), json.dumps(bi["console"]), bi["started"], bi["finished"]))
        c.execute("UPDATE scans SET status='Completed',score=?,classification=?,coverage=?,summary=? WHERE id=?", (score, cls, cov, "; ".join(f["title"] for f in findings[:3]) or "No indicators found", sid))
    c.close(); J["stage"] = 12
