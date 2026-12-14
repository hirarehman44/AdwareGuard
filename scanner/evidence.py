"""Read-only evidence layer: turns the records already stored in the database into redirect chains,
third-party domain investigations, timelines and export packages. Nothing here scans or invents data;
every value is read from the database, and anything missing is reported as missing."""
import re, io, csv, json, zipfile, hashlib, datetime
from urllib.parse import urlparse
from database import db
from . import risk_engine

def _now(): return datetime.datetime.now().isoformat(timespec="seconds")
def base(h): return ".".join(h.split(".")[-2:]) if h else ""
def _rows(rs): return [dict(r) for r in rs]
def _mentions(text, domain):
    return bool(text and domain and re.search(r"(?<![\w.-])" + re.escape(domain) + r"(?![\w-])", str(text)))

def secrets():
    return [v for v in (db.setting("vt_api_key"), db.setting("gsb_api_key")) if v]
def scrub(obj):
    """Remove any configured API key value from every string in an export (defence in depth)."""
    ks = secrets()
    if not ks: return obj
    if isinstance(obj, str):
        for k in ks: obj = obj.replace(k, "[key hidden]")
        return obj
    if isinstance(obj, list): return [scrub(x) for x in obj]
    if isinstance(obj, dict): return {k: scrub(v) for k, v in obj.items()}
    return obj

# ---------------------------------------------------------------- redirect chain
_LEG_STATIC = re.compile(r"^(\d{3}) (\S+) -> (\S+)$"); _LEG_BROWSER = re.compile(r"^HTTP (\d{3}): (\S+) -> (\S+)$"); _LEG_CS = re.compile(r"^client-side navigation to (\S+)")
def _legacy_hops(sid):
    """Scans stored before redirect hops were recorded: rebuild what the event log still proves (flagged as reconstructed)."""
    out = []
    for e in db.q("SELECT * FROM scan_events WHERE scan_id=? AND label='Redirect observed' ORDER BY id", (sid,)):
        ev = e["evidence"] or ""; src = e["source"] or "static"
        m = _LEG_STATIC.match(ev) if src == "static" else _LEG_BROWSER.match(ev)
        if m: out.append(dict(source=src, kind="http", ts=e["ts"], status=int(m[1]), from_url=m[2], to_url=m[3], blocked=0, note=""))
        elif src == "browser" and _LEG_CS.match(ev): out.append(dict(source="browser", kind="client-side", ts=e["ts"], status=None, from_url="", to_url=_LEG_CS.match(ev)[1], blocked=0, note="Navigation by page script or meta refresh; initiating script not determined."))
    return out

def redirect_chain(sid):
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: return None
    hops = _rows(db.q("SELECT * FROM redirect_hops WHERE scan_id=? ORDER BY source, seq", (sid,)))
    reconstructed = False
    if not hops and s["status"] == "Completed":
        hops = _legacy_hops(sid); reconstructed = bool(hops)
    bi = db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True)
    lanes = {}
    for name, label in (("static", "HTTP fetch (requests)"), ("browser", "Browser (Chromium)")):
        hs = [h for h in hops if h["source"] == name]; note, avail = "", True
        if name == "static":
            if s["status"] != "Completed" and not hs: avail, note = False, f"No redirect evidence: the scan ended as {s['status']}" + (f" ({s['summary']})" if s["summary"] else "") + "."
            elif not [h for h in hs if h["kind"] in ("http", "blocked")]:
                fin = [h for h in hs if h["kind"] == "final"]
                note = "No HTTP redirect was observed; the address answered directly" + (f" with HTTP {fin[0]['status']}." if fin else ".")
        else:
            if not bi: avail, note = False, "Browser inspection did not run for this scan (disabled in Settings or scan ended early), so no browser-observed redirect evidence exists."
            elif bi["status"] != "completed": avail, note = False, "Browser inspection was unavailable: " + (bi["detail"] or "no detail recorded") + ". Browser-observed redirects and client-side navigation are unknown."
            elif not hs: note = "Chromium observed no HTTP redirects and no client-side navigation during the observation window."
        lanes[name] = dict(label=label, available=avail, note=note, hops=hs)
    return dict(scan_id=sid, initial_url=s["url"], mode=s["mode"], status=s["status"], reconstructed=reconstructed, lanes=lanes,
                stats=dict(static_http=len([h for h in lanes["static"]["hops"] if h["kind"] == "http"]), browser_http=len([h for h in lanes["browser"]["hops"] if h["kind"] == "http"]),
                           client_side=len([h for h in lanes["browser"]["hops"] if h["kind"] == "client-side"]), blocked=len([h for h in hops if h["blocked"]])))

# ---------------------------------------------------------------- third-party domain investigation
def domain_investigation(sid):
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: return []
    reqs = db.q("SELECT * FROM network_requests WHERE scan_id=? ORDER BY ts, id", (sid,))
    finds = db.q("SELECT * FROM scan_findings WHERE scan_id=?", (sid,)); evs = db.q("SELECT * FROM scan_events WHERE scan_id=? ORDER BY ts, id", (sid,))
    reps = db.q("SELECT * FROM domain_reputation WHERE scan_id=?", (sid,)); doms = {}
    for r in reqs:
        d = doms.setdefault(r["domain"], dict(domain=r["domain"], tp=0, urls=set(), types=set(), browser=0, html=0, blocked=0, requests=[]))
        d["tp"] = max(d["tp"], int(r["third_party"] or 0)); d["urls"].add(r["url"]); d["types"].add(r["rtype"]); d["blocked"] += int(r["blocked"] or 0)
        d["browser" if r["origin"] == "browser" else "html"] += 1
        d["requests"].append(dict(origin=r["origin"], ts=r["ts"], method=r["method"], type=r["rtype"], url=r["url"], status=r["status"], blocked=int(r["blocked"] or 0), note=r["note"] or ""))
    out = []
    for dn, d in doms.items():
        related, attributed = [], []
        for f in finds:
            by_src = _mentions(f["source"], dn)
            if by_src or _mentions(f["evidence"], dn):
                related.append(dict(title=f["title"], severity=f["severity"], kind=f["kind"], points=f["points"]))
            if by_src and d["tp"]: attributed.append(f)
        if not d["tp"]: status = "first-party"
        elif any(f["kind"] in ("suspicious", "observed", "confirmed") for f in attributed): status = "suspicious"
        elif attributed: status = "known ad network (indicator)"
        else: status = "third-party"
        rep = [dict(source=r["source"], status=r["status"], detail=r["detail"], checked=r["checked"]) for r in reps if r["domain"] == dn or r["domain"] == base(dn)]
        out.append(dict(domain=dn, tp=d["tp"], status=status, n=len(d["urls"]), browser_requests=d["browser"], html_references=d["html"], blocked=d["blocked"], types=sorted(d["types"]),
                        findings=sorted({f["title"] for f in related}), related_findings=related, reputation=rep,
                        reputation_note=("" if rep else "No per-domain reputation lookup was made: reputation services are only queried for the scanned site's registrable domain."),
                        events=[dict(ts=e["ts"], source=e["source"], label=e["label"], evidence=e["evidence"]) for e in evs if _mentions(e["evidence"], dn)][:8],
                        requests=d["requests"][:12]))
    out.sort(key=lambda x: (x["tp"] == 0, -x["n"], x["domain"]))
    return out

# ---------------------------------------------------------------- timeline
def _category(label):
    l = label.lower()
    for key, cat in (("redirect", "redirect"), ("popup", "popup"), ("dialog", "popup"), ("download", "download"), ("suspicious resource", "suspicious-resource"), ("reputation", "reputation"),
                     ("third-party", "network"), ("script requested", "network"), ("blocked", "blocked"), ("loaded", "load"), ("navigation", "load")):
        if key in l: return cat
    return "other"
_MEANING = {"static": "Detected in the downloaded HTML/scripts; nothing was executed.", "browser": "Observed while the page ran in Chromium."}
def timeline(sid):
    """Chronological (timestamp, then insertion order). Static timestamps have 1-second resolution, browser ones milliseconds."""
    rows = db.q("SELECT * FROM scan_events WHERE scan_id=? ORDER BY ts, id", (sid,))
    return [dict(ts=e["ts"], time=(e["ts"] or "")[11:], source=e["source"] or "static", category=_category(e["label"]), label=e["label"], evidence=e["evidence"], meaning=_MEANING.get(e["source"] or "static", "")) for e in rows]

# ---------------------------------------------------------------- evidence package
def build(sid):
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: return None
    finds = _rows(db.q("SELECT * FROM scan_findings WHERE scan_id=? ORDER BY points DESC, id", (sid,)))
    bi = db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True); bi = dict(bi) if bi else None
    if bi:
        try: bi["console"] = json.loads(bi["console"] or "[]")
        except ValueError: pass
    nets = _rows(db.q("SELECT ts,origin,method,rtype,domain,url,third_party,status,blocked,note FROM network_requests WHERE scan_id=? ORDER BY origin, ts, id", (sid,)))
    reps = _rows(db.q("SELECT domain,source,status,detail,checked FROM domain_reputation WHERE scan_id=?", (sid,)))
    chain = redirect_chain(sid); doms = domain_investigation(sid); tl = timeline(sid)
    bd = risk_engine.breakdown([dict(f, group=f.get("grp")) for f in finds]) if finds else dict(rows=[], raw=0, total=0, capped=False)
    missing = []
    if s["status"] != "Completed": missing.append(f"Scan did not complete (status: {s['status']}); only partial records exist." + (f" {s['summary']}" if s["summary"] else ""))
    if s["mode"] == "demo": missing.append("This is a DEMO MODE scan of a harmless local test page; external hosts were not contacted and reputation checks were skipped.")
    if s["status"] == "Completed":
        if not bi: missing.append("Browser inspection: no record (disabled in Settings or not run); browser-observed behaviour, redirects and requests are absent.")
        elif bi["status"] != "completed": missing.append("Browser inspection unavailable: " + (bi["detail"] or "no detail recorded"))
        for r in reps:
            if r["status"] == "unavailable": missing.append(f"Reputation check unavailable ({r['source']}): {r['detail']}")
        if not reps: missing.append("Reputation results: none stored for this scan.")
        if not [n for n in nets if n["origin"] == "browser"] and bi and bi["status"] == "completed": missing.append("No browser network requests were recorded.")
        if chain and chain["reconstructed"]: missing.append("Redirect hops were reconstructed from the event log (scan predates redirect recording); client-side hop sources and final-status rows may be absent.")
        for lane in chain["lanes"].values():
            if not lane["available"] and lane["note"] and not lane["note"].startswith("Browser inspection"): missing.append("Redirects: " + lane["note"])
    pkg = dict(schema_version=1, generated_at=_now(), generator="AdwareGuard evidence export",
               scan=dict(id=s["id"], url=s["url"], mode=s["mode"], status=s["status"], started=s["started"], score=s["score"], classification=s["classification"], coverage=s["coverage"], summary=s["summary"]),
               score_breakdown=bd, findings=[{k: v for k, v in f.items() if k != "scan_id"} for f in finds], browser_inspection=bi, redirects=chain, network_requests=nets,
               third_party_domains=[d for d in doms if d["tp"]], first_party_domains=[d["domain"] for d in doms if not d["tp"]], reputation=reps, timeline=tl, missing_evidence=missing,
               notes=["Findings are rule-based indicators, not proof of malicious activity.", "Every record above was read from the AdwareGuard database; nothing was added or inferred during export.", "Timeline order shows what was observed when, not what caused what."])
    return scrub(pkg)

def to_json(sid): 
    p = build(sid); return None if p is None else json.dumps(p, indent=2, ensure_ascii=False, default=str)

def _csv(rows, cols):
    b = io.StringIO(); w = csv.writer(b); w.writerow(cols)
    for r in rows: w.writerow(["" if r.get(c) is None else r.get(c) for c in cols])
    return b.getvalue()

def to_zip(sid, pdf_bytes=None):
    p = build(sid)
    if p is None: return None
    hops = [dict(h, lane=k) for k, l in (p["redirects"] or {"lanes": {}})["lanes"].items() for h in l["hops"]]
    files = {"evidence.json": json.dumps(p, indent=2, ensure_ascii=False, default=str).encode(),
             "network_requests.csv": _csv(p["network_requests"], ["ts", "origin", "method", "rtype", "domain", "url", "third_party", "status", "blocked", "note"]).encode(),
             "timeline.csv": _csv(p["timeline"], ["ts", "source", "category", "label", "evidence"]).encode(),
             "redirect_hops.csv": _csv(hops, ["lane", "seq", "ts", "kind", "status", "from_url", "to_url", "blocked", "note"]).encode()}
    if pdf_bytes: files["report.pdf"] = pdf_bytes
    readme = ["AdwareGuard evidence package", f"Scan #{sid}: {p['scan']['url']}  ({p['scan']['status']}, {p['scan']['mode'].upper()})", f"Generated: {p['generated_at']}", "",
              "Files: evidence.json (all stored records), network_requests.csv, timeline.csv, redirect_hops.csv" + (", report.pdf" if pdf_bytes else ""), "manifest.json lists SHA-256 hashes so later changes can be detected.", "", "Missing or limited evidence:"]
    readme += ["  - " + m for m in p["missing_evidence"]] or ["  (none recorded)"]
    files["README.txt"] = "\n".join(readme).encode()
    files["manifest.json"] = json.dumps(dict(scan_id=sid, generated_at=p["generated_at"], files=[dict(name=n, bytes=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in files.items()]), indent=2).encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in files.items(): z.writestr(n, b)
    return buf.getvalue()
