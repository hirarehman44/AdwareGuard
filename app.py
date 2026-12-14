import os, threading, datetime, io
from flask import Flask, render_template, request, jsonify, redirect, url_for, send_from_directory, send_file, abort
from database import db
from scanner import website_scanner as ws, url_validator as uv, evidence, compare as cmpmod, reputation, risk_engine
def _load_dotenv():
    """Optional: read KEY=VALUE lines from .env next to app.py (never overrides real environment variables)."""
    f = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.exists(f):
        for line in open(f, encoding="utf-8"):
            k, _, v = line.strip().partition("=")
            if k and not k.startswith("#") and v.strip() and k.strip() not in os.environ: os.environ[k.strip()] = v.strip().strip("'\"")
_load_dotenv()
def recover_interrupted():
    """Scans still marked Running at start-up lost their worker thread when the app stopped; mark them Failed instead of leaving them 'Running' forever."""
    db.run("UPDATE scans SET status='Failed',summary='Interrupted: the application was restarted while this scan was running.' WHERE status='Running'")
app = Flask(__name__); db.init(); recover_interrupted()
DEMOS = {"jsredirect": "Client-side (JavaScript) redirect", "normal": "Normal website", "popup": "Popup-related script indicator", "redirect": "Suspicious redirect pattern", "iframe": "Suspicious iframe pattern", "ads": "Third-party advertising resources"}
from scanner import browser_inspector
_BS = {}
def browser_status():
    if not _BS: _BS[0] = browser_inspector.check_browser()
    return _BS[0]
def sc(where="mode='live'"): return db.q(f"SELECT COUNT(*) n FROM scans WHERE status='Completed' AND {where}", one=True)["n"]
def launch(url, demo):
    sid = db.run("INSERT INTO scans(url,started,status,mode) VALUES(?,?,?,?)", (url, ws.now(), "Running", "demo" if demo else "live"))
    threading.Thread(target=ws.start, args=(sid, url, demo), daemon=True).start(); return sid
@app.route("/")
def overview():
    L = "mode='live' AND status='Completed'"
    s = dict(total=sc(), safe=sc(L + " AND classification='Safe'"), susp=sc(L + " AND classification='Suspicious'"), high=sc(L + " AND classification='High Risk'"))
    s["redir"] = db.q("SELECT COUNT(*) n FROM scan_findings f JOIN scans s ON s.id=scan_id WHERE s.mode='live' AND f.title LIKE '%redirect%'", one=True)["n"]
    s["scripts"] = db.q("SELECT COUNT(*) n FROM scan_findings f JOIN scans s ON s.id=scan_id WHERE s.mode='live' AND (f.title LIKE '%script%' OR f.title LIKE '%JavaScript%')", one=True)["n"]
    act = [dict(d=r["d"], n=r["n"]) for r in db.q("SELECT substr(started,1,10) d,COUNT(*) n FROM scans WHERE mode='live' GROUP BY d ORDER BY d DESC LIMIT 14")][::-1]
    cats = [dict(k=r["title"], n=r["n"]) for r in db.q("SELECT f.title,COUNT(*) n FROM scan_findings f JOIN scans s ON s.id=scan_id WHERE s.mode='live' GROUP BY f.title ORDER BY n DESC LIMIT 6")]
    recent = db.q("SELECT * FROM scans WHERE mode='live' ORDER BY id DESC LIMIT 6")
    latest = db.q("SELECT f.*,s.url FROM scan_findings f JOIN scans s ON s.id=scan_id WHERE s.mode='live' ORDER BY f.id DESC LIMIT 5")
    risky = db.q("SELECT * FROM scans WHERE mode='live' AND classification='High Risk' ORDER BY id DESC LIMIT 4")
    return render_template("overview.html", s=s, act=act, cats=cats, recent=recent, latest=latest, risky=risky, page="overview")
@app.route("/scanner")
def scanner(): return render_template("scanner.html", stages=ws.STAGES, page="scanner")
@app.post("/api/scan")
def api_scan():
    url = uv.normalize(request.json.get("url", "")); ok, why = uv.is_safe(url)
    if not ok: return jsonify(error=why), 400
    return jsonify(id=launch(url, False))
@app.get("/api/scan/<int:sid>/status")
def status(sid):
    r = db.q("SELECT status FROM scans WHERE id=?", (sid,), True); j = ws.JOBS.get(sid, {})
    if not r: abort(404)
    return jsonify(status=r["status"], stage=j.get("stage", 12), msg=j.get("msg", ""), done=r["status"] != "Running")
@app.post("/api/scan/<int:sid>/cancel")
def cancel(sid):
    if sid in ws.JOBS: ws.JOBS[sid]["cancel"] = True
    return jsonify(ok=True)
@app.route("/scan/<int:sid>")
def scan(sid):
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: abort(404)
    finds = db.q("SELECT * FROM scan_findings WHERE scan_id=? ORDER BY points DESC", (sid,))
    nodes = evidence.domain_investigation(sid)
    bd = risk_engine.breakdown([dict(f, group=f["grp"]) for f in finds]) if finds else None
    return render_template("scan.html", s=s, finds=finds, nodes=nodes, events=evidence.timeline(sid), chain=evidence.redirect_chain(sid), bd=bd, reps=[evidence.scrub(dict(r)) for r in db.q("SELECT * FROM domain_reputation WHERE scan_id=?", (sid,))], bi=db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True), breqs=db.q("SELECT * FROM network_requests WHERE scan_id=? AND origin='browser' ORDER BY ts LIMIT 80", (sid,)), page="history")
@app.route("/history")
def history():
    q, risk, sort = request.args.get("q", ""), request.args.get("risk", ""), request.args.get("sort", "id DESC")
    sort = {"score": "score DESC", "date": "started DESC", "url": "url"}.get(sort, "id DESC")
    sql, a = "SELECT * FROM scans WHERE mode='live' AND url LIKE ?", [f"%{q}%"]
    if risk: sql += " AND classification=?"; a.append(risk)
    if request.args.get("from"): sql += " AND started>=?"; a.append(request.args["from"])
    return render_template("history.html", rows=db.q(sql + " ORDER BY " + sort, a), page="history")
@app.post("/history/<int:sid>/delete")
def delete(sid): db.run("DELETE FROM scans WHERE id=?", (sid,)); return redirect(url_for("history"))
@app.route("/simulation")
def simulation(): return render_template("simulation.html", demos=DEMOS, runs=db.q("SELECT * FROM scans WHERE mode='demo' ORDER BY id DESC LIMIT 10"), page="simulation")
@app.post("/simulation/run/<name>")
def sim_run(name):
    if name not in DEMOS: abort(404)
    return redirect(url_for("scan", sid=_demo(name)))
def _demo(name):
    sid = launch(request.host_url + f"demo/{name}", True); ws.JOBS  # runs in background
    import time
    for _ in range(600):
        if ws.JOBS.get(sid, {}).get("done"): break
        time.sleep(0.1)
    return sid
@app.route("/demo/<name>")
def demo(name):
    if name not in DEMOS: abort(404)
    if name == "redirect": return redirect(url_for("demo", name="r1"), 302)
    return send_from_directory("demo_sites", name + ".html")
@app.route("/demo/r<int:n>")
def demo_r(n): return redirect(request.host_url + f"demo/r{n+1}", 302) if n < 4 else send_from_directory("demo_sites", "normal.html")
@app.post("/api/settings/test/<which>")
def settings_test(which):
    if which not in ("vt", "gsb"): abort(404)
    r = reputation.test_connection(which)  # a real lookup; the key itself is never returned
    return jsonify(source=r["source"], status=r["status"], detail=r["detail"], ok=r["status"] != "unavailable")
@app.route("/scan/<int:sid>/redirects")
def redirects_page(sid):
    ch = evidence.redirect_chain(sid)
    if not ch: abort(404)
    return render_template("redirects.html", chain=ch, s=db.q("SELECT * FROM scans WHERE id=?", (sid,), True), page="history")
@app.get("/api/scan/<int:sid>/redirects")
def redirects_api(sid):
    ch = evidence.redirect_chain(sid)
    if not ch: abort(404)
    return jsonify(evidence.scrub(ch))
@app.get("/api/scan/<int:sid>/domains")
def domains_api(sid):
    if not db.q("SELECT 1 FROM scans WHERE id=?", (sid,), True): abort(404)
    return jsonify(evidence.scrub(evidence.domain_investigation(sid)))
@app.get("/scan/<int:sid>/evidence.json")
def evidence_json(sid):
    j = evidence.to_json(sid)
    if j is None: abort(404)
    return send_file(io.BytesIO(j.encode("utf-8")), mimetype="application/json", as_attachment=True, download_name=f"adwareguard_evidence_{sid}.json")
@app.get("/scan/<int:sid>/evidence.zip")
def evidence_zip(sid):
    try: pdf = _report_bytes(sid)
    except Exception: pdf = None  # the package is still useful without the PDF; README lists what is included
    z = evidence.to_zip(sid, pdf)
    if z is None: abort(404)
    return send_file(io.BytesIO(z), mimetype="application/zip", as_attachment=True, download_name=f"adwareguard_evidence_{sid}.zip")
@app.route("/compare")
def compare_page():
    done = db.q("SELECT id,url,score,classification FROM scans WHERE status='Completed' AND mode='live' ORDER BY id DESC LIMIT 30")
    return render_template("compare.html", cmp=None, done=done, page="compare")
@app.post("/api/compare")
def api_compare():
    j = request.get_json(silent=True) or {}; urls = []
    for k, n in (("url_a", "First"), ("url_b", "Second")):
        u = uv.normalize(str(j.get(k, "")))
        if not str(j.get(k, "")).strip(): return jsonify(error=f"{n} website address is empty."), 400
        ok, why = uv.is_safe(u)
        if not ok: return jsonify(error=f"{n} website: {why}"), 400
        urls.append(u)
    return jsonify(a=launch(urls[0], False), b=launch(urls[1], False))
@app.route("/compare/<int:a>/<int:b>")
def compare_view(a, b):
    c = cmpmod.compare(a, b)
    if not c: abort(404)
    return render_template("compare.html", cmp=c, done=[], page="compare")
@app.get("/api/compare/<int:a>/<int:b>")
def compare_api(a, b):
    c = cmpmod.compare(a, b)
    if not c: abort(404)
    return jsonify(evidence.scrub(c))
@app.get("/compare/go")
def compare_go():
    a, b = request.args.get("a", ""), request.args.get("b", "")
    if not (a.isdigit() and b.isdigit()): return redirect(url_for("compare_page"))
    return redirect(url_for("compare_view", a=int(a), b=int(b)))
@app.route("/settings", methods=["GET", "POST"])
def settings():
    if request.method == "POST":
        db.set_setting("browser_enabled", "1" if request.form.get("browser_enabled") else "0")
        for k in ("browser_timeout", "max_duration"):
            if request.form.get(k, "").isdigit(): db.set_setting(k, request.form[k])
        for k, flag in (("vt_api_key", "clear_vt"), ("gsb_api_key", "clear_gsb")):
            if request.form.get(flag): db.set_setting(k, "")
        for k in ("vt_api_key", "gsb_api_key", "timeout"):
            v = request.form.get(k, "").strip()
            if v or k == "timeout": db.set_setting(k, v or "10")
        return redirect(url_for("settings", saved=1))
    return render_template("settings.html", vt=db.setting_source("vt_api_key"), gsb=db.setting_source("gsb_api_key"), timeout=db.setting("timeout", "10"), n=sc("1=1"), be=db.setting("browser_enabled", "1") == "1", bt=db.setting("browser_timeout", "20"), md=db.setting("max_duration", "60"), bstat=browser_status(), page="settings")
@app.route("/about")
def about(): return render_template("about.html", page="about")
def _report_bytes(sid):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
    from xml.sax.saxutils import escape as e
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: raise LookupError(sid)
    st = getSampleStyleSheet(); buf = io.BytesIO(); d = SimpleDocTemplate(buf, pagesize=A4)
    P = lambda t, k="BodyText": Paragraph(e(str(t)), st[k])
    out = [P("AdwareGuard Security Report", "Title"), Table([["Scan ID", s["id"]], ["URL", s["url"][:70]], ["Date", s["started"]], ["Mode", s["mode"].upper()], ["Risk score", s["score"]], ["Classification", s["classification"]], ["Coverage", s["coverage"]]]), Spacer(1, 12), P("Findings", "Heading2")]
    for f in db.q("SELECT * FROM scan_findings WHERE scan_id=? ORDER BY points DESC", (sid,)):
        out += [P(f"[{f['severity']}] {f['title']} ({f['kind']})", "Heading4"), P("Description: " + f["description"]), P("Evidence: " + str(f["evidence"])), P("Reason: " + f["reason"]), P("Recommendation: " + f["action"]), Spacer(1, 6)]
    out.append(P("Threat intelligence", "Heading2"))
    for r in db.q("SELECT * FROM domain_reputation WHERE scan_id=?", (sid,)): out.append(P(evidence.scrub(f"{r['source']}: {r['status']} - {r['detail']} (checked {r['checked']})")))
    bi = db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True)
    out.append(P("Browser inspection", "Heading2"))
    out.append(P(f"Status: {bi['status']}; JavaScript executed: {'yes' if bi['js_executed'] else 'no'}; requests: {bi['request_count']}; blocked: {bi['blocked_count']}; popups: {bi['popup_count']}; final URL: {bi['final_url']}" if bi and bi["status"] == "completed" else "Browser inspection did not run or was unavailable: " + ((bi["detail"] if bi else "") or "disabled in Settings") + ". Browser-observed evidence is missing from this report."))
    ch = evidence.redirect_chain(sid); out.append(P("Redirect chain", "Heading2")); out.append(P("Initial URL: " + ch["initial_url"]))
    for lane in ch["lanes"].values():
        out.append(P(lane["label"] + (": " + lane["note"] if lane["note"] else ""), "Heading4"))
        for h in lane["hops"]:
            if h["kind"] != "final": out.append(P(f"{h['kind'].upper()}{' ' + str(h['status']) if h['status'] else ''}{' [BLOCKED]' if h['blocked'] else ''}: {h['from_url'] or '(initial)'} -> {h['to_url']} {h['ts'] or ''}"))
    out.append(P("Third-party domains", "Heading2"))
    tps = [x for x in evidence.domain_investigation(sid) if x["tp"]]
    for dm in tps: out.append(P(f"{dm['domain']} - {dm['status']}; {dm['browser_requests']} browser request(s), {dm['html_references']} HTML reference(s); types: {', '.join(dm['types'])}"))
    if not tps: out.append(P("No third-party domains were recorded."))
    out.append(P("Note: results are rule-based indicators, not proof of malicious activity. External reputation checks have limitations.", "Italic"))
    d.build(out); return buf.getvalue()
@app.route("/report/<int:sid>.pdf")
def report(sid):
    try: pdf = _report_bytes(sid)
    except LookupError: abort(404)
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", download_name=f"adwareguard_scan_{sid}.pdf")
if __name__ == "__main__": app.run(debug=False, port=5000, threaded=True)
