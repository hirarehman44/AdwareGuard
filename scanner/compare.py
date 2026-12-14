"""Website comparison. Works only on scans already stored by the existing scanning engine; it never scans anything
itself and never fills gaps. A side whose scan did not complete is reported as not comparable."""
import json
from database import db
from . import evidence

def _side(sid):
    s = db.q("SELECT * FROM scans WHERE id=?", (sid,), True)
    if not s: return None
    done = s["status"] == "Completed"
    finds = [dict(f) for f in db.q("SELECT title,severity,kind,points,evidence FROM scan_findings WHERE scan_id=? ORDER BY points DESC, id", (sid,))]
    bi = db.q("SELECT * FROM browser_inspection WHERE scan_id=?", (sid,), True)
    chain = evidence.redirect_chain(sid); doms = evidence.domain_investigation(sid) if done else []
    browser_ok = bool(bi and bi["status"] == "completed")
    reps = [dict(r) for r in db.q("SELECT source,status,detail FROM domain_reputation WHERE scan_id=?", (sid,))]
    http_urls = [h["from_url"] for h in chain["lanes"]["static"]["hops"] if h["kind"] == "http"]
    final = [h for h in chain["lanes"]["static"]["hops"] if h["kind"] == "final"]
    tp = [d for d in doms if d["tp"]]
    return dict(id=sid, url=s["url"], mode=s["mode"], status=s["status"], summary=s["summary"], completed=done, score=s["score"] if done else None, classification=s["classification"] if done else None, started=s["started"],
                findings=finds, third_party=sorted(d["domain"] for d in tp), tp_requests={d["domain"]: d["browser_requests"] for d in tp},
                redirects=dict(static_http=chain["stats"]["static_http"], browser_http=chain["stats"]["browser_http"] if browser_ok else None, client_side=chain["stats"]["client_side"] if browser_ok else None,
                               chain=http_urls + ([final[0]["from_url"]] if http_urls and final else []), note=chain["lanes"]["static"]["note"]),
                browser=dict(available=browser_ok, detail=(bi["detail"] if bi else "Browser inspection did not run") if not browser_ok else "",
                             js_executed=bool(bi["js_executed"]) if browser_ok else None, popups=bi["popup_count"] if browser_ok else None, requests=bi["request_count"] if browser_ok else None, blocked=bi["blocked_count"] if browser_ok else None,
                             runtime_scripts=any(f["title"] == "Script injected at runtime" for f in finds) if browser_ok else None),
                reputation=reps)

def _diff(a, b): return sorted(set(a) & set(b)), sorted(set(a) - set(b)), sorted(set(b) - set(a))

def compare(a_id, b_id):
    A, B = _side(a_id), _side(b_id)
    if not A or not B: return None
    both = A["completed"] and B["completed"]; notes = []
    for X, n in ((A, "A"), (B, "B")):
        if not X["completed"]: notes.append(f"Site {n} ({X['url']}) could not be fully compared: scan status is {X['status']}" + (f" ({X['summary']})" if X["summary"] else "") + ". Fields that need a completed scan are shown as unavailable.")
        elif not X["browser"]["available"]: notes.append(f"Site {n}: browser inspection unavailable ({X['browser']['detail'] or 'no detail'}); browser-observed behaviours are not compared for it.")
    ft = lambda X: {f["title"]: f for f in X["findings"]}
    fa, fb = ft(A), ft(B); common, only_a, only_b = _diff(fa, fb)
    sc, oa, ob = _diff(A["third_party"], B["third_party"])
    findings = dict(common=[dict(title=t, a=fa[t], b=fb[t]) for t in common], only_a=[fa[t] for t in only_a], only_b=[fb[t] for t in only_b])
    domains = dict(shared=sc, only_a=oa, only_b=ob)
    beh = []
    def row(label, key, fmt=lambda v: v):
        va, vb = A["browser"][key], B["browser"][key]
        beh.append(dict(label=label, a=fmt(va) if va is not None else None, b=fmt(vb) if vb is not None else None, differs=(va is not None and vb is not None and va != vb)))
    yn = lambda v: "yes" if v else "no"
    row("JavaScript executed", "js_executed", yn); row("Popups opened", "popups"); row("Browser network requests", "requests"); row("Requests blocked by safety rules", "blocked"); row("Scripts injected at runtime", "runtime_scripts", yn)
    for label, key in (("HTTP redirects (browser)", "browser_http"), ("Client-side redirects (browser)", "client_side")):
        va, vb = A["redirects"][key], B["redirects"][key]; beh.append(dict(label=label, a=va, b=vb, differs=va is not None and vb is not None and va != vb))
    sa, sb = A["redirects"]["static_http"], B["redirects"]["static_http"]
    beh.append(dict(label="HTTP redirects (static fetch)", a=sa if A["completed"] else None, b=sb if B["completed"] else None, differs=A["completed"] and B["completed"] and sa != sb))
    S = []
    if both:
        d = A["score"] - B["score"]
        S.append(f"Risk scores: A = {A['score']} ({A['classification']}), B = {B['score']} ({B['classification']}). " + ("Both received the same score." if d == 0 else f"{'A' if d > 0 else 'B'} scored {abs(d)} point(s) higher."))
        S.append("Both fall in the same classification band." if A["classification"] == B["classification"] else f"They fall in different bands: A is {A['classification']}, B is {B['classification']}.")
    S.append(f"Findings: {len(findings['common'])} shared, {len(findings['only_a'])} only on A, {len(findings['only_b'])} only on B." if (A["completed"] and B["completed"]) else "Findings could not be compared because at least one scan is incomplete.")
    if A["completed"] and B["completed"]:
        S.append(f"Third-party domains: A has {len(A['third_party'])}, B has {len(B['third_party'])}; {len(sc)} shared." + (" Third-party domains are listed for context only: being third-party does not mean a domain is harmful." if (A["third_party"] or B["third_party"]) else ""))
        S.append(f"HTTP redirects seen by the static fetch: A {sa}, B {sb}.")
    S.append("These differences describe what each scan recorded. They show no cause, and a clean result does not prove a site is safe.")
    return dict(a=A, b=B, both_completed=both, partial=bool(notes), notes=notes, findings=findings, domains=domains, behaviours=beh, summary=S, running=[X["id"] for X in (A, B) if X["status"] == "Running"])
