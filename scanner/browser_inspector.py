"""Real browser-based inspection using Playwright + Chromium.
The page is loaded in an isolated, permission-less context with JavaScript enabled. We only OBSERVE:
no clicking, downloads are cancelled, popups are recorded then closed, every request is SSRF-validated."""
import os, re, json, time, datetime
from urllib.parse import urlparse, urljoin
from . import url_validator as uv

DL_RE = re.compile(r"\.(exe|apk|msi|scr|bat|dmg|jar|msix)(\?|$)", re.I)
HOOK = """(() => { window.__ag_ran = true;
 const log = o => { try { window.__ag_log(JSON.stringify(o)); } catch (e) {} };
 const ow = window.open;
 window.open = function (u) { log({t: 'window.open', url: String(u || ''), stack: (new Error()).stack || ''}); return ow.apply(this, arguments); };
})();"""

def _ts(): return datetime.datetime.now().isoformat(timespec="milliseconds")
def _frame(request):
    try: return request.frame.url if request.frame else ""
    except Exception: return "(new window)"  # popup's first navigation has no frame yet
def _base(h): return ".".join(h.split(".")[-2:]) if h else ""

def _launch_kwargs():
    exe = os.environ.get("CHROMIUM_PATH")  # optional: use an already-installed Chromium/Chrome
    if exe: return dict(headless=True, executable_path=exe, args=["--no-sandbox", "--disable-gpu", "--no-zygote", "--single-process"])
    return dict(headless=True)

def check_browser():
    """Actually launches the browser and runs a JS snippet. Returns (ok, message)."""
    try: from playwright.sync_api import sync_playwright
    except ImportError: return False, "Playwright is not installed. Run: pip install playwright"
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(**_launch_kwargs()); pg = b.new_page(); pg.set_content("<script>document.title='ok'+(1+1)</script>")
            t = pg.title(); b.close()
        return (t == "ok2"), ("Chromium launched and executed JavaScript." if t == "ok2" else "Browser launched but JavaScript did not run.")
    except Exception as e:
        return False, "Chromium could not be launched. Run: playwright install chromium  (" + str(e).splitlines()[0][:120] + ")"

def inspect(url, site, demo, nav_timeout, max_seconds, observe, cancelled, static_scripts):
    res = dict(ok=False, error="", cancelled=False, events=[], requests=[], popups=[], redirects=[], navs=[], hook_calls=[], console=[], dynamic_scripts=[],
               downloads=[], blocked=[], js_executed=False, text_sample="", title="", final_url=url, started=_ts(), finished="")
    try: from playwright.sync_api import sync_playwright
    except ImportError: res["error"] = "Playwright is not installed (pip install playwright)"; return res
    def ev(label, e=""):
        r = [_ts(), label, e]; res["events"].append(r); return r
    local = urlparse(url).hostname; recs = {}; seen_dom = set(); popup_pages = []; deadline = time.time() + max_seconds
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(**_launch_kwargs())
            ctx = browser.new_context(accept_downloads=False, permissions=[], service_workers="block", viewport={"width": 1280, "height": 800}, java_script_enabled=True)
            def on_log(src, payload=None):
                try: d = json.loads(payload if payload is not None else src)
                except Exception: return
                m = re.findall(r"(https?://[^\s)]+?):(\d+):(\d+)", d.get("stack", ""))
                who = f"{m[0][0]} line {m[0][1]}" if m else "unknown script"
                res["hook_calls"].append(dict(ts=_ts(), url=d.get("url", ""), script=who))
                ev("Popup-related behaviour detected", f"{d.get('t')}('{d.get('url','')[:100]}') called from {who} (attribution from JavaScript stack trace)")
            ctx.expose_binding("__ag_log", lambda src, payload: on_log(src, payload))
            ctx.add_init_script(HOOK)
            def route(route, request):
                try: return _route(route, request)
                except Exception as e:
                    try: route.abort("failed")
                    except Exception: pass
            def _route(route, request):
                u = request.url; host = urlparse(u).hostname
                if u.startswith(("data:", "blob:", "about:")): return route.continue_()
                tp = int(_base(host) != site)
                rec = dict(ts=_ts(), url=u, domain=host or "", rtype=request.resource_type, method=request.method, third_party=tp, status=None, blocked=0, note="", frame=_frame(request))
                recs[request] = rec; res["requests"].append(rec)
                if request.resource_type == "script": ev("External script requested", f"{u} (requested by frame {rec['frame'][:80]})")
                if tp and host not in seen_dom: seen_dom.add(host); ev("Third-party domain contacted", f"{host} ({request.resource_type})")
                ok, why = uv.is_safe(u, demo)
                if demo and host != local: rec.update(blocked=1, note="not fetched in demo mode (keeps the demo offline and repeatable)"); return route.fulfill(status=200, body="", content_type="text/plain")
                if not ok: rec.update(blocked=1, note=why); res["blocked"].append(u); ev("Request blocked by SSRF protection", f"{u}: {why}"); return route.abort("blockedbyclient")
                if DL_RE.search(urlparse(u).path or ""): rec.update(blocked=1, note="download blocked"); res["downloads"].append(u); ev("Download attempt blocked", u); return route.abort("blockedbyclient")
                route.continue_()
            ctx.route("**/*", route)
            def on_response(r):
                rec = recs.get(r.request)
                if rec: rec["status"] = r.status
                if 300 <= r.status < 400 and r.headers.get("location"):
                    to = urljoin(r.url, r.headers["location"]); res["redirects"].append(dict(ts=_ts(), src=r.url, to=to, status=r.status)); ev("Redirect observed", f"HTTP {r.status}: {r.url} -> {to}")
            ctx.on("response", on_response)
            ctx.on("requestfailed", lambda r: recs.get(r) and recs[r].update(note=recs[r]["note"] or (r.failure or "request failed")))
            def attach(pg):
                pg.on("dialog", lambda d: (ev("Dialog dismissed", f"{d.type}: {d.message[:80]}"), d.dismiss()))
                pg.on("download", lambda d: (res["downloads"].append(d.url), ev("Download attempt cancelled", d.url), d.cancel()))
                pg.on("console", lambda m: m.type in ("error", "warning") and len(res["console"]) < 15 and res["console"].append(f"{m.type}: {m.text[:120]}"))
                pg.on("pageerror", lambda e: len(res["console"]) < 15 and res["console"].append("pageerror: " + str(e)[:120]))
            ctx.on("page", attach)
            page = ctx.new_page()
            page.on("framenavigated", lambda f: f == page.main_frame and res["navs"].append(dict(ts=_ts(), url=f.url)))
            def on_popup(pp):
                r = ev("Popup window opened", "opened by page script; closed without interaction"); popup_pages.append((pp, r, _ts()))
            page.on("popup", on_popup)
            try:
                page.goto(url, wait_until="load", timeout=int(min(nav_timeout, max_seconds) * 1000))
                ev("Browser loaded website", f"{page.url} - title: {page.title()[:80]!r}")
            except Exception as e: ev("Navigation problem", str(e).splitlines()[0][:150])
            end = min(deadline, time.time() + observe)  # observation window: late timers / delayed popups / script redirects
            while time.time() < end:
                if cancelled(): res["cancelled"] = True; break
                page.wait_for_timeout(200)
            try:
                res["final_url"], res["title"] = page.url, page.title()
                res["js_executed"] = bool(page.evaluate("window.__ag_ran === true"))
                res["text_sample"] = page.evaluate("(document.body && document.body.innerText || '').trim().slice(0,160)")
                res["dynamic_scripts"] = [s for s in page.evaluate("[...document.scripts].map(s => s.src).filter(Boolean)") if s not in static_scripts]
            except Exception as e: res["error"] = "post-load evaluation failed: " + str(e).splitlines()[0][:100]
            for pp, row, t0 in popup_pages:
                try: pu = pp.url
                except Exception: pu = ""
                res["popups"].append(dict(ts=t0, url=pu)); row[2] = f"destination: {pu or 'about:blank'}; closed without interaction"
                try: pp.close()
                except Exception: pass
            known = {r["to"].rstrip("/") for r in res["redirects"]}
            for i, n in enumerate(res["navs"]):
                if i and n["url"].rstrip("/") not in known and n["url"] != res["navs"][i - 1]["url"]:
                    ev("Redirect observed", f"client-side navigation to {n['url']} (script/meta refresh; initiating script not determined)"); n["client_side"] = True
            ctx.close(); browser.close()
        res["ok"] = True
    except Exception as e: res["error"] = "Browser inspection failed: " + str(e).splitlines()[0][:150]
    res["events"].sort(key=lambda r: r[0]); res["finished"] = _ts(); return res
