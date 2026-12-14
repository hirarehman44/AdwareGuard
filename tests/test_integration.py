"""Part C: the new features sit inside the existing platform without breaking it."""
import pytest, os
from conftest import run_demo
from helpers import no_browser, fake_scan, failed_scan, scan
from database import db
import app as appmod

def test_all_existing_and_new_pages_render(client, server, no_browser):
    sid = run_demo(server, "ads"); ok = [run_demo(server, "normal"), failed_scan(), failed_scan(status="Blocked", summary="Blocked: private address")]
    for p in ["/", "/scanner", "/history", "/simulation", "/settings", "/about", "/compare", f"/scan/{sid}", f"/scan/{sid}/redirects", f"/report/{sid}.pdf"] + [f"/scan/{i}" for i in ok] + [f"/scan/{i}/redirects" for i in ok]:
        assert client.get(p).status_code == 200, p

def test_navigation_has_compare_and_existing_items(client):
    html = client.get("/").get_data(as_text=True); assert all(x in html for x in ("Overview", "Live scanner", "Scan history", "Compare sites", "Simulation lab", "Settings", "About"))

def test_scan_page_still_has_original_sections(server, client, no_browser):
    html = client.get(f"/scan/{run_demo(server, 'iframe')}").get_data(as_text=True)
    for x in ("Threat intelligence", "Browser inspection (Playwright", "Threat radar", "Findings", "Behaviour forensics timeline", "Download PDF", "Evidence JSON", "Evidence ZIP", "Redirect chain", "Third-party domain investigation"): assert x in html

def test_live_scan_counts_in_dashboard_and_history(fake_scan, client):
    before = appmod.sc(); sid = fake_scan("<html></html>", url="https://counted.test/"); assert appmod.sc() == before + 1
    assert "counted.test" in client.get("/history?q=counted.test").get_data(as_text=True)

def test_delete_cascades_to_new_tables(fake_scan, client):
    sid = fake_scan('<script>location.href="/x"</script>', url="https://del.test/"); assert db.q("SELECT 1 FROM redirect_hops WHERE scan_id=?", (sid,))
    client.post(f"/history/{sid}/delete"); assert not db.q("SELECT 1 FROM redirect_hops WHERE scan_id=?", (sid,)) and not db.q("SELECT 1 FROM scan_findings WHERE scan_id=?", (sid,))

def test_migration_is_safe_on_an_old_database(tmp_path):
    """A database created by the previous version (no redirect_hops table, no grp column) upgrades in place and keeps its rows."""
    import sqlite3; old = tmp_path / "old.db"; c = sqlite3.connect(old)
    c.executescript("CREATE TABLE scans(id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT,started TEXT,status TEXT,score INTEGER,classification TEXT,mode TEXT DEFAULT 'live',summary TEXT,coverage TEXT);"
                    "CREATE TABLE scan_findings(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER,title TEXT,severity TEXT,kind TEXT,description TEXT,evidence TEXT,source TEXT,reason TEXT,action TEXT,points INTEGER);"
                    "INSERT INTO scans(url,started,status,score,classification) VALUES('https://keep.me/','2026-01-01','Completed',10,'Safe');INSERT INTO scan_findings(scan_id,title,points) VALUES(1,'kept',10);"); c.commit(); c.close()
    keep = db.PATH; db.PATH = str(old)
    try:
        db.init(); db.init()  # idempotent
        assert db.q("SELECT url FROM scans", one=True)["url"] == "https://keep.me/" and db.q("SELECT title FROM scan_findings", one=True)["title"] == "kept"
        assert "grp" in [r[1] for r in db.conn().execute("PRAGMA table_info(scan_findings)")] and db.q("SELECT name FROM sqlite_master WHERE name='redirect_hops'")
    finally: db.PATH = keep

def test_interrupted_scans_are_not_left_running_forever(client):
    running, done = failed_scan(status="Running", summary=""), failed_scan(status="Completed", summary="fine")
    appmod.recover_interrupted()
    assert scan(running)["status"] == "Failed" and "Interrupted" in scan(running)["summary"] and scan(done)["status"] == "Completed" and scan(done)["summary"] == "fine"
    assert client.get(f"/api/scan/{running}/status").get_json()["done"] is True  # the Live scanner page stops polling

def test_dotenv_loader_does_not_override_real_environment(tmp_path, monkeypatch):
    f = os.path.join(os.path.dirname(appmod.__file__), ".env"); had = os.path.exists(f); old = open(f).read() if had else None
    try:
        open(f, "w").write("# comment\nAG_TEST_A=fromfile\nAG_TEST_B=fromfile\n"); monkeypatch.setenv("AG_TEST_B", "real"); monkeypatch.delenv("AG_TEST_A", raising=False)
        appmod._load_dotenv(); assert os.environ["AG_TEST_A"] == "fromfile" and os.environ["AG_TEST_B"] == "real"
    finally:
        (open(f, "w").write(old) if had else os.remove(f)); os.environ.pop("AG_TEST_A", None)

def test_ssrf_rules_still_enforced_and_hardened():
    from scanner import url_validator as uv
    for u in ("http://127.0.0.1/", "http://localhost/", "http://169.254.169.254/", "http://10.1.1.1/", "http://192.168.0.1/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://100.64.0.1/", "http://0.0.0.0/", "file:///etc/passwd", "ftp://x.com"): assert not uv.is_safe(u)[0], u
    assert uv.is_safe("http://127.0.0.1:5000/demo/normal", allow_local=True)[0]  # demo mode only
