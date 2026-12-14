import os, sys, threading, tempfile, pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from database import db
db.PATH = os.path.join(tempfile.mkdtemp(), "test.db"); db.init()
import app as appmod
from scanner import browser_inspector
BROWSER_OK, BROWSER_MSG = browser_inspector.check_browser()
needs_browser = pytest.mark.skipif(not BROWSER_OK, reason="Chromium unavailable: " + BROWSER_MSG)
@pytest.fixture(scope="session")
def server():
    from werkzeug.serving import make_server
    s = make_server("127.0.0.1", 5077, appmod.app, threaded=True); threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:5077"; s.shutdown()
@pytest.fixture
def client(): return appmod.app.test_client()
def run_demo(server, name):
    from scanner import website_scanner as ws
    sid = db.run("INSERT INTO scans(url,started,status,mode) VALUES(?,?,?,?)", (f"{server}/demo/{name}", ws.now(), "Running", "demo"))
    ws.start(sid, f"{server}/demo/{name}", True); return sid
