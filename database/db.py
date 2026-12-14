import sqlite3, os
PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "adwareguard.db")
SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT,started TEXT,status TEXT,score INTEGER,classification TEXT,mode TEXT DEFAULT 'live',summary TEXT,coverage TEXT);
CREATE TABLE IF NOT EXISTS scan_findings(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,title TEXT,severity TEXT,kind TEXT,description TEXT,evidence TEXT,source TEXT,reason TEXT,action TEXT,points INTEGER);
CREATE TABLE IF NOT EXISTS network_requests(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,domain TEXT,url TEXT,rtype TEXT,third_party INTEGER);
CREATE TABLE IF NOT EXISTS domain_reputation(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,domain TEXT,source TEXT,status TEXT,detail TEXT,checked TEXT);
CREATE TABLE IF NOT EXISTS scan_events(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,ts TEXT,label TEXT,evidence TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS browser_inspection(scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,status TEXT,detail TEXT,js_executed INTEGER,final_url TEXT,title TEXT,text_sample TEXT,popup_count INTEGER,request_count INTEGER,blocked_count INTEGER,console TEXT,started TEXT,finished TEXT);
CREATE TABLE IF NOT EXISTS redirect_hops(id INTEGER PRIMARY KEY AUTOINCREMENT,scan_id INTEGER REFERENCES scans(id) ON DELETE CASCADE,seq INTEGER,ts TEXT,source TEXT,kind TEXT,status INTEGER,from_url TEXT,to_url TEXT,blocked INTEGER DEFAULT 0,note TEXT);
CREATE INDEX IF NOT EXISTS i_f ON scan_findings(scan_id);CREATE INDEX IF NOT EXISTS i_h ON redirect_hops(scan_id);CREATE INDEX IF NOT EXISTS i_r ON network_requests(scan_id);CREATE INDEX IF NOT EXISTS i_e ON scan_events(scan_id);
"""
def conn():
    c = sqlite3.connect(PATH); c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON"); return c
def init():
    with conn() as c:
        c.executescript(SCHEMA)
        for t, col, typ in [("network_requests", "origin", "TEXT DEFAULT 'html'"), ("network_requests", "ts", "TEXT"), ("network_requests", "method", "TEXT"), ("network_requests", "status", "INTEGER"), ("network_requests", "blocked", "INTEGER DEFAULT 0"), ("network_requests", "note", "TEXT"), ("scan_events", "source", "TEXT DEFAULT 'static'"), ("scan_findings", "grp", "TEXT")]:
            if col not in [r[1] for r in c.execute(f"PRAGMA table_info({t})")]: c.execute(f"ALTER TABLE {t} ADD COLUMN {col} {typ}")
def q(sql, a=(), one=False):
    c = conn(); r = c.execute(sql, a).fetchall(); c.close()
    return (r[0] if r else None) if one else r
def run(sql, a=()):
    c = conn()
    with c: i = c.execute(sql, a).lastrowid
    c.close(); return i
def setting(k, default=""):
    r = q("SELECT value FROM settings WHERE key=?", (k,), True)
    return r["value"] if r and r["value"] else os.environ.get(k.upper(), default)
def set_setting(k, v): run("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
def setting_source(k):
    """Where a setting value comes from: 'settings' (saved in the database), 'environment', or '' (not configured). Never returns the value."""
    r = q("SELECT value FROM settings WHERE key=?", (k,), True)
    if r and r["value"]: return "settings"
    return "environment" if os.environ.get(k.upper()) else ""
