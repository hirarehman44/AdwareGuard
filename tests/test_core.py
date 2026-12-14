import pytest
from scanner import url_validator as uv, risk_engine
from database import db
@pytest.mark.parametrize("u", ["http://127.0.0.1/", "http://localhost:8000", "http://169.254.169.254/latest/meta-data", "http://10.0.0.5", "http://192.168.1.1", "http://[::1]/", "ftp://example.com", "file:///etc/passwd"])
def test_ssrf_blocked(u): assert not uv.is_safe(u)[0]
def test_normalize(): assert uv.normalize("example.com") == "https://example.com"
def test_risk_bands():
    assert risk_engine.classify(29) == "Safe" and risk_engine.classify(30) == "Suspicious" and risk_engine.classify(70) == "High Risk"
    assert risk_engine.assess([{"points": 60}, {"points": 60}])[0] == 100
def test_pages(client):
    for p in ["/", "/scanner", "/history", "/simulation", "/settings", "/about"]: assert client.get(p).status_code == 200
def test_api_blocks_internal(client):
    assert client.post("/api/scan", json={"url": "http://169.254.169.254/"}).status_code == 400
def test_schema_has_browser_table():
    assert db.q("SELECT name FROM sqlite_master WHERE name='browser_inspection'")
