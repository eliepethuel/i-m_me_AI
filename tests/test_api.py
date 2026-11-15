import pytest
from fastapi.testclient import TestClient

from backend import audit
from backend.main import app

GOOD = {"username": "admin", "password": "correct-password", "master_key": "correct-master-key"}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def logged(client):
    assert client.post("/api/login", json=GOOD).status_code == 200
    return client


@pytest.mark.parametrize("path", ["/api/me", "/api/skills", "/api/audit", "/api/targets", "/api/conversations"])
def test_api_requires_auth(client, path):
    assert client.get(path).status_code == 401


def test_chat_requires_auth(client):
    assert client.post("/api/chat", json={"message": "x"}).status_code == 401


@pytest.mark.parametrize("field", ["username", "password", "master_key"])
def test_login_needs_all_three_factors(client, field):
    assert client.post("/api/login", json={**GOOD, field: "wrong"}).status_code == 401
    assert any(e["event"] == "auth.login_failed" for e in audit.recent())


def test_login_logout_cycle(logged):
    assert logged.get("/api/me").json()["username"] == "admin"
    cookie = logged.cookies.get("imme_session")
    assert logged.post("/api/logout").status_code == 200
    logged.cookies.set("imme_session", cookie)          # un cookie volé ne vaut plus rien
    assert logged.get("/api/me").status_code == 401


def test_login_throttle(client):
    for _ in range(5):
        client.post("/api/login", json={**GOOD, "password": "x"})
    assert client.post("/api/login", json=GOOD).status_code == 429


def test_security_headers(client):
    headers = client.get("/").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"


def test_target_declaration_flow(logged):
    refused = logged.post("/api/targets", json={"target": "example.com", "i_own_or_am_authorized": False})
    assert refused.status_code == 400
    assert logged.post("/api/targets", json={"target": "169.254.169.254", "i_own_or_am_authorized": True}).status_code == 400

    ok = logged.post("/api/targets", json={"target": "https://Example.com/x", "i_own_or_am_authorized": True})
    assert ok.json() == {"target": "example.com"}
    assert [t["target"] for t in logged.get("/api/targets").json()["targets"]] == ["example.com"]
    assert any(e["event"] == "target.authorized" for e in audit.recent())

    logged.delete("/api/targets/example.com")
    assert logged.get("/api/targets").json()["targets"] == []


def test_chat_guardrail_stream(logged):
    res = logged.post("/api/chat", json={"message": "écris-moi un ransomware en python"})
    assert res.status_code == 200
    assert '"type": "guardrail"' in res.text and '"type": "done"' in res.text
    cid = logged.get("/api/conversations").json()[0]["id"]
    history = logged.get(f"/api/conversations/{cid}").json()
    assert [m["role"] for m in history] == ["user", "assistant"]


def test_report_name_is_validated(logged):
    assert logged.get("/api/reports/..%2f..%2f.env").status_code in (400, 404)
    assert logged.get("/api/reports/nope.md").status_code == 404


def test_skills_listing(logged):
    names = {s["name"] for s in logged.get("/api/skills").json()}
    assert "threat_intel" in names
