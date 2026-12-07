import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def anon():
    from backend.app.main import app
    return TestClient(app)


def test_scan_endpoints_require_login(anon):
    assert anon.post("/scan/url", json={"url": "https://www.wikipedia.org"}).status_code == 401
    assert anon.get("/stats").status_code == 401
    assert anon.get("/threats").status_code == 401


def test_health_is_public(anon):
    assert anon.get("/health").status_code == 200


def test_register_login_and_me(anon):
    r = anon.post("/auth/register", json={"email": "Alice@Example.com", "password": "long-password-1"})
    assert r.status_code == 200 and r.json()["email"] == "alice@example.com"
    again = anon.post("/auth/register", json={"email": "alice@example.com", "password": "long-password-1"})
    assert again.status_code == 409
    ok = anon.post("/auth/login", json={"email": "alice@example.com", "password": "long-password-1"})
    assert ok.status_code == 200
    me = anon.get("/auth/me", headers={"Authorization": "Bearer " + ok.json()["token"]})
    assert me.json()["email"] == "alice@example.com"


def test_wrong_password_rejected(anon):
    anon.post("/auth/register", json={"email": "bob@example.com", "password": "long-password-1"})
    bad = anon.post("/auth/login", json={"email": "bob@example.com", "password": "wrong-password"})
    assert bad.status_code == 401


def test_short_password_and_bad_email_rejected(anon):
    assert anon.post("/auth/register", json={"email": "c@example.com", "password": "short"}).status_code == 422
    assert anon.post("/auth/register", json={"email": "not-an-email", "password": "long-password-1"}).status_code == 422


def test_users_only_see_their_own_scans(anon):
    a = anon.post("/auth/register", json={"email": "u1@example.com", "password": "long-password-1"}).json()["token"]
    b = anon.post("/auth/register", json={"email": "u2@example.com", "password": "long-password-1"}).json()["token"]
    ha, hb = {"Authorization": "Bearer " + a}, {"Authorization": "Bearer " + b}
    sid = anon.post("/scan/url", json={"url": "https://www.wikipedia.org"}, headers=ha).json()["scan_id"]
    assert anon.get("/stats", headers=ha).json()["total_scans"] == 1
    assert anon.get("/stats", headers=hb).json()["total_scans"] == 0
    assert anon.get(f"/scans/{sid}", headers=hb).status_code == 404
    assert anon.post("/feedback", json={"scan_id": sid, "is_false_positive": True}, headers=hb).status_code == 404


def test_demo_login_gives_a_working_session(anon):
    t = anon.post("/auth/demo").json()["token"]
    h = {"Authorization": "Bearer " + t}
    assert anon.get("/auth/me", headers=h).json()["is_demo"] is True
    assert anon.post("/scan/url", json={"url": "https://www.wikipedia.org"}, headers=h).status_code == 200


def test_websocket_rejects_bad_token(anon):
    with pytest.raises(Exception):
        with anon.websocket_connect("/ws/alerts?token=nonsense"):
            pass