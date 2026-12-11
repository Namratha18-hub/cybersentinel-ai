from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def anon():
    from backend.app.main import app
    return TestClient(app)


@pytest.fixture()
def sent(monkeypatch):
    from backend.app import main
    box = []
    monkeypatch.setattr(main, "send_reset_email", lambda to, link: box.append((to, link)))
    return box


def _register(anon, email, pw="old-password-1"):
    assert anon.post("/auth/register", json={"email": email, "password": pw}).status_code == 200


def _token(sent):
    return sent[-1][1].split("#reset=")[1]


def test_unknown_email_gets_the_same_answer_and_sends_nothing(anon, sent):
    r = anon.post("/auth/forgot", json={"email": "nobody-here@example.com"})
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert sent == []


def test_full_reset_flow(anon, sent):
    _register(anon, "reset1@example.com")
    assert anon.post("/auth/forgot", json={"email": "reset1@example.com"}).status_code == 200
    assert len(sent) == 1 and sent[0][0] == "reset1@example.com"
    r = anon.post("/auth/reset", json={"token": _token(sent), "password": "brand-new-pass-2"})
    assert r.status_code == 200
    ok = anon.post("/auth/login", json={"email": "reset1@example.com", "password": "brand-new-pass-2"})
    assert ok.status_code == 200
    old = anon.post("/auth/login", json={"email": "reset1@example.com", "password": "old-password-1"})
    assert old.status_code == 401


def test_token_works_only_once(anon, sent):
    _register(anon, "reset2@example.com")
    anon.post("/auth/forgot", json={"email": "reset2@example.com"})
    tok = _token(sent)
    assert anon.post("/auth/reset", json={"token": tok, "password": "another-pass-3"}).status_code == 200
    assert anon.post("/auth/reset", json={"token": tok, "password": "third-pass-4"}).status_code == 400


def test_wrong_token_rejected(anon):
    r = anon.post("/auth/reset", json={"token": "not-a-real-token", "password": "whatever-pass-5"})
    assert r.status_code == 400


def test_a_newer_link_cancels_the_older_one(anon, sent):
    _register(anon, "reset3@example.com")
    anon.post("/auth/forgot", json={"email": "reset3@example.com"})
    first = _token(sent)
    anon.post("/auth/forgot", json={"email": "reset3@example.com"})
    second = _token(sent)
    assert anon.post("/auth/reset", json={"token": first, "password": "pass-number-6"}).status_code == 400
    assert anon.post("/auth/reset", json={"token": second, "password": "pass-number-6"}).status_code == 200


def test_expired_token_rejected(anon, sent):
    from backend.app.db import PasswordReset, SessionLocal
    _register(anon, "reset4@example.com")
    anon.post("/auth/forgot", json={"email": "reset4@example.com"})
    tok = _token(sent)
    db = SessionLocal()
    db.query(PasswordReset).update({"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)})
    db.commit()
    db.close()
    assert anon.post("/auth/reset", json={"token": tok, "password": "late-pass-7"}).status_code == 400


def test_short_new_password_rejected(anon, sent):
    _register(anon, "reset5@example.com")
    anon.post("/auth/forgot", json={"email": "reset5@example.com"})
    assert anon.post("/auth/reset", json={"token": _token(sent), "password": "short"}).status_code == 422