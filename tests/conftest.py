import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
TEST_DB = ROOT / "test_cybersentinel.db"
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["DATABASE_URL"] = "sqlite:///" + TEST_DB.as_posix()
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-pytest-only-0123456789abcdef")

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="session")
def client():
    """A test client that is already logged in as one registered user."""
    from backend.app.main import app
    with TestClient(app) as c:
        r = c.post("/auth/register", json={"email": "tester@example.com", "password": "correct-horse-1"})
        assert r.status_code == 200
        c.headers.update({"Authorization": "Bearer " + r.json()["token"]})
        yield c