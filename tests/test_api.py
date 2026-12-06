import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MALWARE_URL = "http://159.255.187.184:55680/Mozi.m"
PHISH = {"subject": "Urgent: verify your account",
         "body": "Dear customer, your account has been suspended. Click here to verify your password within 24 hours: http://paypal-secure-login.verify-account.example.top/login.php"}
NORMAL = {"subject": "Meeting moved",
          "body": "Hi team, tomorrow's project meeting is moved to 3pm. Please bring the updated agenda. Thanks, Priya"}


def blocklist_host():
    p = ROOT / "data/processed/blocklist_hosts.txt"
    if not p.exists():
        return None
    for h in p.read_text(encoding="utf-8").split():
        if re.fullmatch(r"[a-z0-9.-]+", h) and "." in h:
            return h
    return None


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_trusted_homepage_is_low(client):
    r = client.post("/scan/url", json={"url": "https://www.wikipedia.org"})
    d = r.json()
    assert r.status_code == 200 and d["level"] == "Low" and d["is_threat"] is False
    assert isinstance(d["scan_id"], int)


def test_raw_ip_malware_url_is_flagged(client):
    d = client.post("/scan/url", json={"url": MALWARE_URL}).json()
    assert d["level"] in ("High", "Critical") and d["is_threat"] is True
    assert d["risk_score"] <= 99 or d["blocklist_hit"]


def test_invalid_url_rejected(client):
    assert client.post("/scan/url", json={"url": "not a url"}).status_code == 422


def test_blocklist_hit_is_critical_and_100(client):
    host = blocklist_host()
    if host is None:
        pytest.skip("no blocklist file")
    d = client.post("/scan/url", json={"url": "http://" + host + "/"}).json()
    assert d["blocklist_hit"] is True and d["level"] == "Critical" and d["risk_score"] == 100


def test_stats_count_increases(client):
    before = client.get("/stats").json()["total_scans"]
    client.post("/scan/url", json={"url": "https://www.wikipedia.org"})
    assert client.get("/stats").json()["total_scans"] == before + 1


def test_scans_listing_is_newest_first(client):
    client.post("/scan/url", json={"url": "https://www.wikipedia.org"})
    rows = client.get("/scans?limit=5").json()
    assert 1 <= len(rows) <= 5 and rows[0]["id"] >= rows[-1]["id"]


def test_threats_only_high_or_critical(client):
    client.post("/scan/url", json={"url": MALWARE_URL})
    t = client.get("/threats").json()
    assert t and all(x["level"] in ("High", "Critical") for x in t)


def test_feedback_roundtrip(client):
    sid = client.post("/scan/url", json={"url": "https://www.wikipedia.org"}).json()["scan_id"]
    before = client.get("/stats").json()["false_positive_reports"]
    r = client.post("/feedback", json={"scan_id": sid, "is_false_positive": True})
    assert r.json() == {"status": "saved"}
    assert client.get("/stats").json()["false_positive_reports"] == before + 1
    assert client.post("/feedback", json={"scan_id": 10 ** 9, "is_false_positive": True}).status_code == 404


def test_email_phishing_is_flagged_and_links_are_checked(client):
    d = client.post("/scan/email", json=PHISH).json()
    assert d["level"] in ("High", "Critical") and len(d["links"]) >= 1


def test_email_without_links_is_never_high(client):
    d = client.post("/scan/email", json=NORMAL).json()
    assert d["level"] in ("Low", "Medium") and d["is_threat"] is False


def test_empty_email_rejected(client):
    assert client.post("/scan/email", json={"subject": "", "body": "hi"}).status_code == 422


def test_network_normal_sample_is_not_high(client):
    d = client.post("/scan/network/sample", json={"attack_share": 0.0, "n": 1000}).json()
    assert d["level"] in ("Low", "Medium") and d["n_flows"] == 1000


def test_network_attack_heavy_sample_is_flagged(client):
    d = client.post("/scan/network/sample", json={"attack_share": 0.5, "n": 400}).json()
    assert d["level"] in ("High", "Critical") and d["n_flagged"] > 100


def test_network_csv_with_missing_columns_rejected(client):
    csv = "a,b\n" + "1,2\n" * 30
    assert client.post("/scan/network", json={"csv": csv}).status_code == 422