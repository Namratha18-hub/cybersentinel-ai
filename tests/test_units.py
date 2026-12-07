from types import SimpleNamespace
from datetime import datetime

from ml.url_text import normalize
from ml.url_features_v2 import registered_domain
from backend.app.scoring import rule_reasons


def test_normalize_strips_scheme_www_and_lone_slash():
    assert normalize("HTTPS://www.Example.com/") == "example.com"
    assert normalize("http://example.com/a/b") == "example.com/a/b"


def test_registered_domain_handles_country_suffixes():
    assert registered_domain("login.bank.co.uk") == "bank.co.uk"
    assert registered_domain("a.b.example.com") == "example.com"


def test_rule_reasons_flag_ip_address_and_at_sign():
    assert any("IP" in r for r in rule_reasons("159.255.187.184", "159.255.187.184:80"))
    assert any("@" in r for r in rule_reasons("example.com", "user@example.com"))


def test_rule_reasons_quiet_for_normal_host():
    assert rule_reasons("wikipedia.org", "wikipedia.org") == []


def test_announce_only_for_high_and_critical(monkeypatch):
    from backend.app import main
    seen = []
    monkeypatch.setattr(main.hub, "publish", lambda uid, m: seen.append(m))
    row = SimpleNamespace(id=1, user_id=1, kind="url", host="x.com", input="x", threat_type=None,
                          risk_score=10, level="Low", created_at=datetime.now())
    main.announce(row)
    assert seen == []
    row.level = "Critical"
    main.announce(row)
    assert len(seen) == 1 and seen[0]["level"] == "Critical"