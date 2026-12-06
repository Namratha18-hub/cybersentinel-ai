import re, sys
from pathlib import Path
from urllib.parse import urlsplit
import joblib, numpy as np, pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(ROOT / "ml"))
from url_text import normalize

B = joblib.load(ROOT / "ml/models/url_model_final.joblib")
VEC, RISK, TYPE, THR = B["vectorizer"], B["risk_model"], B["type_model"], B["threshold"]
bl = ROOT / "data/processed/blocklist_hosts.txt"
BLOCK = set(bl.read_text(encoding="utf-8").split()) if bl.exists() else set()
TOP = set(pd.read_csv(ROOT / "data/raw/tranco.csv", header=None, nrows=10000)[1].astype(str).str.lower())
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "paypal", "bank", "password", "wallet"]
BAD_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "click", "buzz", "cfd", "sbs"}

def fragments(text, top=3):
    """Exact contribution of each character to the risk score (linear model)."""
    x = VEC.transform([text])
    contrib = dict(zip(x.indices, RISK.coef_[0][x.indices] * x.data))
    occ = {}
    for n in (2, 3, 4):
        for i in range(len(text) - n + 1):
            j = VEC.vocabulary_.get(text[i:i + n])
            if j in contrib:
                occ.setdefault(j, []).append((i, n))
    score = np.zeros(len(text))
    for j, spots in occ.items():
        for i, n in spots:
            score[i:i + n] += contrib[j] / len(spots) / n
    spans, i = [], 0
    while i < len(text):
        if score[i] > 0:
            j = i
            while j < len(text) and score[j] > 0:
                j += 1
            spans.append((float(score[i:j].sum()), text[i:j]))
            i = j
        else:
            i += 1
    spans = sorted([s for s in spans if len(s[1]) >= 3], reverse=True)[:top]
    return [{"text": t, "weight": round(w, 2)} for w, t in spans]

def rule_reasons(host, netloc):
    r, labels = [], host.split(".")
    if IP_RE.match(host):
        r.append("The address is a raw IP number instead of a normal domain name.")
    if "xn--" in host:
        r.append("The domain uses punycode, which can disguise look-alike characters.")
    if "@" in netloc:
        r.append("The URL contains '@', a trick used to hide the real destination.")
    if len(labels) > 4:
        r.append(f"The address has {len(labels) - 2} subdomain levels, often used to imitate a trusted site.")
    if host.count("-") >= 3:
        r.append("The domain contains many hyphens, common in throwaway phishing domains.")
    if labels[-1] in BAD_TLDS:
        r.append(f"The '.{labels[-1]}' ending is frequently abused for short-lived malicious sites.")
    hits = [k for k in KEYWORDS if k in host]
    if hits:
        r.append("The domain contains sensitive words (" + ", ".join(hits) + ") typical of credential theft.")
    return r

def scan_url(url):
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    s = urlsplit(url)                               # may raise ValueError
    host = (s.hostname or "").lower()
    if not host or "." not in host:
        raise ValueError("not a valid URL")
    h = host[4:] if host.startswith("www.") else host
    text = normalize(url)
    x = VEC.transform([text])
    p = float(RISK.predict_proba(x)[0, 1])
    blocked = h in BLOCK
    homepage = s.path in ("", "/") and not s.query
    trusted = (h in TOP) and homepage and not blocked

    score = 100 if blocked else min(int(round(p * 100)), 99)
    if trusted:
        score = min(score, 15)
    if blocked or (p >= 0.95 and not trusted):
        level = "Critical"
    elif trusted:
        level = "Low"
    elif p >= THR:
        level = "High"
    elif p >= 0.5:
        level = "Medium"
    else:
        level = "Low"

    reasons = rule_reasons(host, s.netloc)
    if blocked:
        reasons.insert(0, "This host appears in a public phishing feed (Phishing.Database / OpenPhish).")
    if trusted:
        reasons.insert(0, "This is the homepage of a top-ranked, widely trusted site.")
    threat = None
    if level != "Low":
        threat = str(TYPE.predict(x)[0]) if not blocked else "phishing"
    return {"url": url, "host": host, "risk_score": score, "level": level,
            "is_threat": level in ("High", "Critical"), "threat_type": threat,
            "blocklist_hit": blocked, "model_probability": round(p, 3),
            "reasons": reasons, "suspicious_fragments": [] if (trusted or p < 0.5) else fragments(text)}

