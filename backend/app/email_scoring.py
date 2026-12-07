import re
import numpy as np
import joblib
from .scoring import scan_url, ROOT

B = joblib.load(ROOT / "ml/models/email_model_masked.joblib")
VEC, MODEL, THR = B["vectorizer"], B["model"], B["threshold"]
CL = list(MODEL.classes_)
HAM = CL.index("ham")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
MAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
URGENT = ["verify your account", "account has been suspended", "account suspended", "urgent",
          "immediately", "within 24 hours", "confirm your password", "update your password",
          "click here", "unusual activity", "security alert", "your account will be"]
ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
FP_RE = re.compile(r"\b(enron|ect|hou|houston|corp|eott|monkey|jose|nbsp|emailaddr|mailman|wrote|spamassassin|sightings|razor|spambayes|listinfo|sourceforge|ximian|forwarded)\b")
CSS_RE = re.compile(r"\b(px|font|style|color|width|height|padding|margin|border|display|table|td|tr|div|span|class|href|rgb|arial|helvetica|sans|serif|bgcolor|align|webkit|important|body|html|img|src|alt|amp|quot)\b")

def _mask(t):
    t = re.sub(r"&#?\w+;?", " ", t)
    t = re.sub(r"\{[^}]*\}", " ", t)
    t = FP_RE.sub(" ", t)
    t = CSS_RE.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()

def prep(subject, body):
    t = (subject + "\n" + body)[:6000].lower()
    t = MAIL_RE.sub(" emailaddr ", t)
    t = re.sub(r"\d", "0", t)
    t = re.sub(r"\s+", " ", t).strip()
    t = re.sub(r"^(\s*(re|fw|fwd)\s*:\s*)+", "", t)
    t = re.sub(r"^\s*(\[[^\]]{1,30}\]\s*)+", "", t)
    t = t.replace(">", " ")
    return _mask(t)

def top_words(x, n=5):
    coef = MODEL.coef_
    others = [i for i in range(len(CL)) if i != HAM]
    w = coef[others].mean(axis=0) - coef[HAM]
    idx = x.indices
    contrib = w[idx] * x.data
    terms = VEC.get_feature_names_out()
    order = np.argsort(contrib)[::-1][:n]
    return [{"text": str(terms[idx[i]]), "weight": round(float(contrib[i]), 2)}
            for i in order if contrib[i] > 0]

def scan_email(subject, body):
    subject, body = subject.strip(), body.strip()
    if len(subject + body) < 20:
        raise ValueError("email too short")
    x = VEC.transform([prep(subject, body)])
    p = float(1 - MODEL.predict_proba(x)[0, HAM])
    text_flag = p >= THR
    full = subject + "\n" + body
    low = full.lower()

    links = []
    for u in list(dict.fromkeys(URL_RE.findall(full)))[:10]:
        try:
            r = scan_url(u)
            links.append({"url": u[:120], "level": r["level"], "risk_score": r["risk_score"],
                          "threat_type": r["threat_type"], "blocklist_hit": r["blocklist_hit"]})
        except Exception:
            pass
    worst = max(links, key=lambda l: (ORDER[l["level"]], l["risk_score"]), default=None)
    urgent = [u for u in URGENT if u in low]

    reasons, level, from_link = [], "Low", False
    if worst and worst["level"] in ("High", "Critical"):
        level, from_link = worst["level"], True
        reasons.append("A link in this email was rated " + worst["level"] + " by the URL model.")
    elif text_flag and urgent and links:
        level = "High"
        reasons.append("The wording resembles phishing, uses urgent language and contains links.")
    elif text_flag or (worst and worst["level"] == "Medium"):
        level = "Medium"
        reasons.append("The wording or a link looks suspicious, but nothing confirms a threat. "
                       "Text alone is treated as a warning only.")
    if urgent:
        reasons.append("Urgent or pressure wording: " + ", ".join(urgent[:3]) + ".")
    if links and not from_link:
        reasons.append(str(len(links)) + " link(s) checked; none rated High or Critical.")

    base = int(round(p * 100))
    if level == "Critical":
        score = min(100, max(base, worst["risk_score"], 95))
    elif level == "High":
        score = max(base, 81)
    elif level == "Medium":
        score = min(max(base, 50), 80)
    else:
        score = min(base, 49)

    pred = str(MODEL.predict(x)[0])
    text_type = pred if pred != "ham" else ("phishing" if text_flag else None)
    threat = None
    if level != "Low":
        threat = worst["threat_type"] if from_link and worst["threat_type"] else text_type
    return {"subject": subject[:200], "host": "email", "risk_score": score, "level": level,
            "is_threat": level in ("High", "Critical"), "threat_type": threat,
            "blocklist_hit": any(l["blocklist_hit"] for l in links),
            "model_probability": round(p, 3), "reasons": reasons,
            "suspicious_fragments": top_words(x) if text_flag else [], "links": links,
            "note": "Experimental text model. It was trained on 2002-2024 corpora and can wrongly "
                    "flag normal business email, so wording alone never rates above Medium."}