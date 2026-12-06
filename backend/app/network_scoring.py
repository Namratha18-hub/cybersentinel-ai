import io
import numpy as np
import pandas as pd
import joblib
from .scoring import ROOT

M = joblib.load(ROOT / "ml/models/network_model.joblib")
MODEL, FEATS, THR = M["model"], M["features"], M["threshold"]
CLASSES = list(MODEL.classes_)
BEN = CLASSES.index("Benign")
rp = ROOT / "data/processed/network_replay.csv"
REPLAY = pd.read_csv(rp) if rp.exists() else None

ABOUT = {
    "DoS": "Denial of service: one source floods a server with requests (for example Hulk or slowloris) until real users can no longer be served.",
    "DDoS": "Distributed denial of service: many machines flood one target at once, which makes it hard to block by address.",
    "PortScan": "Port scanning: an attacker probes many ports to find open services before attacking them.",
    "BruteForce": "Brute force: automated repeated login guesses (here FTP or SSH) to find a valid password.",
    "WebAttack": "Web attack: attempts to abuse a website with guessed logins, script injection (XSS) or SQL injection.",
    "Bot": "Botnet traffic: an infected machine contacting its controller to receive commands.",
}

def _level(share):
    if share < 0.03:
        return "Low"
    if share < 0.10:
        return "Medium"
    if share < 0.40:
        return "High"
    return "Critical"

def analyze(df):
    df = df.copy()
    df.columns = df.columns.str.strip()
    labels = None
    if "Label" in df.columns:
        labels = df["Label"].astype(str).str.strip().value_counts().to_dict()
    missing = [c for c in FEATS if c not in df.columns]
    if missing:
        raise ValueError("The CSV is missing flow columns, for example: " + ", ".join(missing[:4])
                         + ". Use CIC-IDS2017 style flow data.")
    X = df[FEATS].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    ok = X.notna().all(axis=1)
    skipped = int((~ok).sum())
    X = X[ok].head(5000)
    if len(X) == 0:
        raise ValueError("No usable rows found in the CSV")
    rows = (np.where(ok.values)[0][:5000] + 1)
    proba = MODEL.predict_proba(X.values.astype(np.float32))
    risk = 1 - proba[:, BEN]
    flag = risk >= THR
    atk = proba.copy()
    atk[:, BEN] = -1
    atype = np.array(CLASSES)[atk.argmax(axis=1)]
    n, nf = len(X), int(flag.sum())
    share = nf / n
    by_type = {}
    for t in atype[flag]:
        by_type[str(t)] = by_type.get(str(t), 0) + 1
    by_type = dict(sorted(by_type.items(), key=lambda kv: -kv[1]))
    level = _level(share)
    top = []
    for i in np.argsort(-risk)[:8]:
        if not flag[i]:
            break
        r = X.iloc[i]
        top.append({"row": int(rows[i]), "type": str(atype[i]), "risk": round(float(risk[i]) * 100),
                    "dest_port": int(r["Destination Port"]) if "Destination Port" in X.columns else None,
                    "fwd_packets": int(r["Total Fwd Packets"]) if "Total Fwd Packets" in X.columns else None})
    reasons = [f"{nf} of {n} flows ({share:.0%}) were flagged as suspicious."]
    for t in list(by_type)[:3]:
        reasons.append(ABOUT.get(t, t))
    if level == "Low":
        reasons = [f"{nf} of {n} flows flagged. That is within the normal false-alarm range, "
                   "because about 1-2% of normal flows are flagged by design."]
    return {"n_flows": n, "skipped_rows": skipped, "n_flagged": nf, "flagged_share": round(share, 4),
            "risk_score": min(100, int(round(share * 200))), "level": level,
            "threat_type": next(iter(by_type), None) if level != "Low" else None,
            "by_type": by_type, "top_flows": top, "reasons": reasons, "labels_in_file": labels,
            "note": "Random Forest trained on CIC-IDS2017 (one lab network, 2017). The explanation describes "
                    "the attack type, not the model's internal reasoning."}

def analyze_csv_text(text):
    if len(text) < 50:
        raise ValueError("The file looks empty")
    return analyze(pd.read_csv(io.StringIO(text), low_memory=False))

def analyze_sample(n, attack_share):
    if REPLAY is None:
        raise ValueError("Replay sample missing - run ml/build_replay.py")
    n = max(20, min(int(n), 1000))
    share = min(max(float(attack_share), 0.0), 1.0)
    k = int(round(n * share))
    ben = REPLAY[REPLAY["Label"] == "Benign"]
    att = REPLAY[REPLAY["Label"] != "Benign"]
    parts = [ben.sample(min(n - k, len(ben)))]
    if k > 0:
        parts.append(att.sample(min(k, len(att))))
    r = analyze(pd.concat(parts).sample(frac=1))
    r["note"] = ("Demo sample drawn from the benchmark's held-out test flows, not live traffic. "
                 + r["note"])
    return r