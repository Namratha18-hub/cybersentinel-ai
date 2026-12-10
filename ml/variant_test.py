import json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

RAW = Path("data/raw/network")
SEED, BLOCK, TARGET_FPR = 42, 2000, 0.01
rng = np.random.default_rng(SEED)

FAMILY = {"DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS",
          "DDoS": "DDoS", "PortScan": "PortScan", "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
          "Web Attack Brute Force": "WebAttack", "Web Attack XSS": "WebAttack", "Bot": "Bot", "Benign": "Benign"}
FOLDS = ["DoS Hulk", "DoS GoldenEye", "DoS slowloris", "DoS Slowhttptest", "FTP-Patator", "SSH-Patator",
         "Web Attack Brute Force", "Web Attack XSS", "DDoS", "PortScan", "Bot"]


def variant(lbl):
    l = str(lbl).lower()
    if "benign" in l: return "Benign"
    if "ddos" in l: return "DDoS"
    if "hulk" in l: return "DoS Hulk"
    if "goldeneye" in l: return "DoS GoldenEye"
    if "slowloris" in l: return "DoS slowloris"
    if "slowhttptest" in l: return "DoS Slowhttptest"
    if "portscan" in l: return "PortScan"
    if "ftp-patator" in l: return "FTP-Patator"
    if "ssh-patator" in l: return "SSH-Patator"
    if "web attack" in l and "brute" in l: return "Web Attack Brute Force"
    if "web attack" in l and "xss" in l: return "Web Attack XSS"
    if l.strip() == "bot": return "Bot"
    return "Other"


parts = []
for fi, f in enumerate(sorted(RAW.glob("*.csv"))):
    d = pd.read_csv(f, encoding="latin-1", low_memory=False)
    d.columns = d.columns.str.strip()
    d = d.loc[:, ~d.columns.str.endswith(".1")]
    d["var"] = d["Label"].astype(str).str.strip().map(variant).values
    d["block"] = fi * 100000 + np.arange(len(d)) // BLOCK
    feats = [c for c in d.columns if c not in ("Label", "var", "block")]
    d[feats] = d[feats].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    d = d.dropna(subset=feats).drop_duplicates(subset=feats)
    d = d[d["var"] != "Other"]
    keep = (d["var"] != "Benign") | (rng.random(len(d)) < 0.2)
    d = d[keep].drop(columns="Label")
    d[feats] = d[feats].astype(np.float32)
    parts.append(d)
    print(f"{f.name[:45]:45s} kept {len(d):7d}")
df = pd.concat(parts, ignore_index=True)
FEATS = [c for c in df.columns if c not in ("var", "block")]
print("\nFlows per attack type:")
print(df["var"].value_counts().to_string())

ben = df[df["var"] == "Benign"]
blocks = np.array(sorted(ben["block"].unique()))
rng.shuffle(blocks)
nb = len(blocks)
b_tr = ben[ben["block"].isin(blocks[: int(0.70 * nb)])]
b_va = ben[ben["block"].isin(blocks[int(0.70 * nb): int(0.85 * nb)])]
b_te = ben[ben["block"].isin(blocks[int(0.85 * nb):])]
b_tr = b_tr.sample(min(len(b_tr), 120000), random_state=SEED)
b_te = b_te.sample(min(len(b_te), 60000), random_state=SEED)

results = []
for held in FOLDS:
    att = df[(df["var"] != "Benign") & (df["var"] != held)]
    att_tr = pd.concat([g.sample(min(len(g), 15000), random_state=SEED) for _, g in att.groupby("var")])
    tr = pd.concat([b_tr, att_tr])
    y = tr["var"].map(FAMILY).values
    rf = RandomForestClassifier(n_estimators=40, min_samples_leaf=3, max_samples=0.5, n_jobs=-1,
                                random_state=SEED, class_weight="balanced_subsample")
    rf.fit(tr[FEATS].values, y)
    bi = list(rf.classes_).index("Benign")

    def risk(X):
        return 1 - rf.predict_proba(X)[:, bi]

    thr = float(np.quantile(risk(b_va[FEATS].values), 1 - TARGET_FPR))
    h = df[df["var"] == held]
    h = h.sample(min(len(h), 30000), random_state=SEED)
    Xh = h[FEATS].values
    rh = risk(Xh)
    pred = pd.Series(rf.predict(Xh))
    top = pred.value_counts()
    others = [v for v in FAMILY if FAMILY[v] == FAMILY[held] and v not in (held, "Benign")]
    results.append({"held_out": held,
                    "kind": "unseen variant of a known family" if others else "entirely new attack family",
                    "n_test": int(len(h)),
                    "detected": round(float((rh > thr).mean()), 4),
                    "benign_false_alarm": round(float((risk(b_te[FEATS].values) > thr).mean()), 4),
                    "most_common_label": str(top.index[0]),
                    "share_with_that_label": round(float(top.iloc[0] / len(pred)), 3)})
    print(f"{held:24s} detected {results[-1]['detected']:.3f}   benign false alarms {results[-1]['benign_false_alarm']:.3f}")

res = pd.DataFrame(results)
Path("ml/models").mkdir(parents=True, exist_ok=True)
res.to_json("ml/models/variant_test.json", orient="records", indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(res.to_string(index=False))