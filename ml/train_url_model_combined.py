import json, joblib, numpy as np, pandas as pd
from pathlib import Path
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import f1_score, classification_report
from url_features_v2 import extract_features

SEED, TARGET_FPR = 42, 0.02      # max share of benign URLs we allow to be flagged
df = pd.read_csv("data/processed/urls_combined.csv")
print("Extracting features for", len(df), "URLs (a few minutes) ...")
rows, keep = [], []
for i, u in enumerate(df["url"]):
    try:
        rows.append(extract_features(u)); keep.append(i)
    except Exception:
        pass
df = df.iloc[keep].reset_index(drop=True)
X = pd.DataFrame(rows); COLS = list(X.columns)
y, groups = df["type"].values, df["reg_domain"].values

# 70 / 15 / 15 split by registered domain
g1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
tr, tmp = next(g1.split(X, y, groups))
g2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
a, b = next(g2.split(X.iloc[tmp], y[tmp], groups[tmp]))
va, te = tmp[a], tmp[b]
print(f"train {len(tr)}  val {len(va)}  test {len(te)}  (split by domain)")

def risk(model, Xs):
    """risk score = 1 - P(benign)"""
    return 1 - model.predict_proba(Xs)[:, list(model.classes_).index("benign")]

def rate(flag, mask):
    return round(float(flag[mask].mean()), 4) if mask.sum() else None

models = {
    "logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=300, class_weight="balanced")),
    "random_forest": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1,
                                            random_state=SEED, class_weight="balanced_subsample"),
    "hist_gb": HistGradientBoostingClassifier(random_state=SEED, class_weight="balanced"),
}
val_f1 = {}
for name, m in models.items():
    m.fit(X.iloc[tr], y[tr])
    val_f1[name] = f1_score(y[va], m.predict(X.iloc[va]), average="macro")
    print(f"{name:14s} validation macro-F1 = {val_f1[name]:.4f}")
best = max(val_f1, key=val_f1.get); model = models[best]
print("Best:", best)

# threshold on validation: lowest risk threshold that flags <= TARGET_FPR of benign URLs
vr, vb = risk(model, X.iloc[va]), (y[va] == "benign")
ok = [t for t in np.linspace(0.05, 0.99, 95) if (vr[vb] >= t).mean() <= TARGET_FPR]
thr = float(min(ok)) if ok else 0.5

# ---- test set (used once) ----
print("\nPer-class report on TEST (argmax of 4 classes):")
print(classification_report(y[te], model.predict(X.iloc[te]), digits=3))
tr_risk, yt = risk(model, X.iloc[te]), y[te]
flag, tb = tr_risk >= thr, (yt == "benign")
bare = np.array([(lambda s: s.path in ("", "/") and not s.query)(urlsplit(u))
                 for u in df["url"].iloc[te]])
test = {"threshold": round(thr, 3),
        "benign_fpr": rate(flag, tb),
        "benign_fpr_bare_domain": rate(flag, tb & bare),
        "benign_fpr_with_path": rate(flag, tb & ~bare),
        "recall_by_type": {t: rate(flag, yt == t) for t in sorted(set(yt)) if t != "benign"},
        "phishing_recall_bare_domain": rate(flag, (yt == "phishing") & bare),
        "phishing_recall_with_path": rate(flag, (yt == "phishing") & ~bare)}

# ---- cross-dataset check: PhiUSIIL (never used for training) ----
def feats(urls):
    r, k = [], []
    for i, u in enumerate(urls):
        try:
            r.append(extract_features(u)); k.append(i)
        except Exception:
            pass
    return pd.DataFrame(r)[COLS], np.array(k)

cross = None
if Path("data/processed/urls_v2.csv").exists():
    train_dom = set(df["reg_domain"].iloc[np.concatenate([tr, va])])
    ph = pd.read_csv("data/processed/urls_v2.csv")
    ph = ph[~ph["reg_domain"].isin(train_dom)]
    n = min(20000, int(ph["label"].value_counts().min()))
    ph = ph.groupby("label", group_keys=False).sample(n=n, random_state=SEED).reset_index(drop=True)
    Xe, k = feats(ph["url"].tolist())
    lab = ph["label"].values[k]                     # 1 = phishing, 0 = legitimate
    fe = risk(model, Xe) >= thr
    cross = {"dataset": "PhiUSIIL", "n_legit": int((lab == 0).sum()), "fpr_on_legit": rate(fe, lab == 0),
             "n_phish": int((lab == 1).sum()), "recall_on_phishing": rate(fe, lab == 1)}

summary = {"best_model": best, "val_macro_f1": {k_: round(v, 4) for k_, v in val_f1.items()},
           "test": test, "cross_dataset": cross}
Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"model": model, "features": COLS, "threshold": thr,
             "classes": list(model.classes_)}, "ml/models/url_model_combined.joblib")
json.dump(summary, open("ml/models/url_metrics_combined.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(summary, indent=2))
