import json, joblib, numpy as np, pandas as pd
from pathlib import Path
from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
from url_features_v2 import extract_features, registered_domain

SEED = 42
df = pd.read_csv("data/processed/urls_v2.csv")
print("Extracting features for", len(df), "URLs ...")
rows, keep = [], []
for i, u in enumerate(df["url"]):
    try:
        rows.append(extract_features(u)); keep.append(i)
    except Exception:
        pass
df = df.iloc[keep].reset_index(drop=True)
X = pd.DataFrame(rows); COLS = list(X.columns)
y, groups = df["label"].values, df["reg_domain"].values

g1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
tr, tmp = next(g1.split(X, y, groups))
g2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
a, b = next(g2.split(X.iloc[tmp], y[tmp], groups[tmp]))
va, te = tmp[a], tmp[b]
print(f"train {len(tr)}  val {len(va)}  test {len(te)}  (split by domain)")

def evaluate(proba, yt, thr):
    p = (proba >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(yt, p, labels=[0, 1]).ravel()
    return {"threshold": round(float(thr), 3), "precision": round(precision_score(yt, p), 4),
            "recall": round(recall_score(yt, p), 4), "f1": round(f1_score(yt, p), 4),
            "fpr": round(fp / max(fp + tn, 1), 4), "fp": int(fp), "fn": int(fn)}

models = {
    "logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
    "random_forest": RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=SEED, class_weight="balanced"),
    "hist_gb": HistGradientBoostingClassifier(random_state=SEED),
}
val_auc = {}
for name, m in models.items():
    m.fit(X.iloc[tr], y[tr])
    val_auc[name] = roc_auc_score(y[va], m.predict_proba(X.iloc[va])[:, 1])
    print(f"{name:14s} validation AUC = {val_auc[name]:.4f}")
best = max(val_auc, key=val_auc.get); model = models[best]

# threshold chosen on validation: lowest threshold with false-positive rate <= 1%
vp = model.predict_proba(X.iloc[va])[:, 1]
ok = [t for t in np.linspace(0.05, 0.99, 95) if evaluate(vp, y[va], t)["fpr"] <= 0.01]
thr = min(ok) if ok else 0.5

tp_ = model.predict_proba(X.iloc[te])[:, 1]
internal = {"auc": round(roc_auc_score(y[te], tp_), 4),
            "default_0.5": evaluate(tp_, y[te], 0.5), "tuned": evaluate(tp_, y[te], thr)}

# ---------- external validation on data the model has never seen ----------
train_domains = set(df["reg_domain"].iloc[tr]) | set(df["reg_domain"].iloc[va])
def feats(urls):
    r, k = [], []
    for u in urls:
        try:
            r.append(extract_features(u)); k.append(u)
        except Exception:
            pass
    return pd.DataFrame(r)[COLS], k

def safe_dom(u):
    try:
        h = urlsplit(u).hostname
        return registered_domain(h.lower()) if h else None
    except ValueError:
        return None

tr_ben = pd.read_csv("data/raw/tranco.csv", header=None, names=["r", "d"], nrows=60000)
ben = ["https://" + d for d in tr_ben["d"].astype(str) if registered_domain(d.lower()) not in train_domains][:20000]
Xb, _ = feats(ben)
ext_fpr = float((model.predict_proba(Xb)[:, 1] >= thr).mean())

with open("data/raw/phishing_database.txt", errors="ignore") as f:
    lines = [l.strip() for l in f if l.lower().startswith(("http://", "https://"))]
rng = np.random.default_rng(SEED)
lines = list(rng.choice(lines, size=min(60000, len(lines)), replace=False))
phish = [u for u in lines if (safe_dom(u) or "") and safe_dom(u) not in train_domains][:20000]
Xp, _ = feats(phish)
ext_recall = float((model.predict_proba(Xp)[:, 1] >= thr).mean())

summary = {"best_model": best, "threshold": round(float(thr), 3), "internal_test": internal,
           "external": {"tranco_homepages_fpr": round(ext_fpr, 4), "n_benign": len(Xb),
                        "phishing_db_recall": round(ext_recall, 4), "n_phish": len(Xp)}}
Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"model": model, "features": COLS, "threshold": float(thr)}, "ml/models/url_model_v2.joblib")
json.dump(summary, open("ml/models/url_metrics_v2.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(summary, indent=2))