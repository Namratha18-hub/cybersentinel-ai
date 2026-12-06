import json
import joblib
import pandas as pd
from pathlib import Path
from sklearn.model_selection import GroupShuffleSplit
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (precision_score, recall_score, f1_score,
                             roc_auc_score, confusion_matrix)
from url_features import extract_features

SEED = 42
df = pd.read_csv("data/processed/urls.csv")
print("Extracting features...")
X = pd.DataFrame([extract_features(u) for u in df["url"]])
y = df["label"].values
groups = df["reg_domain"].values
X.assign(label=y).to_csv("data/processed/url_features.csv", index=False)

# 70 / 15 / 15 split, grouped by registered domain
g1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED)
tr, tmp = next(g1.split(X, y, groups))
g2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED)
va_i, te_i = next(g2.split(X.iloc[tmp], y[tmp], groups[tmp]))
va, te = tmp[va_i], tmp[te_i]
print(f"train {len(tr)}  val {len(va)}  test {len(te)}")

def metrics(model, idx):
    p = model.predict(X.iloc[idx])
    proba = model.predict_proba(X.iloc[idx])[:, 1]
    tn, fp, fn, tp = confusion_matrix(y[idx], p).ravel()
    return {"precision": precision_score(y[idx], p), "recall": recall_score(y[idx], p),
            "f1": f1_score(y[idx], p), "roc_auc": roc_auc_score(y[idx], proba),
            "false_positive_rate": fp / (fp + tn), "tn": int(tn), "fp": int(fp),
            "fn": int(fn), "tp": int(tp)}

models = {
    "logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced")),
    "random_forest": RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=SEED, class_weight="balanced"),
    "hist_gb": HistGradientBoostingClassifier(random_state=SEED),
}

val_scores = {}
for name, m in models.items():
    m.fit(X.iloc[tr], y[tr])
    val_scores[name] = metrics(m, va)
    s = val_scores[name]
    print(f"{name:14s} val  P={s['precision']:.3f} R={s['recall']:.3f} F1={s['f1']:.3f} "
          f"AUC={s['roc_auc']:.3f} FPR={s['false_positive_rate']:.3f}")

best = max(val_scores, key=lambda k: val_scores[k]["f1"])
print("\nBest on validation:", best)
model = models[best]

# Test set touched once, with the chosen model only
test = metrics(model, te)
print("TEST:", json.dumps(test, indent=2))

# Recall per malicious source on the test set
te_df = df.iloc[te].copy()
te_df["pred"] = model.predict(X.iloc[te])
for src, g in te_df[te_df.label == 1].groupby("source"):
    print(f"recall on {src}: {(g.pred == 1).mean():.3f} (n={len(g)})")

Path("ml/models").mkdir(exist_ok=True, parents=True)
joblib.dump({"model": model, "features": list(X.columns)}, "ml/models/url_model.joblib")
json.dump({"best": best, "validation": val_scores, "test": test},
          open("ml/models/url_metrics.json", "w"), indent=2)
print("Saved ml/models/url_model.joblib")