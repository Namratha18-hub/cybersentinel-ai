import json, joblib, numpy as np, pandas as pd
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report, roc_auc_score

SEED, TARGET_FPR = 42, 0.01
df = pd.read_pickle("data/processed/network_flows.pkl")
FEATS = [c for c in df.columns if c not in ("attack", "block")]
y, g = df["attack"].values, df["block"].values
XA = df[FEATS].values

a, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(XA, y, g))
b, c = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(XA[tmp], y[tmp], g[tmp]))
tr, va, te = a, tmp[b], tmp[c]
split_tab = pd.DataFrame({n: pd.Series(y[i]).value_counts()
                          for n, i in [("train", tr), ("val", va), ("test", te)]}).fillna(0).astype(int)
print("Flows per class in each split (split by time block):")
print(split_tab.to_string())

def run(feats, name):
    X = df[feats].values
    rf = RandomForestClassifier(n_estimators=80, min_samples_leaf=3, max_samples=0.5, n_jobs=-1,
                                random_state=SEED, class_weight="balanced_subsample")
    rf.fit(X[tr], y[tr])
    bi = list(rf.classes_).index("Benign")
    risk = lambda idx: 1 - rf.predict_proba(X[idx])[:, bi]
    rv = risk(va)
    ok = [t for t in np.linspace(0.01, 0.99, 99) if (rv[y[va] == "Benign"] >= t).mean() <= TARGET_FPR]
    thr = float(min(ok)) if ok else 0.5
    rt = risk(te); flag = rt >= thr; yt = y[te]
    rep = classification_report(yt, rf.predict(X[te]), output_dict=True, zero_division=0)
    classes = sorted(set(yt))
    out = {"variant": name, "threshold": round(thr, 3),
           "benign_false_alarm_rate": round(float(flag[yt == "Benign"].mean()), 4),
           "auc_benign_vs_attack": round(float(roc_auc_score(yt != "Benign", rt)), 4),
           "attack_detection_rate_at_threshold": {k: round(float(flag[yt == k].mean()), 4) for k in classes if k != "Benign"},
           "per_class_argmax": {k: {"precision": round(rep[k]["precision"], 3), "recall": round(rep[k]["recall"], 3),
                                    "f1": round(rep[k]["f1-score"], 3), "n_test": int((yt == k).sum())} for k in classes}}
    return rf, out

print("\nTraining Random Forest (all features) ...")
rf_all, res_all = run(FEATS, "all features")
print("Training Random Forest (without Destination Port) ...")
_, res_noport = run([f for f in FEATS if f != "Destination Port"], "without Destination Port")

print("Training Isolation Forest on benign traffic only ...")
iso = IsolationForest(n_estimators=100, random_state=SEED, n_jobs=-1)
iso.fit(XA[tr][y[tr] == "Benign"])
sc = lambda idx: -iso.score_samples(XA[idx])
thr_i = float(np.quantile(sc(va)[y[va] == "Benign"], 1 - TARGET_FPR))
st = sc(te); fl = st >= thr_i; yt = y[te]
iso_res = {"auc_benign_vs_attack": round(float(roc_auc_score(yt != "Benign", st)), 4),
           "benign_false_alarm_rate": round(float(fl[yt == "Benign"].mean()), 4),
           "attack_detection_rate": {k: round(float(fl[yt == k].mean()), 4) for k in sorted(set(yt)) if k != "Benign"}}

imp = pd.Series(rf_all.feature_importances_, index=FEATS).sort_values(ascending=False).head(8).round(3)
print("\nTop features (all-features model):")
print(imp.to_string())

summary = {"split_counts": split_tab.to_dict(), "all_features": res_all,
           "without_destination_port": res_noport, "isolation_forest": iso_res, "top_features": imp.to_dict()}
Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"model": rf_all, "features": FEATS, "threshold": res_all["threshold"]},
            "ml/models/network_model.joblib", compress=3)
json.dump(summary, open("ml/models/network_metrics.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(summary, indent=2))