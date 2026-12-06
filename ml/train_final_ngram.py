import json, joblib, numpy as np, pandas as pd
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import roc_auc_score, classification_report
from url_text import normalize

SEED, TARGET_FPR = 42, 0.02
comb = pd.read_csv("data/processed/urls_combined.csv")
phi = pd.read_csv("data/processed/urls_v2.csv", usecols=["url", "label", "reg_domain"])
phi["type"] = np.where(phi["label"] == 1, "phishing", "benign")
phi["source"] = "phiusiil"
phi = phi.drop(columns="label")

def fit_vec(texts):
    v = TfidfVectorizer(analyzer="char", ngram_range=(2, 4), min_df=5,
                        max_features=300000, sublinear_tf=True, dtype=np.float32)
    return v, v.fit_transform(texts)

def pick_threshold(score, is_benign):
    for t in np.linspace(0.05, 0.99, 95):          # lowest threshold meeting the FPR target
        if (score[is_benign] >= t).mean() <= TARGET_FPR:
            return float(t)
    return 0.99

# ================= A. train on our sources, test on an unseen dataset =================
print("== A. Unseen-dataset test (PhiUSIIL is NOT used for training) ==")
T = comb["url"].map(normalize).values
y = (comb["type"] != "benign").astype(int).values
tr, va = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
              .split(T, y, comb["reg_domain"].values))
vec, Xtr = fit_vec(T[tr])
clf = LogisticRegression(max_iter=200, class_weight="balanced").fit(Xtr, y[tr])
pv = clf.predict_proba(vec.transform(T[va]))[:, 1]
thrA = pick_threshold(pv, y[va] == 0)

pa = phi[~phi["reg_domain"].isin(set(comb["reg_domain"]))]
n = int(min(20000, pa["type"].value_counts().min()))
pa = pa.groupby("type", group_keys=False).sample(n=n, random_state=SEED)
ya = (pa["type"] != "benign").astype(int).values
sa = clf.predict_proba(vec.transform(pa["url"].map(normalize).values))[:, 1]
A = {"own_val_auc": round(roc_auc_score(y[va], pv), 4), "threshold": round(thrA, 3),
     "phiusiil_auc": round(roc_auc_score(ya, sa), 4),
     "phiusiil_fpr_on_legit": round(float((sa[ya == 0] >= thrA).mean()), 4),
     "phiusiil_recall_on_phishing": round(float((sa[ya == 1] >= thrA).mean()), 4), "n_each": n}
print(json.dumps(A, indent=2))

# ================= B. final model on all sources =================
print("\n== B. Final model (all sources), split by domain ==")
cap = int(min(60000, phi["type"].value_counts().min()))
phi_b = phi.groupby("type", group_keys=False).sample(n=cap, random_state=SEED)
pool = pd.concat([comb[["url", "type", "reg_domain", "source"]], phi_b], ignore_index=True)
pool["t"] = pool["url"].map(normalize)
pool["y"] = (pool["type"] != "benign").astype(int)
pool = pool[pool.groupby("t")["y"].transform("nunique") == 1].drop_duplicates(subset="t")
pool = pool.reset_index(drop=True)
print(len(pool), "URLs;", pool["reg_domain"].nunique(), "domains")

g = pool["reg_domain"].values
tr, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(pool, pool["y"], g))
a, b = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(pool.iloc[tmp], pool["y"].iloc[tmp], g[tmp]))
va, te = tmp[a], tmp[b]
yb, typ, src, T = pool["y"].values, pool["type"].values, pool["source"].values, pool["t"].values

vec, Xtr = fit_vec(T[tr])
risk = LogisticRegression(max_iter=200, class_weight="balanced").fit(Xtr, yb[tr])
thr = pick_threshold(risk.predict_proba(vec.transform(T[va]))[:, 1], yb[va] == 0)

mal_tr = np.where(yb[tr] == 1)[0]
type_model = LogisticRegression(max_iter=300, class_weight="balanced").fit(Xtr[mal_tr], typ[tr][mal_tr])

Xte = vec.transform(T[te]); pt = risk.predict_proba(Xte)[:, 1]; flag = pt >= thr
yt, tt, st = yb[te], typ[te], src[te]
test = {"auc": round(roc_auc_score(yt, pt), 4), "threshold": round(thr, 3),
        "benign_fpr_overall": round(float(flag[yt == 0].mean()), 4),
        "benign_fpr_by_source": {s: round(float(flag[(yt == 0) & (st == s)].mean()), 4)
                                 for s in sorted(set(st[yt == 0]))},
        "recall_by_type_and_source": {f"{t}/{s}": round(float(flag[(tt == t) & (st == s)].mean()), 4)
                                      for t in ["phishing", "malware", "defacement"] for s in sorted(set(st))
                                      if ((tt == t) & (st == s)).sum() > 100}}
mal_te = np.where(yt == 1)[0]
print("\nThreat-type model on malicious TEST URLs:")
print(classification_report(tt[mal_te], type_model.predict(Xte[mal_te]), digits=3))

summary = {"A_unseen_dataset": A, "B_final_test": test}
Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"vectorizer": vec, "risk_model": risk, "type_model": type_model,
             "threshold": thr}, "ml/models/url_model_final.joblib")
json.dump(summary, open("ml/models/url_metrics_final.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(summary, indent=2))