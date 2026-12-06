import joblib, numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from url_features_v2 import extract_features

M = joblib.load("ml/models/url_model_combined.joblib")
model, COLS, thr = M["model"], M["features"], M["threshold"]

def risk(X):
    return 1 - model.predict_proba(X)[:, list(model.classes_).index("benign")]

def feats(urls):
    r, k = [], []
    for i, u in enumerate(urls):
        try:
            r.append(extract_features(u)); k.append(i)
        except Exception:
            pass
    return pd.DataFrame(r)[COLS], np.array(k)

comb = pd.read_csv("data/processed/urls_combined.csv")
ph = pd.read_csv("data/processed/urls_v2.csv")                  # PhiUSIIL, 1 = phishing
ph = ph[~ph["reg_domain"].isin(set(comb["reg_domain"]))]
ph = ph.groupby("label", group_keys=False).sample(n=4000, random_state=1)
Xp, k = feats(ph["url"].tolist())
ph = ph.iloc[k].reset_index(drop=True)
ph["risk"] = risk(Xp)
legit, phish = ph["label"] == 0, ph["label"] == 1

print("PhiUSIIL cross-dataset AUC:", round(roc_auc_score(ph["label"], ph["risk"]), 4))
print("median risk  legit:", round(ph.loc[legit, "risk"].median(), 3),
      " phishing:", round(ph.loc[phish, "risk"].median(), 3), " threshold:", round(thr, 3))

cb = comb[comb["type"] == "benign"].sample(4000, random_state=1)
Xb, _ = feats(cb["url"].tolist())
show = ["host_len", "domain_len", "num_dots", "num_hyphens", "host_digits", "domain_entropy",
        "vowel_ratio", "url_len", "path_len", "num_subdomains", "suspicious_tld"]
print("\nMedian feature values:")
print(pd.DataFrame({"phiusiil_legit": Xp[legit][show].median(),
                    "train_benign": Xb[show].median(),
                    "phiusiil_phish": Xp[phish][show].median()}).round(2))

ph["url"] = ph["url"].str[:90]
print("\nRandom PhiUSIIL legitimate URLs:"); print(ph[legit].url.sample(10, random_state=2).to_string(index=False))
print("\nLegit URLs rated riskiest:"); print(ph[legit].nlargest(10, "risk")[["url", "risk"]].round(2).to_string(index=False))
print("\nPhishing URLs rated safest:"); print(ph[phish].nsmallest(10, "risk")[["url", "risk"]].round(2).to_string(index=False))
print("\nTop model features:")
print(pd.Series(model.feature_importances_, index=COLS).sort_values(ascending=False).head(10).round(3))