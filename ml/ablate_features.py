import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import roc_auc_score
from url_features_v2 import extract_features

SEED = 42
comb = pd.read_csv("data/processed/urls_combined.csv").sample(120000, random_state=SEED).reset_index(drop=True)
comb["y"] = (comb["type"] != "benign").astype(int)
ph = pd.read_csv("data/processed/urls_v2.csv")
ph = ph[~ph["reg_domain"].isin(set(comb["reg_domain"]))]
ph = ph.groupby("label", group_keys=False).sample(n=5000, random_state=SEED).reset_index(drop=True)

def norm(u):                      # drop a lone trailing slash: https://x.com/ -> https://x.com
    return u[:-1] if u.endswith("/") and u.count("/") == 3 else u

def feats(urls):
    r, k = [], []
    for i, u in enumerate(urls):
        try:
            r.append(extract_features(u)); k.append(i)
        except Exception:
            pass
    return pd.DataFrame(r), np.array(k)

print("Extracting features (a few minutes) ...")
Xr, kr = feats(comb["url"].tolist())                        # raw URLs
Xn, kn = feats([norm(u) for u in comb["url"]])              # slash-normalised
Pn, kp = feats([norm(u) for u in ph["url"]])
Pr, kq = feats(ph["url"].tolist())
assert len(kr) == len(kn) == len(comb)
y, grp = comb["y"].values, comb["reg_domain"].values
yp = ph["label"].values[kp]

HOST = ["host_len", "domain_len", "tld_len", "num_dots", "num_hyphens", "host_digits", "num_subdomains",
        "longest_label", "domain_entropy", "vowel_ratio", "is_ip", "has_punycode", "suspicious_tld",
        "host_keywords", "sub_keywords"]
PATH_CONTENT = ["query_len", "num_params", "path_digits", "path_special", "percent_enc",
                "path_keywords", "risky_ext", "has_at", "double_slash_in_path"]
ALL = list(Xn.columns)

tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED).split(Xn, y, grp))

def run(name, Xtr_src, cols, Xph_src):
    m = RandomForestClassifier(n_estimators=150, min_samples_leaf=3, n_jobs=-1,
                               class_weight="balanced_subsample", random_state=SEED)
    m.fit(Xtr_src.iloc[tr][cols], y[tr])
    a = roc_auc_score(y[te], m.predict_proba(Xtr_src.iloc[te][cols])[:, 1])
    b = roc_auc_score(yp, m.predict_proba(Xph_src[cols])[:, 1])
    print(f"{name:28s} own-test AUC = {a:.3f}   PhiUSIIL AUC = {b:.3f}")

print()
run("all features, raw URLs", Xr, ALL, Pr.iloc[kp] if len(Pr) != len(kp) else Pr)
run("all features, slash fixed", Xn, ALL, Pn)
run("host features only", Xn, HOST, Pn)
run("host + path content", Xn, HOST + PATH_CONTENT, Pn)
print("\n(AUC 0.5 = random guessing; below 0.5 = ranking inverted)")