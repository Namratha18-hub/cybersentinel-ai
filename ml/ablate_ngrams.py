import numpy as np, pandas as pd
from urllib.parse import urlsplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import roc_auc_score

SEED = 42
comb = pd.read_csv("data/processed/urls_combined.csv").sample(120000, random_state=SEED).reset_index(drop=True)
comb["y"] = (comb["type"] != "benign").astype(int)
ph = pd.read_csv("data/processed/urls_v2.csv")
ph = ph[~ph["reg_domain"].isin(set(comb["reg_domain"]))]
ph = ph.groupby("label", group_keys=False).sample(n=5000, random_state=SEED).reset_index(drop=True)

def host(u):
    try:
        h = (urlsplit(u).hostname or "").lower()
    except ValueError:
        h = ""
    return h[4:] if h.startswith("www.") else h

def body(u):                       # no scheme, no www., no lone trailing slash
    s = u.split("://", 1)[-1].lower()
    if s.startswith("www."):
        s = s[4:]
    return s[:-1] if s.endswith("/") and s.count("/") == 1 else s

tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
              .split(comb, comb["y"], comb["reg_domain"]))
y, yp = comb["y"].values, ph["label"].values

def run(name, f):
    T, P = comb["url"].map(f).values, ph["url"].map(f).values
    vec = TfidfVectorizer(analyzer="char", ngram_range=(2, 4), min_df=5,
                          max_features=300000, sublinear_tf=True)
    A = vec.fit_transform(T[tr])
    m = LogisticRegression(max_iter=300, class_weight="balanced").fit(A, y[tr])
    a = roc_auc_score(y[te], m.predict_proba(vec.transform(T[te]))[:, 1])
    b = roc_auc_score(yp, m.predict_proba(vec.transform(P))[:, 1])
    print(f"{name:26s} own-test AUC = {a:.3f}   PhiUSIIL AUC = {b:.3f}")

run("n-grams on host only", host)
run("n-grams on whole URL", body)