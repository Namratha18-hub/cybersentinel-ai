import json, re, numpy as np, pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import f1_score

SEED, TARGET_FPR = 42, 0.02
df = pd.read_csv("data/processed/emails.csv")
df["text"] = df["text"].astype(str)
y, src = df["label"].values, df["source"].values
is_en = df["source"].str.contains("enron").values
print("Enron emails in dataset:", int(is_en.sum()))

FP = re.compile(r"\b(monkey|jose|nbsp|emailaddr|enron|ect|hou|mailman|wrote|spamassassin|sightings|razor|spambayes|listinfo|sourceforge|ximian|forwarded)\b")
CSS = re.compile(r"\b(px|font|style|color|width|height|padding|margin|border|display|table|td|tr|div|span|class|href|rgb|arial|helvetica|sans|serif|bgcolor|align|webkit|important|body|html|img|src|alt|amp|quot)\b")

def clean(t):
    t = re.sub(r"^(\s*(re|fw|fwd)\s*:\s*)+", "", t)
    t = re.sub(r"^\s*(\[[^\]]{1,30}\]\s*)+", "", t)
    t = t.replace(">", " ")
    return re.sub(r"\s+", " ", t).strip()

def clean_masked(t):
    t = clean(t)
    t = re.sub(r"&#?\w+;?", " ", t)
    t = re.sub(r"\{[^}]*\}", " ", t)
    t = FP.sub(" ", t)
    t = CSS.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()

def run(cleaner, name, show_words=False):
    T = df["text"].map(cleaner).values
    pool = np.where(~is_en)[0]
    sub = df.iloc[pool]
    a, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(sub, sub["label"], sub["group"]))
    b, c = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(
        sub.iloc[tmp], sub["label"].iloc[tmp], sub["group"].iloc[tmp]))
    tr, va, te = pool[a], pool[tmp[b]], pool[tmp[c]]
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=200000, sublinear_tf=True, dtype=np.float32)
    m = LogisticRegression(max_iter=400, class_weight="balanced", C=5).fit(vec.fit_transform(T[tr]), y[tr])
    hi = list(m.classes_).index("ham")
    risk = lambda idx: 1 - m.predict_proba(vec.transform(T[idx]))[:, hi]
    rv = risk(va); hv = y[va] == "ham"
    ok = [t for t in np.linspace(0.05, 0.99, 95) if (rv[hv] >= t).mean() <= TARGET_FPR]
    thr = float(min(ok)) if ok else 0.5
    flag = risk(te) >= thr; yt, st = y[te], src[te]
    f = lambda mask: round(float(flag[mask].mean()), 4) if mask.sum() else None
    out = {"variant": name,
           "macro_f1_test": round(f1_score(yt, m.predict(vec.transform(T[te])), average="macro"), 4),
           "ham_fpr_all": f(yt == "ham"), "hard_ham_fpr": f(st == "sa_hard_ham"),
           "n_hard_ham_test": int((st == "sa_hard_ham").sum()),
           "recall_spam": f(yt == "spam"), "recall_phishing": f(yt == "phishing")}
    if is_en.any():
        ei = np.where(is_en)[0]
        out["ENRON_fpr_unseen_corpus"] = round(float((risk(ei) >= thr).mean()), 4)
        out["n_enron"] = int(len(ei))
    if show_words:
        terms = np.array(vec.get_feature_names_out())
        print("\nTop words after masking:")
        for i, cl in enumerate(m.classes_):
            print(f"  {cl:9s}:", ", ".join(terms[np.argsort(m.coef_[i])[-15:][::-1]]))
    return out

res = [run(clean, "original (corpus fingerprints left in)"),
       run(clean_masked, "masked (fingerprints + HTML/CSS removed)", show_words=True)]
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(res, indent=2))
json.dump(res, open("ml/models/email_ablation.json", "w"), indent=2)