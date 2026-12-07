import json, re, joblib, numpy as np, pandas as pd
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import f1_score

SEED, TARGET_FPR = 42, 0.02
df = pd.read_csv("data/processed/emails.csv")
df["text"] = df["text"].astype(str)
y, src = df["label"].values, df["source"].values
is_en = df["source"].str.startswith("enron:").values
if not is_en.any():
    raise SystemExit("No per-person Enron sources found - the build script patch did not apply")

def clean(t):
    t = re.sub(r"^(\s*(re|fw|fwd)\s*:\s*)+", "", t)
    t = re.sub(r"^\s*(\[[^\]]{1,30}\]\s*)+", "", t)
    t = t.replace(">", " ")
    return re.sub(r"\s+", " ", t).strip()

FP = re.compile(r"\b(enron|ect|hou|houston|corp|eott|monkey|jose|nbsp|emailaddr|mailman|wrote|spamassassin|sightings|razor|spambayes|listinfo|sourceforge|ximian|forwarded)\b")
CSS = re.compile(r"\b(px|font|style|color|width|height|padding|margin|border|display|table|td|tr|div|span|class|href|rgb|arial|helvetica|sans|serif|bgcolor|align|webkit|important|body|html|img|src|alt|amp|quot)\b")

def clean_masked(t):
    t = clean(t)
    t = re.sub(r"&#?\w+;?", " ", t)
    t = re.sub(r"\{[^}]*\}", " ", t)
    t = FP.sub(" ", t)
    t = CSS.sub(" ", t)
    return re.sub(r"\s+", " ", t).strip()

T = df["text"].map(clean_masked).values

people = np.array(sorted(set(src[is_en])))
np.random.default_rng(SEED).shuffle(people)
k = len(people)
test_p = set(people[: int(0.2 * k)])
val_p = set(people[int(0.2 * k): int(0.3 * k)])

idx = np.arange(len(df))
oth = idx[~is_en]
sub = df.iloc[oth]
a, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(sub, sub["label"], sub["group"]))
b, c = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(
    sub.iloc[tmp], sub["label"].iloc[tmp], sub["group"].iloc[tmp]))
tr, va, te = list(oth[a]), list(oth[tmp[b]]), list(oth[tmp[c]])
for i in idx[is_en]:
    s = src[i]
    (te if s in test_p else va if s in val_p else tr).append(i)
tr, va, te = np.array(tr), np.array(va), np.array(te)
print("train", len(tr), " val", len(va), " test", len(te), " | Enron people in test:", len(test_p))

vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=200000, sublinear_tf=True, dtype=np.float32)
m = LogisticRegression(max_iter=400, class_weight="balanced", C=5).fit(vec.fit_transform(T[tr]), y[tr])
hi = list(m.classes_).index("ham")
risk = lambda ix: 1 - m.predict_proba(vec.transform(T[ix]))[:, hi]

rv = risk(va)
hv = y[va] == "ham"
ok = [t for t in np.linspace(0.05, 0.99, 95) if (rv[hv] >= t).mean() <= TARGET_FPR]
thr = float(min(ok)) if ok else 0.5

flag = risk(te) >= thr
yt, st = y[te], src[te]
f = lambda mask: round(float(flag[mask].mean()), 4) if mask.sum() else None
en_te = np.array([s.startswith("enron:") for s in st])
res = {"threshold": round(thr, 3),
       "macro_f1_test": round(f1_score(yt, m.predict(vec.transform(T[te])), average="macro"), 4),
       "ham_fpr_all": f(yt == "ham"),
       "ENRON_unseen_people_fpr": f(en_te), "n_enron_test_emails": int(en_te.sum()),
       "n_enron_test_people": len(test_p),
       "hard_ham_fpr": f(st == "sa_hard_ham"), "n_hard_ham": int((st == "sa_hard_ham").sum()),
       "easy_ham_fpr": f(np.array([s.startswith("sa_easy") for s in st])),
       "recall_spam": f(yt == "spam"), "recall_phishing": f(yt == "phishing")}

terms = np.array(vec.get_feature_names_out())
print("\nTop words per class:")
for i, cl in enumerate(m.classes_):
    print(f"  {cl:9s}:", ", ".join(terms[np.argsort(m.coef_[i])[-15:][::-1]]))

Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"vectorizer": vec, "model": m, "threshold": thr, "classes": list(m.classes_)},
            "ml/models/email_model_masked.joblib")
json.dump(res, open("ml/models/email_metrics_masked.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(res, indent=2))