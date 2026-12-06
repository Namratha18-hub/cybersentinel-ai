import json, re, joblib, numpy as np, pandas as pd
from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import ComplementNB
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import f1_score, roc_auc_score, classification_report

SEED, TARGET_FPR = 42, 0.02
df = pd.read_csv("data/processed/emails.csv")
df["text"] = df["text"].astype(str)

def clean(t):
    t = re.sub(r"^(\s*(re|fw|fwd)\s*:\s*)+", "", t)          # reply prefixes
    t = re.sub(r"^\s*(\[[^\]]{1,30}\]\s*)+", "", t)           # [mailing-list] tags
    t = t.replace(">", " ")                                    # quoted-reply markers
    return re.sub(r"\s+", " ", t).strip()

T = df["text"].map(clean).values
y, g, src = df["label"].values, df["group"].values, df["source"].values
yr = df["source"].str.extract(r"nazario_(\d{4})")[0].astype(float).values

tr, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(df, y, g))
a, b = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(df.iloc[tmp], y[tmp], g[tmp]))
va, te = tmp[a], tmp[b]
print(f"train {len(tr)}  val {len(va)}  test {len(te)}  (split by subject group)")

def fit_vec(texts):
    v = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=200000,
                        sublinear_tf=True, dtype=np.float32)
    return v, v.fit_transform(texts)

def risk(m, X):                      # risk = 1 - P(ham)
    return 1 - m.predict_proba(X)[:, list(m.classes_).index("ham")]

def rate(flag, mask):
    return round(float(flag[mask].mean()), 4) if mask.sum() else None

def pick_thr(r, is_ham):
    ok = [t for t in np.linspace(0.05, 0.99, 95) if (r[is_ham] >= t).mean() <= TARGET_FPR]
    return float(min(ok)) if ok else 0.5

vec, Xtr = fit_vec(T[tr])
Xva, Xte = vec.transform(T[va]), vec.transform(T[te])
models = {"naive_bayes": ComplementNB(alpha=0.3),
          "logreg": LogisticRegression(max_iter=400, class_weight="balanced", C=5)}
val_f1 = {}
for name, m in models.items():
    m.fit(Xtr, y[tr])
    val_f1[name] = f1_score(y[va], m.predict(Xva), average="macro")
    print(f"{name:12s} validation macro-F1 = {val_f1[name]:.4f}")
best = max(val_f1, key=val_f1.get); model = models[best]
print("Best:", best)

thr = pick_thr(risk(model, Xva), y[va] == "ham")
rt = risk(model, Xte); flag = rt >= thr; yt, st = y[te], src[te]
print("\nPer-class report on TEST:")
print(classification_report(yt, model.predict(Xte), digits=3))
test = {"threshold": round(thr, 3), "auc_ham_vs_rest": round(roc_auc_score(yt != "ham", rt), 4),
        "ham_fpr_overall": rate(flag, yt == "ham"),
        "ham_fpr_by_source": {s: rate(flag, st == s) for s in sorted(set(st[yt == "ham"]))},
        "recall_spam": rate(flag, yt == "spam"), "recall_phishing": rate(flag, yt == "phishing"),
        "test_counts": {k: int((yt == k).sum()) for k in ["ham", "spam", "phishing"]}}

# ---- what did the model learn? (shortcut check) ----
lr = models["logreg"]; terms = np.array(vec.get_feature_names_out())
print("Top words per class (logistic regression):")
for i, c in enumerate(lr.classes_):
    print(f"  {c:9s}:", ", ".join(terms[np.argsort(lr.coef_[i])[-15:][::-1]]))

# ---- era test: train on phishing from 2018-2021, test on 2022-2024 ----
phish = y == "phishing"
late = phish & (yr >= 2022)
etr = np.array([i for i in tr if not late[i]])
tg = set(g[etr])
late_idx = np.array([i for i in np.where(late)[0] if g[i] not in tg])
early_te = np.array([i for i in te if phish[i] and yr[i] <= 2021])
v2, X2 = fit_vec(T[etr])
m2 = LogisticRegression(max_iter=400, class_weight="balanced", C=5).fit(X2, y[etr])
thr2 = pick_thr(risk(m2, v2.transform(T[va])), y[va] == "ham")
ham_te = np.array([i for i in te if y[i] == "ham"])
era = {"threshold": round(thr2, 3),
       "ham_fpr": round(float((risk(m2, v2.transform(T[ham_te])) >= thr2).mean()), 4),
       "recall_same_era_phishing_2018_2021": round(float((risk(m2, v2.transform(T[early_te])) >= thr2).mean()), 4),
       "n_same_era": int(len(early_te)),
       "recall_later_era_phishing_2022_2024": round(float((risk(m2, v2.transform(T[late_idx])) >= thr2).mean()), 4),
       "n_later_era": int(len(late_idx))}

summary = {"best_model": best, "val_macro_f1": {k: round(v, 4) for k, v in val_f1.items()},
           "test": test, "era_test": era}
Path("ml/models").mkdir(parents=True, exist_ok=True)
joblib.dump({"vectorizer": vec, "model": model, "threshold": thr, "classes": list(model.classes_)},
            "ml/models/email_model.joblib")
json.dump(summary, open("ml/models/email_metrics.json", "w"), indent=2)
print("\n=== SUMMARY (copy everything below) ===")
print(json.dumps(summary, indent=2))