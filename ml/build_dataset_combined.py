from pathlib import Path
from urllib.parse import urlsplit
import numpy as np, pandas as pd
from url_features_v2 import registered_domain

RAW, OUT = Path("data/raw"), Path("data/processed")
SEED, Q = 42, 0.40            # Q = target share of bare-domain URLs in each group
rng = np.random.default_rng(SEED)

def host_of(u):
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""

def has_path(u):
    try:
        s = urlsplit(u)
    except ValueError:
        return False
    return not (s.path in ("", "/") and not s.query)

# 1. Kaggle (benign, phishing, malware, defacement)
k = pd.read_csv(OUT / "urls_kaggle.csv", usecols=["url", "type", "reg_domain"])
k["source"] = "kaggle"

# 2. Tranco homepages -> extra benign
tr = pd.read_csv(RAW / "tranco.csv", header=None, names=["rank", "d"], nrows=100000)
t = pd.DataFrame({"url": "https://" + tr["d"].astype(str).str.lower()})
t["type"], t["source"] = "benign", "tranco"

# 3. Phishing.Database -> extra phishing
with open(RAW / "phishing_database.txt", errors="ignore") as f:
    lines = [l.strip() for l in f if l.lower().startswith(("http://", "https://"))]
lines = list(rng.choice(lines, size=min(150000, len(lines)), replace=False))
p = pd.DataFrame({"url": lines})
p["type"], p["source"] = "phishing", "phishing_db"

extra = pd.concat([t, p], ignore_index=True)
extra["host"] = extra["url"].map(host_of)
extra = extra[extra["host"].str.contains(r"\.", regex=True)]
extra["reg_domain"] = extra["host"].map(registered_domain)
# noise control: drop phishing_db URLs on domains that are in the Tranco top list
tranco_dom = set(extra.loc[extra.source == "tranco", "reg_domain"])
extra = extra[~((extra.source == "phishing_db") & extra["reg_domain"].isin(tranco_dom))]
extra = extra.sample(frac=1, random_state=SEED).groupby(["reg_domain", "type"]).head(5)

df = pd.concat([k, extra[["url", "type", "reg_domain", "source"]]], ignore_index=True)
df = df.drop_duplicates(subset="url")
conf = df.groupby("url")["type"].nunique()
df = df[~df["url"].isin(conf[conf > 1].index)]

df["bare"] = ~df["url"].map(has_path)
df["grp"] = np.where(df["type"] == "benign", "benign", "malicious")
print("Bare-domain share BEFORE matching:"); print(df.groupby("grp")["bare"].mean().round(3))
print(df.groupby("type")["bare"].mean().round(3))

def match(g):
    B, P = g[g.bare], g[~g.bare]
    if len(B) / len(g) > Q:
        B = B.sample(n=int(Q / (1 - Q) * len(P)), random_state=SEED)
    else:
        P = P.sample(n=int((1 - Q) / Q * len(B)), random_state=SEED)
    return pd.concat([B, P])

df = pd.concat([match(g) for _, g in df.groupby("grp")])
print("\nBare-domain share AFTER matching:"); print(df.groupby("grp")["bare"].mean().round(3))
df = df.sample(frac=1, random_state=SEED)[["url", "type", "reg_domain", "source"]]
df.to_csv(OUT / "urls_combined.csv", index=False)
print("\nFinal:", len(df), " unique domains:", df["reg_domain"].nunique())
print(df.groupby(["type", "source"]).size())