from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd
from url_features_v2 import registered_domain

RAW, OUT = Path("data/raw"), Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)
SEED, MAX_PER_DOMAIN = 42, 20

f1, f2 = RAW / "phiusiil.csv", RAW / "PhiUSIIL_Phishing_URL_Dataset.csv"
df = pd.read_csv(f1) if f1.exists() else pd.read_csv(f2, usecols=["URL", "label"]).rename(columns={"URL": "url"})
df["url"] = df["url"].astype(str).str.strip()
df["label"] = 1 - df["label"]            # dataset: 1=legit, 0=phish  ->  ours: 1=phishing
print("Loaded:", len(df))

def host_of(u):
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""

df["host"] = df["url"].map(host_of)
df = df[df["url"].str.lower().str.startswith(("http://", "https://")) & df["host"].str.contains(r"\.")]
df = df.drop_duplicates(subset="url")

# one URL can't be both: drop URLs whose exact text appears with conflicting labels
conf = df.groupby("url")["label"].nunique()
df = df[~df["url"].isin(conf[conf > 1].index)]

df["reg_domain"] = df["host"].map(registered_domain)
df = df.sample(frac=1, random_state=SEED).groupby(["reg_domain", "label"]).head(MAX_PER_DOMAIN)
df["source"] = "phiusiil"

df.to_csv(OUT / "urls_v2.csv", index=False)
print("Final:", len(df)); print(df.label.value_counts())
print("Unique domains:", df.reg_domain.nunique())
print("https share  legit:", round(df[df.label==0].url.str.startswith("https").mean(), 2),
      " phishing:", round(df[df.label==1].url.str.startswith("https").mean(), 2))
print(df.sample(8, random_state=3)[["url", "label"]].to_string())