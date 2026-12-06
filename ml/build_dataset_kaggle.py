from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd
from url_features_v2 import registered_domain

RAW, OUT = Path("data/raw"), Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)
SEED, MAX_PER_DOMAIN = 42, 20

df = pd.read_csv(RAW / "malicious_phish.csv")
df.columns = [c.strip().lower() for c in df.columns]
df["url"] = df["url"].astype(str).str.strip()
df["type"] = df["type"].astype(str).str.strip().str.lower()
print("Loaded:", len(df)); print(df["type"].value_counts())

# Diagnostic: many URLs in this dataset have no http:// prefix, and that can leak the label
df["had_scheme"] = df["url"].str.lower().str.startswith(("http://", "https://"))
print("\nShare of URLs already starting with http(s):// by class")
print(df.groupby("type")["had_scheme"].mean().round(3))
df["url"] = df["url"].where(df["had_scheme"], "http://" + df["url"])

def host_of(u):
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""

df["host"] = df["url"].map(host_of)
df = df[df["host"].str.contains(r"\.", regex=True)]
n0 = len(df)
df = df.drop_duplicates(subset="url")
print("\nExact duplicates removed:", n0 - len(df))

# the same URL text with two different labels is unusable
conf = df.groupby("url")["type"].nunique()
df = df[~df["url"].isin(conf[conf > 1].index)]

df["reg_domain"] = df["host"].map(registered_domain)
df = (df.sample(frac=1, random_state=SEED)
        .groupby(["reg_domain", "type"]).head(MAX_PER_DOMAIN))
df["source"] = "kaggle_malicious_urls"
df["is_malicious"] = (df["type"] != "benign").astype(int)

df.to_csv(OUT / "urls_kaggle.csv", index=False)
print("\nFinal:", len(df), " unique domains:", df["reg_domain"].nunique())
print(df["type"].value_counts())
for t, g in df.groupby("type"):
    print(f"\n--- {t} ---"); print(g["url"].sample(3, random_state=1).to_string(index=False))