import numpy as np, pandas as pd
from pathlib import Path

RAW, OUT = Path("data/raw/network"), Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)
SEED, BLOCK = 42, 2000
BENIGN_KEEP, ATTACK_CAP, BENIGN_P = 350000, 100000, 0.2
rng = np.random.default_rng(SEED)

def group(lbl):
    l = str(lbl).lower()
    if "benign" in l: return "Benign"
    if "ddos" in l: return "DDoS"
    if "dos" in l: return "DoS"
    if "portscan" in l: return "PortScan"
    if "patator" in l: return "BruteForce"
    if "web attack" in l: return "WebAttack"
    if l.strip() == "bot": return "Bot"
    return "Other"

files = sorted(RAW.glob("*.csv"))
print("CSV files found:", len(files))
parts, raw_counts = [], {}
for fi, f in enumerate(files):
    d = pd.read_csv(f, encoding="latin-1", low_memory=False)
    d.columns = d.columns.str.strip()
    d = d.loc[:, ~d.columns.str.endswith(".1")]
    d["Label"] = d["Label"].astype(str).str.strip()
    for k, v in d["Label"].value_counts().items():
        raw_counts[k] = raw_counts.get(k, 0) + int(v)
    d["attack"] = d["Label"].map(group)
    d["block"] = fi * 100000 + np.arange(len(d)) // BLOCK
    feats = [c for c in d.columns if c not in ("Label", "attack", "block")]
    d[feats] = d[feats].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    n0 = len(d)
    d = d.dropna(subset=feats)
    n1 = len(d)
    d = d.drop_duplicates(subset=feats)
    keep = (d["attack"] != "Benign") | (rng.random(len(d)) < BENIGN_P)
    d = d[keep].drop(columns="Label")
    d[feats] = d[feats].astype(np.float32)
    print(f"{f.name[:45]:45s} rows {n0:7d} -> clean {n1:7d} -> unique+kept {len(d):7d}")
    parts.append(d)

df = pd.concat(parts, ignore_index=True)
print("\nRaw labels in the files:")
print(pd.Series(raw_counts).sort_values(ascending=False).to_string())
print("\nAfter cleaning, grouped:")
print(df["attack"].value_counts().to_string())
df = df[df["attack"] != "Other"]
ben = df[df["attack"] == "Benign"]
if len(ben) > BENIGN_KEEP:
    ben = ben.sample(BENIGN_KEEP, random_state=SEED)
att = pd.concat([g.sample(min(len(g), ATTACK_CAP), random_state=SEED)
                 for _, g in df[df["attack"] != "Benign"].groupby("attack")])
final = pd.concat([ben, att]).sort_values("block").reset_index(drop=True)
final.to_pickle(OUT / "network_flows.pkl")
print("\nFinal dataset:", len(final), "flows,", final.shape[1] - 2, "features")
print(final.groupby("attack").agg(flows=("block", "size"), time_blocks=("block", "nunique")).to_string())
print("\nInfiltration and Heartbleed are dropped (only dozens of flows).")