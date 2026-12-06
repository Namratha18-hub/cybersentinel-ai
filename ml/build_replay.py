import numpy as np, pandas as pd
from sklearn.model_selection import GroupShuffleSplit

SEED = 42
df = pd.read_pickle("data/processed/network_flows.pkl")
y, g = df["attack"].values, df["block"].values
XA = df.drop(columns=["attack", "block"]).values
a, tmp = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SEED).split(XA, y, g))
b, c = next(GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=SEED).split(XA[tmp], y[tmp], g[tmp]))
te = df.iloc[tmp[c]]
parts = [te[te["attack"] == "Benign"].sample(2400, random_state=SEED)]
for k, grp in te[te["attack"] != "Benign"].groupby("attack"):
    parts.append(grp.sample(min(len(grp), 150), random_state=SEED))
out = pd.concat(parts).sample(frac=1, random_state=SEED).drop(columns="block").rename(columns={"attack": "Label"})
out.to_csv("data/processed/network_replay.csv", index=False)
print("replay file:", len(out), "flows", out["Label"].value_counts().to_dict())