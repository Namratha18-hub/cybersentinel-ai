from pathlib import Path
from ucimlrepo import fetch_ucirepo

Path("data/raw").mkdir(parents=True, exist_ok=True)
d = fetch_ucirepo(id=967)                      # PhiUSIIL Phishing URL dataset
df = d.data.features[["URL"]].copy()
df["label"] = d.data.targets.iloc[:, 0].values  # 1 = legitimate, 0 = phishing
df = df.rename(columns={"URL": "url"})
df.to_csv("data/raw/phiusiil.csv", index=False)
print(len(df), "rows saved")
print(df.label.value_counts())
print(df.sample(6, random_state=1).to_string())