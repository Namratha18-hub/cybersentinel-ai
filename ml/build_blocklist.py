from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd
from url_features_v2 import registered_domain

RAW, OUT = Path("data/raw"), Path("data/processed")
top = set(pd.read_csv(RAW / "tranco.csv", header=None, names=["r", "d"], nrows=100000)["d"].astype(str).str.lower())
hosts = set()
for fname in ["phishing_database.txt", "openphish.txt"]:
    p = RAW / fname
    if not p.exists():
        continue
    for line in open(p, errors="ignore"):
        line = line.strip()
        if not line.lower().startswith(("http://", "https://")):
            continue
        try:
            h = (urlsplit(line).hostname or "").lower()
        except ValueError:
            continue
        if h.startswith("www."):
            h = h[4:]
        if "." in h and registered_domain(h) not in top:     # never blocklist top-100k sites
            hosts.add(h)
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "blocklist_hosts.txt").write_text("\n".join(sorted(hosts)), encoding="utf-8")
print("blocklist hosts:", len(hosts))