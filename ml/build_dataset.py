import re
from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd

RAW, OUT = Path("data/raw"), Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)
SEED = 42
N_BENIGN = 60_000          # top-ranked Tranco domains used as benign
MAX_PER_DOMAIN = 5         # cap per registered domain (malicious)

try:
    import tldextract
    _ext = tldextract.TLDExtract(suffix_list_urls=())   # offline, bundled list
    def reg_domain(host):
        e = _ext(host)
        return f"{e.domain}.{e.suffix}" if e.suffix else host
except Exception:
    def reg_domain(host):                                # crude fallback
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host

def parse(url):
    """Return (clean_url, host) or None if unusable."""
    url = url.strip()
    if not re.match(r"^https?://", url, re.I):
        return None
    try:
        s = urlsplit(url)
        host = (s.hostname or "").lower()
    except ValueError:
        return None
    if not host or "." not in host or len(url) > 2000:
        return None
    return f"{s.scheme.lower()}://{host}{url[len(s.scheme)+3+len(s.netloc):]}", host

def read_lines(path):
    with open(path, errors="ignore") as f:
        return [l.strip() for l in f if l.strip() and not l.startswith("#")]

rows = []

# Benign: Tranco top domains (rank,domain)
tr = pd.read_csv(RAW / "tranco.csv", header=None, names=["rank", "domain"], nrows=N_BENIGN)
for d in tr["domain"].astype(str):
    p = parse("https://" + d.lower())
    if p:
        rows.append((p[0], p[1], 0, "tranco"))

# Malicious sources
for fname, src in [("openphish.txt", "openphish"), ("phishing_database.txt", "phishing_db")]:
    f = RAW / fname
    if f.exists():
        for line in read_lines(f):
            p = parse(line)
            if p:
                rows.append((p[0], p[1], 1, src))

df = pd.DataFrame(rows, columns=["url", "host", "label", "source"])
print("Parsed:", len(df), "\n", df.groupby(["label", "source"]).size())

df["reg_domain"] = df["host"].map(reg_domain)

# Remove duplicates
df = df.drop_duplicates(subset="url")

# Remove malicious URLs sitting on domains that are in the benign list (ambiguous labels)
benign_domains = set(df.loc[df.label == 0, "reg_domain"])
df = df[~((df.label == 1) & df["reg_domain"].isin(benign_domains))]

# Cap URLs per registered domain (malicious) to stop host memorisation
mal = df[df.label == 1].sample(frac=1, random_state=SEED)
mal = mal.groupby("reg_domain").head(MAX_PER_DOMAIN)
ben = df[df.label == 0]

# Balance classes
n = min(len(ben), len(mal))
mal = mal.sample(n=n, random_state=SEED)
ben = ben.sample(n=n, random_state=SEED)

final = pd.concat([ben, mal]).sample(frac=1, random_state=SEED).reset_index(drop=True)
final.to_csv(OUT / "urls.csv", index=False)

print("\nFinal dataset:", len(final))
print(final.label.value_counts())
print("Unique registered domains:", final.reg_domain.nunique())
print(final.sample(8, random_state=1)[["url", "label", "source"]].to_string())