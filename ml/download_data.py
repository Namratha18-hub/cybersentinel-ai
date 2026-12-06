import io, os, zipfile, urllib.request
from pathlib import Path

RAW = Path("data/raw")
RAW.mkdir(parents=True, exist_ok=True)
HEADERS = {"User-Agent": "Mozilla/5.0 (CyberSentinel research project)"}

def fetch(url):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=180) as r:
        return r.read()

def save(name, url):
    try:
        data = fetch(url)
        (RAW / name).write_bytes(data)
        print(f"{name} OK ({len(data)/1024:.0f} KB)")
    except Exception as e:
        print(f"{name} FAILED: {e}")

# Benign (already downloaded earlier, skipped if present)
if not (RAW / "tranco.csv").exists():
    data = fetch("https://tranco-list.eu/top-1m.csv.zip")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        (RAW / "tranco.csv").write_bytes(z.read(z.namelist()[0]))
    print("tranco.csv OK")

# Phishing
save("openphish.txt", "https://openphish.com/feed.txt")
save("phishing_database.txt",
     "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt")

# Malware (needs Auth-Key)
key = os.environ.get("URLHAUS_AUTH_KEY")
if key:
    save("urlhaus.csv", f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv")
else:
    print("urlhaus.csv SKIPPED: set $env:URLHAUS_AUTH_KEY first")