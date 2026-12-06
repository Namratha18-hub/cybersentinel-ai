import json, random, sys, time, urllib.request
import pandas as pd

API = "http://127.0.0.1:8000/scan/url"
df = pd.read_csv("data/processed/urls_combined.csv", usecols=["url", "type"])
ben = df[df.type == "benign"]["url"].tolist()
mal = df[df.type != "benign"]["url"].tolist()
delay = float(sys.argv[1]) if len(sys.argv) > 1 else 2.0
print(f"Sending a scan every {delay}s. Press Ctrl+C to stop.")
n = 0
while True:
    url = random.choice(mal if random.random() < 0.3 else ben)
    body = json.dumps({"url": url}).encode()
    req = urllib.request.Request(API, data=body, headers={"Content-Type": "application/json"})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=20))
        n += 1
        print(f"{n:4d} {r['level']:8s} {r['risk_score']:3d}  {url[:70]}")
    except Exception as e:
        print("skipped:", e)
    time.sleep(delay)