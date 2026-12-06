import io, random, tarfile, urllib.request
from pathlib import Path

URL = "https://www.cs.cmu.edu/~enron/enron_mail_20150507.tar.gz"
D = Path("data/raw/email/enron"); D.mkdir(parents=True, exist_ok=True)
SA = Path("data/raw/email/spamassassin")
arc = D / "enron_mail_20150507.tgz"
random.seed(42)

def download():
    req = urllib.request.Request(URL, headers={"User-Agent": "Mozilla/5.0 (CyberSentinel research project)"})
    with urllib.request.urlopen(req, timeout=120) as r, open(arc, "wb") as f:
        total = int(r.headers.get("Content-Length", 0))
        print(f"size on server: {total >> 20} MB")
        done = 0
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if done // (100 << 20) != (done - len(chunk)) // (100 << 20):
                print(f"  {done >> 20} MB downloaded")
    if total and done != total:
        raise IOError(f"incomplete download: got {done} of {total} bytes")

for attempt in range(1, 4):
    try:
        print("download attempt", attempt)
        download()
        break
    except Exception as e:
        print("failed:", e)
        if arc.exists():
            arc.unlink()
else:
    raise SystemExit("Enron download failed after 3 attempts - send me the message above")

print("download complete, sampling emails ...")
per_user, kept, seen = {}, 0, 0
out = tarfile.open(SA / "enron_sample.tar.bz2", "w:bz2")
with tarfile.open(arc, "r:gz") as tf:
    for m in tf:
        if not m.isfile():
            continue
        seen += 1
        if seen % 100000 == 0:
            print(f"  scanned {seen} files, kept {kept}")
        parts = m.name.split("/")
        if len(parts) < 4:
            continue
        user = parts[1]
        if random.random() > 0.02 or per_user.get(user, 0) >= 45:
            continue
        data = tf.extractfile(m).read(200000)
        ti = tarfile.TarInfo(f"enron/{user}/{kept}")
        ti.size = len(data)
        out.addfile(ti, io.BytesIO(data))
        per_user[user] = per_user.get(user, 0) + 1
        kept += 1
out.close()
print("sampled", kept, "emails from", len(per_user), "people")
arc.unlink()