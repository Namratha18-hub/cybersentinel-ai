import io, random, tarfile
from pathlib import Path

arc = Path("data/raw/email/enron/enron_mail_20150507.tgz")
SA = Path("data/raw/email/spamassassin")
random.seed(42)
per_user, kept, seen = {}, 0, 0
out = tarfile.open(SA / "enron_sample.tar.bz2", "w:bz2")
try:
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
except EOFError:
    out.close()
    raise SystemExit("The Enron file is incomplete - download it again in Chrome")
out.close()
print("sampled", kept, "emails from", len(per_user), "people")