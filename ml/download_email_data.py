import urllib.request
from pathlib import Path

BASE = "https://spamassassin.apache.org/old/publiccorpus/"
FILES = ["20030228_easy_ham.tar.bz2", "20030228_easy_ham_2.tar.bz2", "20030228_hard_ham.tar.bz2",
         "20030228_spam.tar.bz2", "20030228_spam_2.tar.bz2"]
D = Path("data/raw/email/spamassassin")
D.mkdir(parents=True, exist_ok=True)
for f in FILES:
    try:
        req = urllib.request.Request(BASE + f, headers={"User-Agent": "Mozilla/5.0 (CyberSentinel research project)"})
        data = urllib.request.urlopen(req, timeout=120).read()
        (D / f).write_bytes(data)
        print(f, "OK", len(data) // 1024, "KB")
    except Exception as e:
        print(f, "FAILED:", e)