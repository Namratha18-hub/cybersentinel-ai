import email, hashlib, re, tarfile, warnings
from email import policy
from email.header import decode_header, make_header
from email.utils import parseaddr
from pathlib import Path
import pandas as pd
from bs4 import BeautifulSoup

warnings.filterwarnings("ignore")
RAW, OUT = Path("data/raw/email"), Path("data/processed")
OUT.mkdir(parents=True, exist_ok=True)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
MAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
HTML_RE = re.compile(r"<\s*(html|body|div|table|p|a|br|span|img|font)\b", re.I)

def dom(addr):
    a = parseaddr(str(addr or ""))[1].lower()
    return a.split("@")[-1] if "@" in a else ""

def dec(s):
    try:
        return str(make_header(decode_header(str(s))))
    except Exception:
        return str(s)

def finish(subject, body, html_raw, f="", r="", n_att=0):
    if not body and html_raw:
        body = BeautifulSoup(html_raw[:200000], "html.parser").get_text(" ")
    links = list(dict.fromkeys(URL_RE.findall(html_raw) + URL_RE.findall(body)))
    t = (subject + "\n" + body)[:6000].lower()
    t = MAIL_RE.sub(" emailaddr ", t)           # addresses could leak the label
    t = re.sub(r"\d", "0", t)                   # era control: years, dates and numbers
    t = re.sub(r"\s+", " ", t).strip()
    key = re.sub(r"[^a-z]+", "", subject.lower())[:60] or re.sub(r"[^a-z]+", "", t)[:60]
    return {"text": t, "group": hashlib.md5(key.encode()).hexdigest(), "from_domain": f,
            "reply_to_mismatch": int(bool(f and r and f != r)), "n_links": len(links),
            "has_html": int(bool(html_raw)), "n_attach": n_att, "urls": " ".join(links[:30])}

def parse(raw):
    msg = email.message_from_bytes(raw, policy=policy.default)
    subject = dec(msg.get("subject", "") or "")
    plain, html, n_att = [], [], 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_filename():
            n_att += 1
            continue
        ct = part.get_content_type()
        if ct not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except Exception:
            continue
        (plain if ct == "text/plain" else html).append(str(body))
    return finish(subject, "\n".join(plain), "\n".join(html)[:200000],
                  dom(msg.get("from")), dom(msg.get("reply-to")), n_att)

rows = []
def add(d, label, source):
    if len(d["text"]) >= 20:
        d.update(label=label, source=source)
        rows.append(d)

# ---- SpamAssassin (ham and spam) ----
for tp in sorted((RAW / "spamassassin").glob("*.tar.bz2")):
    group = re.sub(r"^\d+_", "", tp.name.replace(".tar.bz2", ""))
    label = "spam" if group.startswith("spam") else "ham"
    with tarfile.open(tp, "r:bz2") as tf:
        for m in tf:
            if m.isfile() and not m.name.endswith("cmds"):
                try:
                    add(parse(tf.extractfile(m).read()), label, ("enron:" + m.name.split("/")[1]) if group == "enron_sample" else "sa_" + group)
                except Exception:
                    pass
    print("read", tp.name, "->", len(rows), "emails so far")

# ---- Nazario phishing (CSV: File, Subject, Body, type) ----
skipped = 0
for p in sorted((RAW / "nazario").glob("*.csv")):
    d = pd.read_csv(p)
    for _, r in d.iterrows():
        subj = dec("" if pd.isna(r["Subject"]) else r["Subject"])
        body = "" if pd.isna(r["Body"]) else str(r["Body"])
        if ("dont delete this message" in re.sub(r"[^a-z ]", "", subj.lower())
                or "internal format of your mail folder" in body.lower()):
            skipped += 1                          # mbox folder placeholder, not an email
            continue
        year = re.search(r"(\d{4})", str(r["File"]))
        src = "nazario_" + (year.group(1) if year else "x")
        if HTML_RE.search(body):
            add(finish(subj, "", body[:200000]), "phishing", src)
        else:
            add(finish(subj, body, ""), "phishing", src)
    print("read", p.name, "->", len(rows), "emails so far; folder placeholders skipped:", skipped)

df = pd.DataFrame(rows)
df["key"] = df["text"].map(lambda t: hashlib.md5(re.sub(r"[^a-z]+", "", t)[:1500].encode()).hexdigest())
n0 = len(df)
df = df[df.groupby("key")["label"].transform("nunique") == 1].drop_duplicates("key")
print("\nDuplicates / conflicting copies removed:", n0 - len(df))
df = df.drop(columns="key")
df.to_csv(OUT / "emails.csv", index=False)

print("\nFinal:", len(df)); print(df.groupby(["label", "source"]).size())
df["len"] = df["text"].str.len()
print("\nPer class (median text length, share with HTML, mean links):")
print(df.groupby("label").agg(median_len=("len", "median"), html=("has_html", "mean"),
                              links=("n_links", "mean")).round(3))
print("\nERA NOTE: phishing = 2018-2024, SpamAssassin ham/spam = 2002-2005 (digits are masked).")
for lab, g in df.groupby("label"):
    print("\n---", lab, "---")
    for t in g["text"].sample(min(3, len(g)), random_state=1):
        print("  ", t[:100])