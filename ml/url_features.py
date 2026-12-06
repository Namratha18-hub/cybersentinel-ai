import math, re
from collections import Counter
from urllib.parse import urlsplit
import tldextract

_ext = tldextract.TLDExtract(suffix_list_urls=())   # offline
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "bank",
            "paypal", "confirm", "support", "wallet", "password", "webmail", "billing"]
SUSPICIOUS_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "cc", "click",
                   "live", "buzz", "site", "online", "shop", "work", "rest", "cfd", "sbs"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())

def extract_features(url):
    host = (urlsplit(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    e = _ext(host)
    domain, sub, tld = e.domain, e.subdomain, e.suffix
    is_ip = int(bool(IP_RE.match(host)))
    labels = host.split(".")
    letters = [ch for ch in domain if ch.isalpha()]
    return {
        "host_len": len(host),
        "domain_len": len(domain),
        "tld_len": len(tld),
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "num_digits": sum(ch.isdigit() for ch in host),
        "digit_ratio": sum(ch.isdigit() for ch in host) / max(len(host), 1),
        "num_subdomains": len(sub.split(".")) if sub else 0,
        "longest_label": max(len(l) for l in labels),
        "domain_entropy": entropy(domain),
        "vowel_ratio": sum(ch in "aeiou" for ch in letters) / max(len(letters), 1),
        "is_ip": is_ip,
        "has_punycode": int("xn--" in host),
        "suspicious_tld": int(tld.split(".")[-1] in SUSPICIOUS_TLDS),
        "keyword_count": sum(k in host for k in KEYWORDS),
        "keyword_in_subdomain": int(any(k in sub for k in KEYWORDS)),
    }