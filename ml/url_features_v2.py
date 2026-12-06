import math, re
from collections import Counter
from urllib.parse import urlsplit
import tldextract

_ext = tldextract.TLDExtract(suffix_list_urls=())   # offline
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "bank", "paypal",
            "confirm", "support", "wallet", "password", "webmail", "billing", "invoice", "auth"]
SUSPICIOUS_TLDS = {"top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "cc", "click", "live",
                   "buzz", "site", "online", "shop", "work", "rest", "cfd", "sbs"}
RISKY_EXT = {"php", "exe", "zip", "html", "htm", "asp", "aspx", "js", "cgi", "jsp"}
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())

def registered_domain(host):
    e = _ext(host)
    return f"{e.domain}.{e.suffix}" if e.suffix else host

def extract_features(url):
    s = urlsplit(url)
    host = (s.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path, query = s.path or "", s.query or ""
    e = _ext(host)
    sub, domain, tld = e.subdomain, e.domain, e.suffix
    rest = (path + ("?" + query if query else "")).lower()
    body = url[len(s.scheme) + 3:]                      # URL without scheme
    last = path.rsplit("/", 1)[-1]
    ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
    letters = [c for c in domain if c.isalpha()]
    return {
        "host_len": len(host), "domain_len": len(domain), "tld_len": len(tld),
        "num_dots": host.count("."), "num_hyphens": host.count("-"),
        "host_digits": sum(c.isdigit() for c in host),
        "num_subdomains": len(sub.split(".")) if sub else 0,
        "longest_label": max(len(x) for x in host.split(".")) if host else 0,
        "domain_entropy": entropy(domain),
        "vowel_ratio": sum(c in "aeiou" for c in letters) / max(len(letters), 1),
        "is_ip": int(bool(IP_RE.match(host))), "has_punycode": int("xn--" in host),
        "suspicious_tld": int(tld.split(".")[-1] in SUSPICIOUS_TLDS),
        "host_keywords": sum(k in host for k in KEYWORDS),
        "sub_keywords": int(any(k in sub for k in KEYWORDS)),
        "url_len": len(body), "path_len": len(path), "path_depth": path.count("/"),
        "query_len": len(query), "num_params": (query.count("&") + 1) if query else 0,
        "path_digits": sum(c.isdigit() for c in path),
        "path_special": sum(c in "-_%=~+" for c in rest),
        "path_entropy": entropy(path), "percent_enc": body.count("%"),
        "path_keywords": sum(k in rest for k in KEYWORDS),
        "risky_ext": int(ext in RISKY_EXT), "has_at": int("@" in s.netloc),
        "double_slash_in_path": int("//" in path),
        "digit_ratio": sum(c.isdigit() for c in body) / max(len(body), 1),
    }