def normalize(url: str) -> str:
    """Scheme, leading www. and a lone trailing slash carry no signal, only dataset style."""
    s = url.strip().split("://", 1)[-1].lower()
    if s.startswith("www."):
        s = s[4:]
    if s.endswith("/") and s.count("/") == 1:
        s = s[:-1]
    return s