"""Offline URL analysis. The target URL is never visited."""
import ipaddress
import re
from urllib.parse import urlsplit

# Official domains per brand. Add the banks and services your users rely on.
BRANDS = {
    "paypal": {"paypal.com"}, "google": {"google.com", "google.co.in"},
    "facebook": {"facebook.com"}, "instagram": {"instagram.com"},
    "microsoft": {"microsoft.com"}, "apple": {"apple.com"},
    "amazon": {"amazon.com", "amazon.in"}, "netflix": {"netflix.com"},
    "paytm": {"paytm.com"}, "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"}, "onlinesbi": {"onlinesbi.sbi"},
    "esewa": {"esewa.com.np"}, "khalti": {"khalti.com"},
}
OFFICIAL = set().union(*BRANDS.values())
TWO_LEVEL = {"com.np", "org.np", "gov.np", "co.in", "org.in", "gov.in", "co.uk", "com.au"}
RISKY_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "mov", "work", "buzz", "rest"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "confirm",
            "password", "banking", "kyc", "reward", "free", "unlock", "suspend")


def one_edit(a, b):
    """True if a and b differ by one insert, delete, replace or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        swapped = a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]
        return a[i + 1:] == b[i + 1:] or swapped
    short, long = sorted((a, b), key=len)
    return short[i:] == long[i + 1:]


def parse(url):
    url = url.strip().replace("\\", "/")
    has_scheme = "://" in url
    p = urlsplit(url if has_scheme else "http://" + url)
    host = (p.hostname or "").rstrip(".")
    if p.scheme not in ("http", "https") or "." not in host and ":" not in host:
        raise ValueError("Enter a valid web address, such as https://example.com")
    if any(c.isspace() for c in host):
        raise ValueError("The domain cannot contain spaces")
    port = p.port  # raises ValueError for a bad port
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+))*", host))
    labels = host.split(".")
    size = 3 if ".".join(labels[-2:]) in TWO_LEVEL else 2
    domain = host if is_ip else ".".join(labels[-size:])
    sub = "" if is_ip else ".".join(labels[:-size])
    return url, p, has_scheme, host, port, is_ip, domain, sub


def analyze(raw):
    url, p, has_scheme, host, port, is_ip, domain, sub = parse(raw)
    reasons = []

    def flag(points, text):
        reasons.append({"points": points, "text": text})

    official = domain in OFFICIAL
    name = domain.split(".")[0]

    if has_scheme and p.scheme == "http":
        flag(15, "Uses HTTP, so data sent to the site is not encrypted")
    if is_ip:
        flag(35, "Uses a raw IP address instead of a domain name")
    if "@" in p.netloc:
        flag(35, f"Text before '@' is a decoy. The real destination is {host}")
    if "xn--" in host or not host.isascii():
        flag(30, "Domain uses international characters that can imitate other letters")

    if not official and not is_ip:
        tokens = re.split(r"[.-]", host)
        for brand in BRANDS:
            if brand in tokens or (len(brand) >= 5 and brand in host):
                flag(40, f"Mentions '{brand}' but is not on its listed official domain")
                break
        else:
            norm = name.translate(str.maketrans("0135", "oles")).replace("rn", "m")
            for brand in BRANDS:
                if len(brand) >= 5 and (norm == brand != name or one_edit(name, brand)):
                    flag(45, f"'{name}' looks like a misspelling of '{brand}'")
                    break

    if domain in SHORTENERS:
        flag(25, "Link shortener hides the final destination")
    if domain.rsplit(".", 1)[-1] in RISKY_TLDS:
        flag(20, "Domain ending is often abused for scams")
    if sub and len(sub.split(".")) >= 3:
        flag(15, "Has an unusually large number of subdomains")
    if host.count("-") >= 2:
        flag(10, "Domain contains several hyphens")
    if not is_ip and sum(c.isdigit() for c in name) >= 4:
        flag(10, "Domain name contains many digits")
    if port not in (None, 80, 443):
        flag(15, f"Uses the unusual port {port}")
    if len(url) > 90:
        flag(10, "URL is very long, which can hide the real domain")
    if not official:
        found = [k for k in KEYWORDS if k in (host + p.path + p.query).lower()]
        if found:
            flag(min(8 * len(found), 24), "Contains pressure or login words: " + ", ".join(found))
    if "//" in p.path or re.search(r"=https?(:|%3a)", p.query, re.I):
        flag(10, "Contains a possible redirect to another address")
    if re.search(r"\.(exe|apk|scr|bat|msi|js)$", p.path, re.I):
        flag(30, "Links directly to a file that can run on your device")
    if url.count("%") >= 4:
        flag(10, "Heavy percent-encoding can disguise content")

    reasons.sort(key=lambda r: -r["points"])
    return {
        "score": min(sum(r["points"] for r in reasons), 100),
        "reasons": reasons,
        "parts": {"scheme": p.scheme if has_scheme else "", "subdomain": sub,
                  "domain": domain, "path": p.path + ("?" + p.query if p.query else "")},
    }
