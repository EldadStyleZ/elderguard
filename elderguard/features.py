"""Turn a URL into the 30 numeric features the model was trained on."""

import math
import re
from urllib.parse import urlparse

import tldextract

from .reference import TLD_RISK, PHISHING_KEYWORDS, BRANDS

REDIRECT_PARAMS = ["redirect", "url", "next", "goto", "return"]


def shannon_entropy(s):
    # higher = more random looking (auto-generated phishing domains score high)
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 2)


def vowel_ratio(s):
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return 0.0
    return sum(c in "aeiou" for c in s) / len(letters)


def longest_consonant_run(s):
    return max((len(part) for part in re.split(r"[aeiou]", s.lower())), default=0)


def levenshtein(a, b):
    # edit distance between two strings
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        cur = [i + 1]
        for j, cb in enumerate(b):
            cur.append(min(prev[j + 1] + 1, cur[j] + 1, prev[j] + (ca != cb)))
        prev = cur
    return prev[-1]


def nearest_brand_distance(domain):
    if not domain:
        return 999
    return min(levenshtein(domain, brand) for brand in BRANDS)


def is_ip(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host)) or host.count(":") >= 2


def extract(url):
    """Return a dict of {feature_name: value} for one URL."""
    parsed = urlparse(url)
    ext = tldextract.extract(url)

    host = parsed.netloc.lower()
    domain = ext.domain.lower()
    subdomain = ext.subdomain.lower()
    tld = ext.suffix.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_path = path + query

    f = {}

    # domain shape
    f["domain_length"] = len(host)
    f["dot_count"] = host.count(".")
    f["hyphen_count"] = host.count("-")
    f["underscore_count"] = host.count("_")
    f["digit_count"] = sum(c.isdigit() for c in domain)
    f["digit_ratio"] = f["digit_count"] / len(domain) if domain else 0
    f["subdomain_count"] = len(subdomain.split(".")) if subdomain else 0
    f["tld_risk"] = TLD_RISK.get(tld, 30)
    f["has_ip_address"] = int(is_ip(host))
    f["domain_entropy"] = shannon_entropy(domain)
    f["vowel_ratio"] = vowel_ratio(domain)
    f["longest_consonant_seq"] = longest_consonant_run(domain)

    # path and query
    f["path_length"] = len(path)
    f["path_directory_count"] = len([p for p in path.split("/") if p])
    f["query_param_count"] = len(query.split("&")) if query else 0
    f["phishing_keyword_count"] = sum(k in full_path for k in PHISHING_KEYWORDS)
    f["has_redirect_param"] = int(any(p in query for p in REDIRECT_PARAMS))

    # protocol and port
    f["has_https"] = int(parsed.scheme == "https")
    port = parsed.port
    f["has_nonstandard_port"] = int(bool(port) and port not in (80, 443))
    f["port_number"] = port if port else (443 if f["has_https"] else 80)

    # brand impersonation
    f["brand_in_subdomain"] = int(any(b in subdomain and b not in domain for b in BRANDS))
    f["brand_in_path"] = int(any(b in full_path and b not in domain for b in BRANDS))
    f["min_brand_distance"] = nearest_brand_distance(domain)

    # structure
    f["url_length"] = len(url)
    specials = sum(1 for c in url if not c.isalnum() and c not in ":/.")
    f["special_char_ratio"] = specials / len(url) if url else 0
    f["has_at_symbol"] = int("@" in url)
    f["has_double_slash"] = int("//" in path)

    # extra heuristics
    f["has_prefix_suffix_hyphen"] = int(domain.startswith("-") or domain.endswith("-"))
    f["has_consecutive_dots"] = int(".." in host)
    f["suspicious_tld_combo"] = int(host.count(".") > 2 and ".com" in host[:-4])

    return f
