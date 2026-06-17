"""Rule-based checks. Each returns a Check the report can show."""

from urllib.parse import urlparse

import tldextract

from .check import Check
from .features import levenshtein, is_ip
from .reference import SUSPICIOUS_TLDS, SHORTENERS, PHISHING_KEYWORDS, BRANDS


def check_https(url):
    if url.lower().startswith("https://"):
        return Check("Secure connection", "pass", "Uses encrypted HTTPS.")
    return Check("Secure connection", "fail", "Uses plain HTTP - data can be read in transit.")


def check_ip_host(url):
    host = urlparse(url).hostname or ""
    if is_ip(host):
        return Check("Domain name", "fail", "Uses a raw IP address instead of a domain name.")
    return Check("Domain name", "pass", "Uses a normal domain name.")


def check_tld(url):
    tld = tldextract.extract(url).suffix.lower()
    if not tld:
        return Check("Domain ending", "pass", "No standard domain ending to score.")
    if tld.split(".")[-1] in SUSPICIOUS_TLDS:
        return Check("Domain ending", "fail", f"Ends in .{tld}, a cheap TLD common in phishing.")
    return Check("Domain ending", "pass", f"Ends in .{tld}.")


def check_shortener(url):
    host = (urlparse(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host in SHORTENERS:
        return Check("URL shortener", "warn", f"{host} hides the real destination.")
    return Check("URL shortener", "pass", "Not a shortened link.")


def check_homograph(url):
    host = (urlparse(url).hostname or "").lower()
    if host.startswith("xn--") or ".xn--" in host:
        return Check("Look-alike domain", "fail", "Uses punycode - often hides a fake domain.")
    if any(ord(c) > 127 for c in host):
        return Check("Look-alike domain", "fail", "Mixes non-Latin letters to imitate a real brand.")
    return Check("Look-alike domain", "pass", "No character tricks detected.")


def check_typosquatting(url):
    domain = tldextract.extract(url).domain.lower()
    for brand in BRANDS:
        d = levenshtein(domain, brand)
        if d == 0:
            break  # it is the real brand name
        if d <= 2:
            return Check("Typosquatting", "fail", f'"{domain}" is one or two letters off "{brand}".')
    return Check("Typosquatting", "pass", "Domain does not mimic a known brand.")


def check_keywords(url):
    path = (urlparse(url).path + urlparse(url).query).lower()
    hits = [k for k in PHISHING_KEYWORDS if k in path]
    if len(hits) >= 2:
        return Check("Suspicious words", "warn", "Path pushes urgency: " + ", ".join(hits[:4]) + ".")
    return Check("Suspicious words", "pass", "No pushy login/verify wording.")


# All rule checks, run in order.
RULES = [
    check_https,
    check_ip_host,
    check_tld,
    check_shortener,
    check_homograph,
    check_typosquatting,
    check_keywords,
]


def run(url):
    return [rule(url) for rule in RULES]
