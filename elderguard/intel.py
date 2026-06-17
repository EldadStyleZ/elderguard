"""Optional online checks. They only run if an API key is set in the
environment, so the app works fully offline by default."""

import os

import requests

from .check import Check

TIMEOUT = 6


def safe_browsing(url):
    # Google's database of known phishing/malware sites.
    key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return Check("Google Safe Browsing", "skip", "Not run (no API key set).")
    body = {
        "client": {"clientId": "elderguard", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": key}, json=body, timeout=TIMEOUT,
        )
        matches = r.json().get("matches", [])
        if matches:
            kinds = ", ".join(sorted({m["threatType"].lower().replace("_", " ") for m in matches}))
            return Check("Google Safe Browsing", "fail", f"Flagged by Google: {kinds}.")
        return Check("Google Safe Browsing", "pass", "Not in Google's threat database.")
    except requests.RequestException:
        return Check("Google Safe Browsing", "skip", "Not run (service unreachable).")


def urlhaus(url):
    # abuse.ch database of malware-distribution links.
    key = os.environ.get("URLHAUS_AUTH_KEY")
    if not key:
        return Check("URLhaus", "skip", "Not run (no auth key set).")
    try:
        r = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url}, headers={"Auth-Key": key}, timeout=TIMEOUT,
        )
        data = r.json()
        if data.get("query_status") == "ok":
            threat = (data.get("threat") or "malicious").replace("_", " ")
            return Check("URLhaus", "fail", f"Listed as malicious: {threat}.")
        return Check("URLhaus", "pass", "Not in the malware database.")
    except requests.RequestException:
        return Check("URLhaus", "skip", "Not run (service unreachable).")


def run(url):
    return [safe_browsing(url), urlhaus(url)]
