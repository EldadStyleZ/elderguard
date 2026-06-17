"""Runs every check on a URL and turns the results into one verdict."""

from collections import namedtuple

from . import rules, intel
from .check import Check
from .model import risk_score

Result = namedtuple("Result", "url verdict score checks")


def _ml_check(url):
    score = risk_score(url)
    pct = round(score * 100)
    if score >= 0.85:
        return Check("AI risk model", "fail", f"Model rates this {pct}% likely phishing."), score
    if score >= 0.5:
        return Check("AI risk model", "warn", f"Model rates this {pct}% likely phishing."), score
    return Check("AI risk model", "pass", f"Model rates this {pct}% likely phishing."), score


def _verdict(checks):
    statuses = {c.status for c in checks}
    if "fail" in statuses:
        return "Dangerous"
    if "warn" in statuses:
        return "Suspicious"
    return "Safe"


def analyze(url, online=False):
    """Return a Result. Set online=True to also query Safe Browsing / URLhaus."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url  # assume http if the user left off the scheme

    ml_check, score = _ml_check(url)
    checks = rules.run(url) + [ml_check]
    if online:
        checks += intel.run(url)

    return Result(url=url, verdict=_verdict(checks), score=score, checks=checks)
