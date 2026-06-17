"""Loads the trained Random Forest and scores a URL."""

import os

import joblib

from .features import extract

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "models", "phishing_detector.pkl")

_bundle = None


def _load():
    global _bundle
    if _bundle is None:
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def risk_score(url):
    """Return the model's phishing probability for a URL (0.0 - 1.0)."""
    bundle = _load()
    feats = extract(url)
    row = [feats[name] for name in bundle["feature_names"]]
    return float(bundle["model"].predict_proba([row])[0][1])
