"""Train the phishing model from public URL feeds.

Run from the repo root:  python train/train_model.py
Pulls live data, extracts features, trains a Random Forest, and saves it to
models/phishing_detector.pkl. The app ships with a pre-trained model, so you
only need this if you want to retrain.
"""

import csv
import io
import os
import sys
import zipfile
from urllib.request import Request, urlopen

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import cross_val_score, train_test_split

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from elderguard.features import extract

OPENPHISH = "https://openphish.com/feed.txt"
URLHAUS = "https://urlhaus.abuse.ch/downloads/csv_online/"
UMBRELLA = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

PER_CLASS = 3000
# benign paths so legit URLs are not all bare domains (stops the model from
# learning the lazy rule "has a path = phishing")
BENIGN_PATHS = ["", "/", "/login", "/account", "/help", "/products", "/search?q=shoes",
                "/blog/post", "/settings/security", "/cart", "/about", "/contact"]


def get(url):
    return urlopen(Request(url, headers={"User-Agent": "elderguard-train"}), timeout=60).read()


def phishing_urls():
    urls = []
    try:
        urls += [u.strip() for u in get(OPENPHISH).decode("utf-8", "ignore").splitlines()
                 if u.startswith("http")]
    except Exception as e:
        print("openphish failed:", e)
    try:
        for row in csv.reader(io.StringIO(get(URLHAUS).decode("utf-8", "ignore"))):
            if row and not row[0].startswith("#") and len(row) > 2 and row[2].startswith("http"):
                urls.append(row[2].strip())
    except Exception as e:
        print("urlhaus failed:", e)
    return list(dict.fromkeys(urls))[:PER_CLASS]


def legit_urls(n, rng):
    blob = get(UMBRELLA)
    domains = []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        with z.open(z.namelist()[0]) as fh:
            for line in io.TextIOWrapper(fh, "utf-8"):
                parts = line.strip().split(",")
                if len(parts) == 2:
                    domains.append(parts[1])
                if len(domains) >= n:
                    break
    return [f"https://{d}{BENIGN_PATHS[rng.integers(0, len(BENIGN_PATHS))]}" for d in domains]


def main():
    rng = np.random.default_rng(42)
    bad = phishing_urls()
    good = legit_urls(len(bad), rng)
    print(f"{len(bad)} phishing, {len(good)} legit")

    rows = [(u, 1) for u in bad] + [(u, 0) for u in good]
    names = sorted(extract("https://example.com").keys())
    X = np.array([[extract(u)[k] for k in names] for u, _ in rows], dtype=float)
    y = np.array([label for _, label in rows])

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    model = RandomForestClassifier(n_estimators=200, max_depth=20, min_samples_leaf=4,
                                   random_state=42, n_jobs=-1, class_weight="balanced")
    model.fit(X_tr, y_tr)

    cv = cross_val_score(model, X, y, cv=5).mean()
    print(classification_report(y_te, model.predict(X_te), target_names=["legit", "phishing"]))
    print(f"5-fold accuracy: {cv * 100:.1f}%")

    out = os.path.join(os.path.dirname(__file__), "..", "models", "phishing_detector.pkl")
    joblib.dump({"model": model, "feature_names": names}, out)
    print("saved", out)


if __name__ == "__main__":
    main()
