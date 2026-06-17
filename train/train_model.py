"""Train the phishing model from public URL feeds.

Run from the repo root:  python train/train_model.py
Pulls live data, extracts features, trains a Random Forest, and saves it to
models/phishing_detector.pkl. The app ships with a pre-trained model, so you
only need this if you want to retrain.
"""

import csv
import io
import os
import random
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
PHISHDB = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"
UMBRELLA = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

PER_CLASS = 10000
# Legit URLs are built across the full range of realistic shapes - bare domains,
# sections, deep article paths, and paths with tracking query strings. Without
# the long/query ones the model learns "long URL + query = phishing" and
# false-flags things like a news article shared with utm_* params.
SECTIONS = ["news", "world", "sports", "business", "tech", "health", "politics",
            "science", "travel", "finance", "news/military", "news/local",
            "products/electronics", "blog/2026", "articles/world"]
PARAMS = ["utm_source=whatsapp", "utm_medium=share", "utm_campaign=social",
          "utm_content=button", "utm_term=social", "ref=homepage", "page=2", "q=today"]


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
    try:
        urls += [u.strip() for u in get(PHISHDB).decode("utf-8", "ignore").splitlines()
                 if u.startswith("http")]
    except Exception as e:
        print("phishing.database failed:", e)
    urls = list(dict.fromkeys(urls))
    random.Random(42).shuffle(urls)   # mix the sources so the sample is diverse
    return urls[:PER_CLASS]


def legit_urls(n, rng):
    blob = get(UMBRELLA)
    domains = []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        with z.open(z.namelist()[0]) as fh:
            for line in io.TextIOWrapper(fh, "utf-8"):
                parts = line.strip().split(",")
                if len(parts) == 2 and not parts[1].endswith(".arpa"):
                    domains.append(parts[1])
                if len(domains) >= n:
                    break
    return [_legit_url(d, rng) for d in domains]


def _legit_url(domain, rng):
    style = rng.integers(0, 100)
    if style < 25:
        return f"https://{domain}"                        # bare domain
    section = SECTIONS[rng.integers(0, len(SECTIONS))]
    if style < 45:
        return f"https://{domain}/{section}"              # one section
    path = f"https://{domain}/{section}/article-{int(rng.integers(100000, 9999999))}"
    if style < 70:
        return path                                       # deep path
    k = int(rng.integers(1, 6))                           # deep path + query
    query = "&".join(PARAMS[i] for i in rng.permutation(len(PARAMS))[:k])
    return f"{path}?{query}"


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
    model = RandomForestClassifier(n_estimators=120, max_depth=15, min_samples_leaf=4,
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
