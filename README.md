# ElderGuard

A small desktop app that checks whether a link is likely to be phishing.
You paste a URL, it runs a set of checks plus a machine-learning model, and
tells you if the link looks **Safe**, **Suspicious**, or **Dangerous** — with a
plain-language reason for every check.

It was built to help people who are an easy target for scam links (for example
older relatives) get a second opinion before they click.

---

## How it works

Three independent layers look at the URL. Each one produces checks, and the
worst result decides the overall verdict.

```mermaid
flowchart LR
    URL["URL"] --> A["analyzer.py"]
    A --> R["rules.py\nrule checks"]
    A --> M["model.py\nRandom Forest"]
    A --> I["intel.py\nonline lookups (optional)"]
    R --> V["verdict + checks"]
    M --> V
    I --> V
    V --> G["app.py\nTkinter window"]
```

1. **Rule checks** (`rules.py`) — fast, offline pattern checks: HTTP vs HTTPS,
   raw IP addresses, cheap/abused domain endings, URL shorteners, look-alike
   (homograph) domains, brand typosquatting, and pushy login/verify wording.
2. **Machine-learning model** (`model.py`) — a Random Forest trained on real
   phishing and legitimate URLs. It turns the URL into 30 numbers
   (`features.py`) and returns a risk score from 0 to 100%.
3. **Online lookups** (`intel.py`) — optional. If you set an API key, it also
   asks Google Safe Browsing and abuse.ch URLhaus. Off by default, so the app
   runs fully offline.

### What turns a URL into a score

```
URL ──> features.py ──> 30 numbers ──> Random Forest ──> risk %
           e.g. domain length, entropy, digit ratio, TLD risk,
                distance to a known brand, path keywords, ...
```

The model never sees the raw URL — only the numbers. That is what lets it
generalise to links it has never seen before.

---

## Project layout

```
elderguard/
├── app.py                 # the Tkinter window
├── elderguard/
│   ├── analyzer.py        # runs every check, picks the verdict
│   ├── rules.py           # the rule-based checks
│   ├── features.py        # URL -> 30 numeric features
│   ├── model.py           # loads the model, returns a risk score
│   ├── intel.py           # optional Safe Browsing / URLhaus lookups
│   ├── reference.py       # shared lists (brands, risky TLDs, keywords)
│   └── check.py           # the small Check record used everywhere
├── models/
│   └── phishing_detector.pkl   # the trained model
├── train/
│   └── train_model.py     # how the model was trained (reproducible)
└── requirements.txt
```

If you want to read the code, start at `analyzer.py` — it ties everything
together and is short.

---

## Running it

```bash
pip install -r requirements.txt
python app.py
```

That opens the window. Paste a link and press Analyze.

Use it from Python too:

```python
from elderguard import analyze

result = analyze("http://secure-paypa1-verify.tk/login")
print(result.verdict)          # "Dangerous"
for check in result.checks:
    print(check.status, check.name, "-", check.detail)
```

### Turning on the online lookups (optional)

Set either key in your environment before launching, then tick the box in the
window:

```bash
export GOOGLE_SAFE_BROWSING_API_KEY=your-key
export URLHAUS_AUTH_KEY=your-key
```

---

## The model

| | |
|---|---|
| Algorithm | Random Forest (200 trees) |
| Training data | OpenPhish + URLhaus (phishing) vs Cisco Umbrella top sites (legit) |
| Features | 30 numeric features per URL |
| Accuracy | ~97% on held-out data (5-fold cross-validation) |

The app ships with a trained model, so you do not need to train anything. To
rebuild it from fresh data:

```bash
python train/train_model.py
```

One detail worth knowing: the legitimate URLs are given realistic paths during
training (`/login`, `/account`, ...). Without that the model would just learn
"has a path = phishing", which looks great on paper and fails in the real world.

---

## Limitations

- It judges a link by how it *looks*, not by visiting it. A brand-new phishing
  page on a clean domain can still slip through.
- The online lookups depend on third-party services and need API keys.
- It is a safety aid, not a guarantee. When in doubt, don't click.
