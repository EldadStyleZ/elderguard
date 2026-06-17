# Shared lookup data used by the feature extractor and the rule checks.

# TLD risk scores (0 safe - 100 high abuse), based on public abuse reports.
TLD_RISK = {
    "tk": 98, "ml": 97, "ga": 96, "cf": 95, "gq": 94,
    "xyz": 75, "top": 72, "zip": 95, "mov": 90, "work": 70,
    "click": 73, "link": 71, "loan": 85, "download": 88, "racing": 80, "webcam": 82,
    "info": 45, "biz": 42, "online": 40, "site": 38,
    "com": 15, "net": 18, "org": 18, "edu": 5, "gov": 2, "mil": 3, "int": 4,
    "us": 12, "uk": 12, "ca": 12, "au": 12, "de": 12,
    "fr": 13, "it": 13, "es": 13, "jp": 10, "kr": 11,
    "il": 10, "co.il": 8,
}

# TLDs that are cheap/free and heavily abused by phishing.
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "zip", "mov",
    "top", "xyz", "work", "click", "link", "loan", "download", "racing", "webcam",
}

# Words that commonly show up in phishing paths.
PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "confirm", "confirmation",
    "account", "banking", "secure", "security", "update", "suspended", "alert",
    "billing", "payment", "invoice", "refund", "password", "credentials",
    "wallet", "webscr", "support", "service", "customer",
]

# Brands attackers like to impersonate (used for typosquatting checks).
BRANDS = [
    "google", "facebook", "paypal", "apple", "microsoft", "amazon", "netflix",
    "twitter", "instagram", "linkedin", "youtube", "ebay", "yahoo", "github",
    "dropbox", "zoom", "bankofamerica", "chase", "wellsfargo", "citibank",
    "bankleumi", "hapoalim", "mizrahi", "discount",
]

# Common URL shorteners - they hide the real destination.
SHORTENERS = {
    "tinyurl.com", "bit.ly", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "t.ly", "shorturl.at", "v.gd", "did.li",
}
