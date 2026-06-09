"""
Feature extraction for phishing URL detection.

Given a URL, this module extracts numeric and boolean features that the
machine learning model uses to predict whether the URL is phishing or
legitimate. Phishing URLs tend to have characteristic patterns:
- Unusually long
- Use IP addresses instead of domain names
- Contain suspicious keywords (login, verify, secure, etc.)
- Many subdomains, hyphens, or special characters
- Use URL shorteners or unusual TLDs
"""

import re
import webbrowser
import tempfile
import os
from urllib.parse import urlparse

# Words commonly seen in phishing URLs trying to imitate legitimate services
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "update", "secure", "security",
    "banking", "confirm", "webscr", "ebayisapi", "wp-admin", "password",
    "credential", "session", "validate", "authenticate", "suspended",
    "limited", "unlock", "recover", "billing", "payment", "invoice",
]

# URL shortener domains (often used to hide the real destination)
SHORTENERS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bit.do", "shorte.st", "cutt.ly", "rebrand.ly",
]

# TLDs disproportionately used for phishing/spam
SUSPICIOUS_TLDS = [
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan",
    "work", "country", "stream", "download", "racing", "win",
]


def has_ip_address(hostname: str) -> int:
    """Return 1 if the hostname is an IP address (e.g. 192.168.1.1) else 0."""
    if not hostname:
        return 0
    ipv4_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    ipv6_pattern = r"^\[?[0-9a-fA-F:]+\]?$"
    if re.match(ipv4_pattern, hostname):
        return 1
    # crude ipv6 check: contains multiple colons
    if hostname.count(":") >= 2 and re.match(ipv6_pattern, hostname):
        return 1
    return 0


def count_subdomains(hostname: str) -> int:
    """Return the number of subdomains. e.g. 'a.b.example.com' -> 2."""
    if not hostname:
        return 0
    parts = hostname.split(".")
    # last two parts are domain + tld; anything before are subdomains
    return max(0, len(parts) - 2)


def get_tld(hostname: str) -> str:
    """Return the last segment of the hostname (TLD), lowercased."""
    if not hostname or "." not in hostname:
        return ""
    return hostname.rsplit(".", 1)[-1].lower()


def extract_features(url: str) -> dict:
    """
    Extract a dictionary of features from a URL.

    Returns a dict where keys are feature names and values are numbers.
    The model expects these exact feature names in this exact order, so
    do NOT change them without retraining the model.
    """
    # Add a scheme if missing so urlparse works correctly
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full = url

    features = {
        # Length-based features
        "url_length": len(full),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),

        # Character counts
        "num_dots": full.count("."),
        "num_hyphens": full.count("-"),
        "num_underscores": full.count("_"),
        "num_slashes": full.count("/"),
        "num_question_marks": full.count("?"),
        "num_equals": full.count("="),
        "num_at": full.count("@"),
        "num_ampersands": full.count("&"),
        "num_percent": full.count("%"),
        "num_digits": sum(c.isdigit() for c in full),
        "num_letters": sum(c.isalpha() for c in full),

        # Structural features
        "has_ip": has_ip_address(hostname),
        "has_https": 1 if parsed.scheme == "https" else 0,
        "has_port": 1 if parsed.port else 0,
        "num_subdomains": count_subdomains(hostname),

        # Content-based features
        "has_suspicious_word": 1 if any(
            kw in full.lower() for kw in SUSPICIOUS_KEYWORDS
        ) else 0,
        "is_shortener": 1 if any(
            sh in hostname.lower() for sh in SHORTENERS
        ) else 0,
        "has_suspicious_tld": 1 if get_tld(hostname) in SUSPICIOUS_TLDS else 0,

        # Ratio features (relative measures often beat raw counts)
        "digit_ratio": (
            sum(c.isdigit() for c in full) / len(full) if len(full) > 0 else 0
        ),
        "special_char_ratio": (
            sum(not c.isalnum() for c in full) / len(full)
            if len(full) > 0 else 0
        ),
    }
    return features


# The exact ordered list of feature names the model is trained on.
# train_model.py and app.py both import this to stay in sync.
FEATURE_NAMES = list(extract_features("http://example.com").keys())


if __name__ == "__main__":
    # Quick sanity check when run directly
    test_urls = [
        "https://www.google.com",
        "http://192.168.1.1/login.php?account=verify",
        "https://bit.ly/3xyz",
        "http://secure-paypal-update.tk/login/verify-account",
    ]
    
    # Generate HTML report
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>URL Feature Extraction Report</title>
        <style>
            body {
                font-family: Arial, sans-serif;
                margin: 20px;
                background-color: #f5f5f5;
            }
            h1 {
                color: #333;
                text-align: center;
            }
            .url-container {
                background-color: white;
                border: 1px solid #ddd;
                border-radius: 5px;
                margin: 20px 0;
                padding: 20px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }
            .url-title {
                font-size: 18px;
                font-weight: bold;
                color: #0066cc;
                margin-bottom: 15px;
                word-break: break-all;
            }
            .features-grid {
                display: grid;
                grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
                gap: 15px;
            }
            .feature-item {
                background-color: #f9f9f9;
                padding: 10px;
                border-left: 4px solid #0066cc;
                border-radius: 3px;
            }
            .feature-name {
                font-weight: bold;
                color: #333;
                font-size: 14px;
            }
            .feature-value {
                color: #666;
                margin-top: 5px;
                font-size: 16px;
            }
        </style>
    </head>
    <body>
        <h1>URL Feature Extraction Report</h1>
    """
    
    for u in test_urls:
        features = extract_features(u)
        html_content += f"""
        <div class="url-container">
            <div class="url-title">{u}</div>
            <div class="features-grid">
        """
        for k, v in features.items():
            html_content += f"""
                <div class="feature-item">
                    <div class="feature-name">{k}</div>
                    <div class="feature-value">{v}</div>
                </div>
            """
        html_content += """
            </div>
        </div>
        """
    
    html_content += """
    </body>
    </html>
    """
    
    # Save HTML to a temporary file and open it
    with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
        f.write(html_content)
        temp_file = f.name
    
    webbrowser.open('file://' + os.path.abspath(temp_file))
    print(f"Report opened in browser: {temp_file}")
