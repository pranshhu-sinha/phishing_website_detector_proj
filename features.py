

import re
import socket
import requests
from urllib.parse import urlparse

# Words often found in phishing URLs (login pages, "verify your account" etc.)
SUSPICIOUS_WORDS = [
    'login', 'verify', 'account', 'update', 'secure', 'bank',
    'confirm', 'signin', 'password', 'ebayisapi', 'webscr'
]

# Common URL-shortening services (phishers use these to hide the real domain)
SHORTENING_SERVICES = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly']

# How long to wait (seconds) before giving up on a DNS lookup / HTTP request.
# Keep this short so a single dead URL doesn't freeze the whole app.
TIMEOUT = 4

# The exact order of features fed into the model — must match train_model.py
FEATURE_NAMES = [
    'url_length', 'has_ip', 'has_at_symbol', 'has_https', 'num_dots',
    'num_hyphens', 'num_underscore', 'num_slash', 'num_digits',
    'has_suspicious_words', 'domain_length', 'has_www', 'has_shortener',
    'domain_resolves', 'is_reachable'
]


def has_ip_address(url):
    """Returns 1 if the URL uses a raw IP address instead of a domain name."""
    pattern = r'(([0-9]{1,3}\.){3}[0-9]{1,3})'
    return 1 if re.search(pattern, url) else 0


def domain_resolves(domain):
    """Returns 1 if the domain has a valid DNS record (i.e. it actually exists)."""
    try:
        socket.setdefaulttimeout(TIMEOUT)
        socket.gethostbyname(domain)
        return 1
    except (socket.gaierror, socket.timeout, UnicodeError):
        return 0


def is_reachable(url):
    """Returns 1 if the website actually responds to a request (site is 'live')."""
    try:
        # HEAD request is lighter/faster than GET since we don't need the page body
        resp = requests.head(url, timeout=TIMEOUT, allow_redirects=True)
        return 1 if resp.status_code < 500 else 0
    except requests.RequestException:
        # Some servers block HEAD requests — try a lightweight GET as a fallback
        try:
            resp = requests.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True)
            return 1 if resp.status_code < 500 else 0
        except requests.RequestException:
            return 0


def extract_features(url, check_live=True):
    """
    Takes a URL string and returns a dict of numeric features.

    check_live: if True (default), also checks DNS resolution and live
    reachability over the network. Set to False to skip network calls
    (useful for offline testing or very fast bulk processing).
    """
    url = url.strip()
    # urlparse needs a scheme to work correctly, so add one if missing
    full_url = url if '://' in url else 'http://' + url
    parsed = urlparse(full_url)
    domain = parsed.netloc

    if check_live and domain:
        resolves = domain_resolves(domain)
        # Only bother checking reachability if the domain even resolves —
        # saves time, and a non-resolving domain can't be reachable anyway.
        reachable = is_reachable(full_url) if resolves else 0
    else:
        resolves = 0
        reachable = 0

    features = {
        'url_length': len(url),
        'has_ip': has_ip_address(url),
        'has_at_symbol': 1 if '@' in url else 0,
        'has_https': 1 if parsed.scheme == 'https' else 0,
        'num_dots': url.count('.'),
        'num_hyphens': url.count('-'),
        'num_underscore': url.count('_'),
        'num_slash': url.count('/'),
        'num_digits': sum(c.isdigit() for c in url),
        'has_suspicious_words': 1 if any(w in url.lower() for w in SUSPICIOUS_WORDS) else 0,
        'domain_length': len(domain),
        'has_www': 1 if domain.startswith('www.') else 0,
        'has_shortener': 1 if any(s in url.lower() for s in SHORTENING_SERVICES) else 0,
        'domain_resolves': resolves,
        'is_reachable': reachable,
    }
    return features


def features_to_vector(url):
    """Returns the feature values as an ordered list, ready for the model."""
    f = extract_features(url)
    return [f[name] for name in FEATURE_NAMES]


if __name__ == "__main__":
    # Quick manual test: run "python features.py" to see it in action
    test_url = "http://paypal-secure-login.com/update-account@evil.com"
    print(extract_features(test_url))