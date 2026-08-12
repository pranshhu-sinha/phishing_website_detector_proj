import csv
import random

random.seed(42)

# --- Legitimate-looking URLs ---
legit_domains = [
    "google.com", "amazon.com", "wikipedia.org", "github.com", "microsoft.com",
    "apple.com", "netflix.com", "linkedin.com", "reddit.com", "stackoverflow.com",
    "nytimes.com", "bbc.com", "spotify.com", "dropbox.com", "adobe.com",
    "python.org", "mozilla.org", "cloudflare.com", "wordpress.com", "shopify.com"
]
legit_paths = ["", "/home", "/about", "/products", "/blog/post-1", "/help/faq",
               "/docs/getting-started", "/user/settings", "/en/index.html"]

legit_urls = []
for domain in legit_domains:
    for _ in range(5):
        path = random.choice(legit_paths)
        www = "www." if random.random() > 0.5 else ""
        legit_urls.append(f"https://{www}{domain}{path}")

# --- Phishing-looking URLs ---
phishing_brands = ["paypal", "amazon", "netflix", "bank", "apple", "microsoft", "google"]
phishing_suffixes = ["secure-login", "verify-account", "update-info", "confirm-billing",
                      "signin-alert", "account-locked"]
fake_domains = ["free-sting.com", "xyz-secure.net", "login-portal.info",
                "webverify.ru", "account-update.tk", "secure-check.top"]
ip_bases = ["192.168.1.", "10.0.0.", "172.16.5."]
shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co"]

phishing_urls = []
for brand in phishing_brands:
    for suffix in phishing_suffixes:
        fake_domain = random.choice(fake_domains)
        phishing_urls.append(f"http://{brand}-{suffix}.{fake_domain}")

# Add some raw-IP based phishing URLs
for base in ip_bases:
    for i in range(8):
        ip = base + str(random.randint(2, 250))
        phishing_urls.append(f"http://{ip}/login/{random.choice(phishing_suffixes)}")

# Add some shortened-link phishing URLs
for s in shorteners:
    for i in range(6):
        code = ''.join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=6))
        phishing_urls.append(f"http://{s}/{code}")

# Add some URLs with @ symbol tricks (redirect trick: everything before @ is ignored)
for brand in phishing_brands:
    phishing_urls.append(f"http://{brand}.com@malicious-site.ru/account")

random.shuffle(legit_urls)
random.shuffle(phishing_urls)

rows = [(u, 0) for u in legit_urls] + [(u, 1) for u in phishing_urls]
random.shuffle(rows)

with open("data/urls.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["url", "label"])
    writer.writerows(rows)

print(f"Created data/urls.csv with {len(legit_urls)} legitimate and {len(phishing_urls)} phishing URLs.")