
import re
import ipaddress
import tldextract
from urllib.parse import urlsplit, unquote
from difflib import SequenceMatcher


# Use bundled domain data without network requests
extractor = tldextract.TLDExtract(
    suffix_list_urls=(),
    cache_dir=None
)

TRUSTED_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "instagram": "instagram.com",
    "facebook": "facebook.com",
    "linkedin": "linkedin.com"
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "work",
    "zip", "mov", "rest", "gq", "tk"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
}

SUSPICIOUS_KEYWORDS = [
    "verify", "login", "password",
    "secure", "update", "confirm",
    "suspended", "unlock", "wallet",
    "reward", "credential"
]


def extract_urls(text):
    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, text, re.IGNORECASE)

    return list(dict.fromkeys(
        url.rstrip(".,;!?)") for url in urls
    ))


def get_registered_domain(hostname):
    extracted = extractor(hostname)

    if extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"

    return hostname


def detect_impersonation(hostname):

    hostname = hostname.lower().rstrip(".")
    extracted = extractor(hostname)
    registered = get_registered_domain(hostname)

    if extracted.suffix:
        domain_name = extracted.domain.lower()
    else:
        labels = hostname.split(".")
        domain_name = labels[-2] if len(labels) >= 2 else labels[0]

    # Detect visually similar character substitutions
    substitutions = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a"
    })

    normalized_domain = domain_name.translate(substitutions)

    for brand, official_domain in TRUSTED_BRANDS.items():

        if registered == official_domain:
            continue

        similarity = SequenceMatcher(
            None,
            normalized_domain,
            brand
        ).ratio()

        if (
            brand in hostname
            or brand in normalized_domain
            or similarity >= 0.80
        ):
            return brand

    return None



def analyze_url(url):

    findings = []

    def add_finding(message, points):
        findings.append({
            "indicator": message,
            "points": points
        })

    try:
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "").lower().rstrip(".")

        if not hostname or parsed.scheme not in ("http", "https"):
            raise ValueError("Invalid HTTP or HTTPS URL")

        domain = get_registered_domain(hostname)
        extracted = extractor(hostname)

    except ValueError:
        return {
            "url": url,
            "domain": "Invalid",
            "score": 30,
            "risk": "Medium",
            "findings": [{
                "indicator": "Malformed or unsupported URL",
                "points": 30
            }]
        }

    # Check HTTPS
    if parsed.scheme != "https":
        add_finding("URL does not use HTTPS", 10)

    # Check IP-based URLs
    try:
        ipaddress.ip_address(hostname)
        add_finding("IP address used instead of domain", 25)
    except ValueError:
        pass

    # Check suspicious domain extensions
    if extracted.suffix in SUSPICIOUS_TLDS:
        add_finding("Potentially suspicious domain extension", 10)

    # Check shortened URLs
    if domain in SHORTENERS:
        add_finding("URL shortening service detected", 15)

    # Check brand impersonation
    brand = detect_impersonation(hostname)

    if brand:
        add_finding(
            f"Possible impersonation of {brand}",
            30
        )

    # Check URL length
    if len(url) > 100:
        add_finding("Unusually long URL", 10)

    # Check misleading user information
    if "@" in parsed.netloc:
        add_finding("Misleading @ symbol in URL authority", 20)

    # Check punycode
    if any(
        label.startswith("xn--")
        for label in hostname.split(".")
    ):
        add_finding("Punycode domain detected", 15)

    # Check excessive subdomains
    if len(extracted.subdomain.split(".")) > 3:
        add_finding("Excessive number of subdomains", 10)

    # Check suspicious keywords
    decoded_url = unquote(url).lower()

    matched = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in decoded_url
    ]

    if matched:
        add_finding(
            "Suspicious keywords: " + ", ".join(matched),
            15
        )

    # Calculate risk score
    score = min(
        sum(item["points"] for item in findings),
        100
    )

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    return {
        "url": url,
        "domain": domain,
        "score": score,
        "risk": risk,
        "findings": findings
    }


def analyze_urls(text):
    urls = extract_urls(text)

    return [
        analyze_url(url)
        for url in urls
    ]


# Test the URL analysis engine
if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "http://paypa1.example/verify-password",
        "http://192.0.2.10/login",
        "https://bit.ly/example"
    ]

    for url in test_urls:
        result = analyze_url(url)

        print("\nURL:", result["url"])
        print("Domain:", result["domain"])
        print("Risk Score:", result["score"])
        print("Risk Level:", result["risk"])

        for finding in result["findings"]:
            print("-", finding["indicator"])
