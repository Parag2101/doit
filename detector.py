
import re
import ipaddress
from urllib.parse import urlparse

URGENT_WORDS = [
    "urgent", "immediately", "suspended",
    "blocked", "verify now", "act now",
    "account locked", "limited time"
]

SENSITIVE_WORDS = [
    "password", "credit card", "bank details",
    "otp", "login credentials", "pin number"
]

URL_PATTERN = re.compile(
    r'https?://[^\s<>"\']+',
    re.IGNORECASE
)

DOMAIN_PATTERN = re.compile(
    r'(?<![@\w.-])'
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+'
    r'[a-z]{2,63}'
    r'(?![\w.-])',
    re.IGNORECASE
)

IP_PATTERN = re.compile(
    r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'
)

HASH_PATTERNS = {
    "MD5": re.compile(r'\b[a-fA-F0-9]{32}\b'),
    "SHA1": re.compile(r'\b[a-fA-F0-9]{40}\b'),
    "SHA256": re.compile(r'\b[a-fA-F0-9]{64}\b')
}


def extract_iocs(sender, subject, body):
    """Extract URLs, domains, IP addresses and file hashes."""

    text = f"{sender} {subject} {body}"
    iocs = []
    seen = set()

    def add_ioc(ioc_type, value):
        value = value.strip().rstrip(".,;:!?)]}")

        key = (ioc_type, value.lower())

        if value and key not in seen:
            seen.add(key)

            iocs.append({
                "type": ioc_type,
                "value": value,
                "source": "Email"
            })

    # Extract URLs and their hostnames
    urls = URL_PATTERN.findall(text)

    for url in urls:
        url = url.rstrip(".,;:!?)]}")

        add_ioc("URL", url)

        try:
            hostname = urlparse(url).hostname

            if hostname:
                hostname = hostname.lower()

                try:
                    ipaddress.ip_address(hostname)
                    add_ioc("IP", hostname)
                except ValueError:
                    add_ioc("Domain", hostname)

        except ValueError:
            pass

    # Extract standalone domains
    for domain in DOMAIN_PATTERN.findall(text):
        add_ioc("Domain", domain.lower())

    # Extract IPv4 addresses
    for ip in IP_PATTERN.findall(text):
        try:
            ipaddress.ip_address(ip)
            add_ioc("IP", ip)
        except ValueError:
            continue

    # Extract MD5, SHA1 and SHA256 hashes
    for hash_type, pattern in HASH_PATTERNS.items():
        for file_hash in pattern.findall(text):
            add_ioc(hash_type, file_hash.lower())

    return iocs


def analyze_email(sender, subject, body):

    score = 0
    findings = []

    text = (subject + " " + body).lower()

    # Check urgency
    for word in URGENT_WORDS:
        if word in text:
            score += 10
            findings.append(
                f"Urgent language detected: {word}"
            )

    # Check sensitive information requests
    for word in SENSITIVE_WORDS:
        if word in text:
            score += 15
            findings.append(
                f"Sensitive information keyword: {word}"
            )

    # Check sender address
    if not re.match(
        r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
        sender
    ):
        score += 20
        findings.append("Invalid sender email format")

    # Extract indicators
    iocs = extract_iocs(sender, subject, body)

    urls = [
        item["value"]
        for item in iocs
        if item["type"] == "URL"
    ]

    # Check URLs
    for url in urls:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()

        if parsed.scheme != "https":
            score += 10
            findings.append("Non-HTTPS link detected")

        if hostname and (
            hostname.startswith("xn--")
            or re.search(r"\d+\.\d+\.\d+\.\d+", hostname)
        ):
            score += 20
            findings.append(
                "Unusual URL hostname detected"
            )

        if "@" in parsed.netloc:
            score += 20
            findings.append(
                "URL contains unusual @ symbol"
            )

    score = min(score, 100)

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    if not findings:
        findings.append(
            "No configured phishing indicators detected"
        )

    return {
        "score": score,
        "risk": risk,
        "findings": findings,
        "url_count": len(urls),
        "iocs": iocs
    }
