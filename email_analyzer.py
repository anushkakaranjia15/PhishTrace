
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from html.parser import HTMLParser

from url_analyzer import (
    detect_impersonation,
    get_registered_domain,
    SUSPICIOUS_TLDS,
    extractor
)


# Suspicious email content categories

THREAT_PATTERNS = {
    "Urgency and pressure": {
        "points": 15,
        "patterns": [
            "urgent",
            "immediately",
            "act now",
            "within 24 hours",
            "final warning",
            "limited time"
        ]
    },

    "Account threats": {
        "points": 20,
        "patterns": [
            "account suspended",
            "account has been suspended",
            "account blocked",
            "account terminated",
            "unauthorized activity",
            "account will be closed"
        ]
    },

    "Credential requests": {
        "points": 25,
        "patterns": [
            "verify your password",
            "enter your password",
            "confirm your password",
            "share your otp",
            "enter your otp",
            "provide your credentials",
            "verify your account"
        ]
    },

    "Financial information requests": {
        "points": 25,
        "patterns": [
            "bank account details",
            "credit card number",
            "debit card details",
            "provide your cvv",
            "update payment information",
            "transfer money"
        ]
    },

    "Fake rewards and offers": {
        "points": 15,
        "patterns": [
            "you have won",
            "claim your prize",
            "lottery winner",
            "free gift",
            "guaranteed reward",
            "claim your reward"
        ]
    }
}


DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".scr",
    ".vbs", ".js", ".ps1", ".msi",
    ".hta", ".com", ".jar", ".lnk"
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm"
}


# Extract text and links from HTML emails

class EmailHTMLParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []

    def handle_data(self, data):
        self.text.append(data)

    def handle_starttag(self, tag, attrs):

        if tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.links.append(value)


# Extract sender domain

def get_email_domain(address):

    parsed_address = parseaddr(address)[1]

    if "@" not in parsed_address:
        return ""

    return parsed_address.rsplit(
        "@", 1
    )[1].lower().rstrip(".")


# Analyze sender information

def analyze_sender(sender, reply_to=""):

    findings = []
    domain = get_email_domain(sender)

    if not domain:
        findings.append({
            "indicator": "Invalid or missing sender address",
            "points": 20
        })

        return findings

    brand = detect_impersonation(domain)

    if brand:
        findings.append({
            "indicator": (
                f"Possible sender impersonation of {brand}"
            ),
            "points": 30
        })

    extracted = extractor(domain)

    if extracted.suffix in SUSPICIOUS_TLDS:
        findings.append({
            "indicator": "Suspicious sender domain extension",
            "points": 10
        })

    if any(
        label.startswith("xn--")
        for label in domain.split(".")
    ):
        findings.append({
            "indicator": "Punycode sender domain detected",
            "points": 15
        })

    if reply_to:

        reply_domain = get_email_domain(reply_to)

        if (
            reply_domain
            and get_registered_domain(reply_domain)
            != get_registered_domain(domain)
        ):
            findings.append({
                "indicator": "Sender and Reply-To domains differ",
                "points": 20
            })

    return findings


# Analyze subject and email body

def analyze_content(subject, body):

    findings = []

    content = f"{subject} {body}".lower()

    content = re.sub(r"\s+", " ", content)

    for category, details in THREAT_PATTERNS.items():

        matched = [
            phrase
            for phrase in details["patterns"]
            if re.search(
                r"\b" + re.escape(phrase) + r"\b",
                content
            )
        ]

        if matched:
            findings.append({
                "indicator": category,
                "details": ", ".join(matched),
                "points": details["points"]
            })

    return findings


# Inspect reported authentication results

def analyze_headers(headers):

    findings = []
    results = {}

    for protocol in ["spf", "dkim", "dmarc"]:

        matches = re.findall(
            rf"\b{protocol}\s*=\s*([a-z]+)",
            headers,
            re.IGNORECASE
        )

        statuses = list(dict.fromkeys(
            value.lower() for value in matches
        ))

        if len(statuses) > 1:
            status = "conflicting"
        elif statuses:
            status = statuses[0]
        else:
            status = "unknown"

        results[protocol.upper()] = status.upper()

        if status == "fail":
            findings.append({
                "indicator": (
                    f"Reported {protocol.upper()} authentication failure"
                ),
                "points": 15
            })

        elif status == "softfail":
            findings.append({
                "indicator": (
                    f"Reported {protocol.upper()} soft failure"
                ),
                "points": 8
            })

        elif status == "conflicting":
            findings.append({
                "indicator": (
                    f"Conflicting {protocol.upper()} results"
                ),
                "points": 5
            })

    return results, findings


# Analyze attachment filenames

def analyze_attachments(attachments):

    findings = []

    for filename in attachments:

        extension = Path(filename).suffix.lower()

        if extension in DANGEROUS_EXTENSIONS:
            findings.append({
                "indicator": f"Potentially dangerous attachment: {filename}",
                "points": 30
            })

        elif extension in MACRO_EXTENSIONS:
            findings.append({
                "indicator": f"Macro-enabled attachment: {filename}",
                "points": 20
            })

        elif extension in {".zip", ".rar", ".7z"}:
            findings.append({
                "indicator": f"Archive attachment: {filename}",
                "points": 5
            })

        if re.search(
            r"\.(pdf|docx?|xlsx?|jpg|png|txt)"
            r"\.(exe|scr|bat|js|vbs|cmd|lnk)$",
            filename,
            re.IGNORECASE
        ):
            findings.append({
                "indicator": f"Deceptive double extension: {filename}",
                "points": 20
            })

    return findings


# Extract information from an EML file

def parse_eml(file_bytes):

    if len(file_bytes) > 10 * 1024 * 1024:
        raise ValueError("Email exceeds the 10 MB limit")

    message = BytesParser(
        policy=policy.default
    ).parsebytes(file_bytes)

    body_parts = []
    attachments = []
    links = []

    for part in message.walk():

        if part.is_multipart():
            continue

        filename = part.get_filename()

        if (
            filename
            or part.get_content_disposition() == "attachment"
        ):
            attachments.append(
                filename or "Unnamed attachment"
            )
            continue

        content_type = part.get_content_type()

        if content_type not in {
            "text/plain", "text/html"
        }:
            continue

        content = part.get_content()

        if not isinstance(content, str):
            continue

        if content_type == "text/plain":
            body_parts.append(content)

        elif content_type == "text/html":

            parser = EmailHTMLParser()
            parser.feed(content)

            body_parts.append(
                " ".join(parser.text)
            )

            links.extend(parser.links)

    authentication_headers = "\n".join(
        str(value)
        for value in message.get_all(
            "Authentication-Results", []
        )
    )

    return {
        "sender": str(message.get("From", "")),
        "reply_to": str(message.get("Reply-To", "")),
        "subject": str(message.get("Subject", "")),
        "body": "\n".join(body_parts),
        "headers": authentication_headers,
        "attachments": attachments,
        "links": list(dict.fromkeys(links))
    }


# Combined email analysis

def analyze_email(
    sender,
    subject,
    body,
    reply_to="",
    headers="",
    attachments=None
):

    attachments = attachments or []

    sender_findings = analyze_sender(
        sender, reply_to
    )

    content_findings = analyze_content(
        subject, body
    )

    authentication, header_findings = analyze_headers(
        headers
    )

    attachment_findings = analyze_attachments(
        attachments
    )

    findings = (
        sender_findings
        + content_findings
        + header_findings
        + attachment_findings
    )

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
        "sender": sender,
        "sender_domain": get_email_domain(sender),
        "subject": subject,
        "score": score,
        "risk": risk,
        "authentication": authentication,
        "findings": findings
    }


# Test the email analysis engine

if __name__ == "__main__":

    result = analyze_email(
        sender="security@paypa1.example",

        subject="Urgent! Verify your account",

        body=(
            "Your account has been suspended. "
            "Verify your password immediately."
        ),

        reply_to="support@unknown.example",

        headers="spf=fail dkim=fail dmarc=fail",

        attachments=["invoice.pdf.exe"]
    )

    print("\nPHISHTRACE EMAIL ANALYSIS")
    print("-" * 40)

    print("Sender:", result["sender"])
    print("Domain:", result["sender_domain"])
    print("Subject:", result["subject"])
    print("Risk Score:", result["score"])
    print("Risk Level:", result["risk"])

    print("\nAuthentication Results:")

    for protocol, status in result["authentication"].items():
        print(protocol + ":", status)

    print("\nDetected Threat Indicators:")

    for finding in result["findings"]:
        print(
            "-",
            finding["indicator"],
            f"(+{finding['points']} points)"
        )
