
import uuid
import time
from datetime import datetime, timezone

from email_analyzer import analyze_email, parse_eml
from url_analyzer import extract_urls, analyze_url


# Classify the overall risk score

def classify_risk(score):

    if score >= 60:
        return "High"

    elif score >= 30:
        return "Medium"

    return "Low"


# Generate security recommendations

def generate_recommendations(
    risk,
    email_findings,
    url_results
):

    recommendations = []

    if risk == "High":

        recommendations.extend([
            "Do not click any links in this email.",
            "Do not download or open attachments.",
            "Do not provide passwords, OTPs or financial information.",
            "Report this email to your security team."
        ])

    elif risk == "Medium":

        recommendations.extend([
            "Treat this email with caution.",
            "Verify the sender through an independent channel.",
            "Inspect all links before taking any action."
        ])

    else:

        recommendations.extend([
            "No major threats were identified by the current rules.",
            "Remain cautious when opening links or attachments."
        ])

    indicators = " ".join(
        item["indicator"].lower()
        for item in email_findings
    )

    if "impersonation" in indicators:

        recommendations.append(
            "Visit the organization's official website directly."
        )

    if "reply-to" in indicators:

        recommendations.append(
            "Verify the Reply-To address before responding."
        )

    if "authentication" in indicators:

        recommendations.append(
            "Ask your email administrator to verify authentication results."
        )

    if "attachment" in indicators or "extension" in indicators:

        recommendations.append(
            "Have suspicious attachments inspected in an approved security environment."
        )

    if any(
        item["risk"] in ["Medium", "High"]
        for item in url_results
    ):

        recommendations.append(
            "Avoid visiting flagged URLs until independently verified."
        )

    return list(dict.fromkeys(recommendations))


# Main phishing detection engine

def scan_email(
    sender,
    subject,
    body,
    reply_to="",
    headers="",
    attachments=None,
    extra_links=None
):

    start_time = time.perf_counter()

    attachments = attachments or []
    extra_links = extra_links or []

    # Analyze email indicators

    email_result = analyze_email(
        sender=sender,
        subject=subject,
        body=body,
        reply_to=reply_to,
        headers=headers,
        attachments=attachments
    )

    # Extract URLs from email content

    urls = extract_urls(
        f"{subject}\n{body}"
    )

    # Include links extracted from HTML emails

    urls = list(dict.fromkeys(
        urls + [
            link for link in extra_links
            if link.lower().startswith(
                ("http://", "https://")
            )
        ]
    ))

    # Analyze extracted URLs

    url_results = [
        analyze_url(url)
        for url in urls
    ]

    # Find the highest URL risk score

    url_score = max(
        (
            result["score"]
            for result in url_results
        ),
        default=0
    )

    email_score = email_result["score"]

    # Calculate overall threat score

    overall_score = min(
        email_score + url_score,
        100
    )

    risk = classify_risk(overall_score)

    # Combine all detected threat indicators

    all_findings = []

    for finding in email_result["findings"]:

        all_findings.append({
            "category": "Email",
            "indicator": finding["indicator"],
            "details": finding.get("details", ""),
            "points": finding["points"]
        })

    for result in url_results:

        for finding in result["findings"]:

            all_findings.append({
                "category": "URL",
                "indicator": finding["indicator"],
                "details": result["url"],
                "points": finding["points"]
            })

    # Generate recommendations

    recommendations = generate_recommendations(
        risk,
        email_result["findings"],
        url_results
    )

    # Measure scan execution time

    scan_duration = round(
        time.perf_counter() - start_time,
        4
    )

    # Return complete scan results

    return {
        "scan_id": (
            "PT-" + uuid.uuid4().hex[:12].upper()
        ),

        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds"),

        "sender": sender,
        "sender_domain": email_result["sender_domain"],
        "subject": subject,

        "email_score": email_score,
        "url_score": url_score,
        "overall_score": overall_score,

        "risk": risk,

        "total_urls": len(url_results),

        "suspicious_urls": sum(
            result["risk"] in ["Medium", "High"]
            for result in url_results
        ),

        "total_attachments": len(attachments),

        "total_indicators": len(all_findings),

        "authentication": email_result["authentication"],

        "email_findings": email_result["findings"],

        "url_results": url_results,

        "all_findings": all_findings,

        "recommendations": recommendations,

        "scan_duration": scan_duration
    }


# Scan an uploaded EML file

def scan_eml(file_bytes):

    email_data = parse_eml(file_bytes)

    return scan_email(
        sender=email_data["sender"],
        subject=email_data["subject"],
        body=email_data["body"],
        reply_to=email_data["reply_to"],
        headers=email_data["headers"],
        attachments=email_data["attachments"],
        extra_links=email_data["links"]
    )


# Test the unified detection engine

if __name__ == "__main__":

    result = scan_email(

        sender="security@paypa1.example",

        subject="Urgent! Verify your account",

        body=(
            "Your account has been suspended. "
            "Verify your password immediately. "
            "Visit http://paypa1.example/verify-password"
        ),

        reply_to="support@unknown.example",

        headers="spf=fail dkim=fail dmarc=fail",

        attachments=["invoice.pdf.exe"]
    )

    print("\n" + "=" * 50)
    print("PHISHTRACE - DECODE. DETECT. DEFEND.")
    print("=" * 50)

    print("Scan ID:", result["scan_id"])
    print("Timestamp:", result["timestamp"])
    print("Sender:", result["sender"])
    print("Subject:", result["subject"])

    print("\nTHREAT ANALYSIS")
    print("-" * 50)

    print("Email Score:", result["email_score"])
    print("URL Score:", result["url_score"])
    print("Overall Risk Score:", result["overall_score"])
    print("Risk Level:", result["risk"])

    print("\nSCAN STATISTICS")
    print("-" * 50)

    print("Total URLs:", result["total_urls"])
    print("Suspicious URLs:", result["suspicious_urls"])
    print("Attachments:", result["total_attachments"])
    print("Threat Indicators:", result["total_indicators"])
    print("Scan Duration:", result["scan_duration"], "seconds")

    print("\nDETECTED THREATS")
    print("-" * 50)

    for finding in result["all_findings"]:

        print(
            f"[{finding['category']}]",
            finding["indicator"],
            f"(+{finding['points']} points)"
        )

    print("\nSECURITY RECOMMENDATIONS")
    print("-" * 50)

    for index, recommendation in enumerate(
        result["recommendations"], 1
    ):

        print(f"{index}. {recommendation}")

    print("\n" + "=" * 50)
    print("SCAN COMPLETED SUCCESSFULLY")
    print("=" * 50)
