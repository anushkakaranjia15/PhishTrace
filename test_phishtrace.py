
import pytest

from url_analyzer import analyze_url, extract_urls
from email_analyzer import analyze_email, analyze_headers
from detector import scan_email
from report_generator import (
    generate_pdf_report,
    generate_csv_report,
    safe_csv_value
)


# ==========================================
# URL SECURITY TESTS
# ==========================================

def test_legitimate_url():
    result = analyze_url("https://google.com")
    assert result["risk"] == "Low"
    assert result["score"] == 0


def test_brand_impersonation():
    result = analyze_url(
        "http://paypa1.example/verify-password"
    )
    assert result["score"] >= 30
    assert any(
        "impersonation" in item["indicator"].lower()
        for item in result["findings"]
    )


def test_ip_based_url():
    result = analyze_url("http://192.0.2.10/login")
    assert result["score"] >= 30


def test_shortened_url():
    result = analyze_url("https://bit.ly/example")
    assert any(
        "shortening" in item["indicator"].lower()
        for item in result["findings"]
    )


def test_malformed_url():
    result = analyze_url("invalid-url")
    assert result["domain"] == "Invalid"


def test_duplicate_urls():
    urls = extract_urls(
        "https://example.com https://example.com"
    )
    assert len(urls) == 1


def test_insecure_http():
    result = analyze_url("http://example.com")
    assert result["score"] >= 10


# ==========================================
# EMAIL SECURITY TESTS
# ==========================================

def test_normal_email():
    result = analyze_email(
        sender="manager@example.com",
        subject="Team Meeting",
        body="Our meeting is scheduled for Monday."
    )
    assert result["risk"] == "Low"
    assert result["score"] == 0


def test_credential_request():
    result = analyze_email(
        sender="support@example.com",
        subject="Account notification",
        body="Please verify your password immediately."
    )
    assert any(
        "credential" in item["indicator"].lower()
        for item in result["findings"]
    )


def test_reply_to_mismatch():
    result = analyze_email(
        sender="support@example.com",
        subject="Account notification",
        body="Hello",
        reply_to="support@unknown.example"
    )
    assert any(
        "reply-to" in item["indicator"].lower()
        for item in result["findings"]
    )


def test_dangerous_attachment():
    result = analyze_email(
        sender="support@example.com",
        subject="Invoice",
        body="Please find the attached invoice.",
        attachments=["invoice.pdf.exe"]
    )
    assert any(
        "dangerous attachment" in item["indicator"].lower()
        for item in result["findings"]
    )


def test_double_extension():
    result = analyze_email(
        sender="support@example.com",
        subject="Document",
        body="Attached document.",
        attachments=["document.pdf.exe"]
    )
    assert any(
        "double extension" in item["indicator"].lower()
        for item in result["findings"]
    )


# ==========================================
# HEADER FORENSICS TESTS
# ==========================================

def test_authentication_failure():
    results, findings = analyze_headers(
        "spf=fail dkim=fail dmarc=fail"
    )
    assert results["SPF"] == "FAIL"
    assert results["DKIM"] == "FAIL"
    assert results["DMARC"] == "FAIL"
    assert len(findings) >= 3


def test_authentication_pass():
    results, findings = analyze_headers(
        "spf=pass dkim=pass dmarc=pass"
    )
    assert results["SPF"] == "PASS"
    assert results["DKIM"] == "PASS"
    assert results["DMARC"] == "PASS"


# ==========================================
# UNIFIED DETECTION ENGINE TESTS
# ==========================================

@pytest.fixture
def phishing_result():

    return scan_email(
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


def test_phishing_detection(phishing_result):
    assert phishing_result["risk"] == "High"
    assert phishing_result["overall_score"] == 100


def test_risk_score_limit(phishing_result):
    assert 0 <= phishing_result["overall_score"] <= 100


def test_scan_id(phishing_result):
    assert phishing_result["scan_id"].startswith("PT-")


def test_suspicious_url_count(phishing_result):
    assert phishing_result["suspicious_urls"] == 1


def test_security_recommendations(phishing_result):
    assert len(phishing_result["recommendations"]) > 0


def test_threat_indicator_count(phishing_result):
    assert phishing_result["total_indicators"] == 13


# ==========================================
# REPORT GENERATION TESTS
# ==========================================

def test_pdf_report(phishing_result):
    report = generate_pdf_report(phishing_result)
    assert isinstance(report, bytes)
    assert report.startswith(b"%PDF")


def test_csv_report(phishing_result):
    report = generate_csv_report(phishing_result)
    content = report.decode("utf-8-sig")
    assert "Scan ID" in content
    assert phishing_result["scan_id"] in content


def test_csv_formula_protection():
    result = safe_csv_value("=1+1")
    assert result.startswith("'")


def test_csv_url_defanging(phishing_result):
    report = generate_csv_report(phishing_result)
    content = report.decode("utf-8-sig")
    assert "hxxp://paypa1[.]example" in content
    assert "http://paypa1.example" not in content
