
import csv
from io import BytesIO, StringIO
from xml.sax.saxutils import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


# PhishTrace brand colors

NAVY = colors.HexColor("#080F1C")
TEAL = colors.HexColor("#2DD4BF")
SLATE = colors.HexColor("#142133")
LIGHT = colors.HexColor("#F1F5F9")

RISK_COLORS = {
    "High": colors.HexColor("#DC2626"),
    "Medium": colors.HexColor("#D97706"),
    "Low": colors.HexColor("#0D9488")
}


# Generate PDF security report

def generate_pdf_report(result):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=45,
        title="PhishTrace Email Threat Analysis",
        author="PhishTrace Security Engine"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="Brand",
        fontName="Helvetica-Bold",
        fontSize=25,
        leading=30,
        textColor=colors.white
    ))

    styles.add(ParagraphStyle(
        name="Tagline",
        fontSize=10,
        leading=15,
        textColor=TEAL
    ))

    styles.add(ParagraphStyle(
        name="Section",
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=18,
        textColor=SLATE,
        spaceBefore=15,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="ReportText",
        fontSize=9,
        leading=14,
        textColor=SLATE,
        splitLongWords=True
    ))

    styles.add(ParagraphStyle(
        name="TableHeader",
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=12,
        textColor=colors.white
    ))

    risk = result["risk"]

    styles.add(ParagraphStyle(
        name="RiskScore",
        fontName="Helvetica-Bold",
        fontSize=24,
        leading=30,
        textColor=RISK_COLORS.get(risk, SLATE)
    ))

    story = []
    width = document.width

    # Safely format untrusted email content

    def paragraph(value, style="ReportText"):

        return Paragraph(
            escape(str(value)),
            styles[style]
        )

    # Reusable table builder

    def add_table(rows, widths):

        formatted_rows = []

        for index, row in enumerate(rows):

            style = (
                "TableHeader"
                if index == 0
                else "ReportText"
            )

            formatted_rows.append([
                paragraph(value, style)
                for value in row
            ])

        table = Table(
            formatted_rows,
            colWidths=widths,
            repeatRows=1,
            splitByRow=1,
            splitInRow=1
        )

        table.setStyle(TableStyle([

            ("BACKGROUND", (0, 0), (-1, 0), SLATE),

            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, LIGHT]),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),

            ("TOPPADDING", (0, 0), (-1, -1), 8),

            ("GRID", (0, 0), (-1, -1),
             0.3, colors.HexColor("#CBD5E1"))

        ]))

        story.append(table)

    # Branding header

    brand_header = Table(
        [[
            [
                Paragraph(
                    'PHISH<font color="#2DD4BF">TRACE</font>',
                    styles["Brand"]
                ),

                Paragraph(
                    "DECODE. DETECT. DEFEND.",
                    styles["Tagline"]
                )
            ]
        ]],
        colWidths=[width]
    )

    brand_header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("TOPPADDING", (0, 0), (-1, -1), 15),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 15),
        ("LEFTPADDING", (0, 0), (-1, -1), 15)
    ]))

    story.append(brand_header)
    story.append(Spacer(1, 16))

    story.append(Paragraph(
        "Email Threat Analysis Report",
        styles["Title"]
    ))

    story.append(paragraph(
        f"Scan ID: {result['scan_id']}"
    ))

    story.append(paragraph(
        f"Timestamp (UTC): {result['timestamp']}"
    ))

    story.append(Spacer(1, 12))

    # Overall threat assessment

    story.append(paragraph(
        f"{result['overall_score']}/100",
        "RiskScore"
    ))

    story.append(paragraph(
        f"Risk Classification: {risk.upper()}"
    ))

    # Section 1: Email information

    story.append(paragraph(
        "01 / Email Information",
        "Section"
    ))

    add_table(
        [
            ["Field", "Details"],
            ["Sender", result["sender"]],
            ["Sender Domain", result["sender_domain"]],
            ["Subject", result["subject"]]
        ],
        [width * 0.30, width * 0.70]
    )

    # Section 2: Scan statistics

    story.append(paragraph(
        "02 / Threat Assessment",
        "Section"
    ))

    add_table(
        [
            ["Metric", "Result"],
            ["Email Risk Score", result["email_score"]],
            ["URL Risk Score", result["url_score"]],
            ["Overall Score", result["overall_score"]],
            ["Risk Level", result["risk"]],
            ["Total URLs", result["total_urls"]],
            ["Suspicious URLs", result["suspicious_urls"]],
            ["Attachments", result["total_attachments"]],
            ["Threat Indicators", result["total_indicators"]],
            ["Scan Duration",
             f"{result['scan_duration']} seconds"]
        ],
        [width * 0.55, width * 0.45]
    )

    # Section 3: Authentication

    story.append(paragraph(
        "03 / Email Authentication Results",
        "Section"
    ))

    authentication_rows = [
        ["Protocol", "Reported Status"]
    ]

    for protocol, status in result["authentication"].items():

        authentication_rows.append([
            protocol, status
        ])

    add_table(
        authentication_rows,
        [width * 0.50, width * 0.50]
    )

    story.append(paragraph(
        "Authentication results are extracted from "
        "supplied headers and are not independently verified."
    ))

    # Section 4: Detected threats

    story.append(paragraph(
        "04 / Detected Threat Indicators",
        "Section"
    ))

    threat_rows = [
        ["Category", "Threat Indicator", "Points"]
    ]

    for finding in result["all_findings"]:

        threat_rows.append([
            finding["category"],
            finding["indicator"],
            f"+{finding['points']}"
        ])

    if len(threat_rows) == 1:

        threat_rows.append([
            "-", "No indicators detected", "0"
        ])

    add_table(
        threat_rows,
        [width * 0.18, width * 0.67, width * 0.15]
    )

    # Section 5: URL intelligence

    story.append(paragraph(
        "05 / URL Intelligence",
        "Section"
    ))

    url_rows = [
        ["URL (Defanged)", "Score", "Risk"]
    ]

    for item in result["url_results"]:

        # Prevent accidental visits to suspicious links

        safe_url = item["url"].replace(
            "https://", "hxxps://"
        ).replace(
            "http://", "hxxp://"
        ).replace(".", "[.]")

        url_rows.append([
            safe_url,
            item["score"],
            item["risk"]
        ])

    if len(url_rows) == 1:

        url_rows.append([
            "No URLs detected", "0", "-"
        ])

    add_table(
        url_rows,
        [width * 0.70, width * 0.15, width * 0.15]
    )

    # Section 6: Recommendations

    story.append(paragraph(
        "06 / Security Recommendations",
        "Section"
    ))

    for index, recommendation in enumerate(
        result["recommendations"], 1
    ):

        story.append(paragraph(
            f"{index}. {recommendation}"
        ))

        story.append(Spacer(1, 4))

    # Report limitations

    story.append(paragraph(
        "07 / Analysis Disclaimer",
        "Section"
    ))

    story.append(paragraph(
        "PhishTrace uses heuristic detection rules. "
        "Risk scores are not calibrated probabilities. "
        "A low-risk classification does not guarantee safety. "
        "URLs are analyzed without visiting their destinations. "
        "Attachments are assessed by filename, not executed. "
        "Individual indicator points may exceed the capped "
        "overall risk score."
    ))

    # Page footer

    def add_footer(canvas, doc):

        canvas.saveState()

        canvas.setStrokeColor(TEAL)

        canvas.line(
            36, 34,
            A4[0] - 36, 34
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(SLATE)

        canvas.drawString(
            36, 21,
            "PhishTrace | Confidential Security Report"
        )

        canvas.drawRightString(
            A4[0] - 36, 21,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=add_footer,
        onLaterPages=add_footer
    )

    buffer.seek(0)

    return buffer.getvalue()


# Prevent spreadsheet formula injection

def safe_csv_value(value):

    value = str(value)

    if (
        value.lstrip().startswith(
            ("=", "+", "-", "@")
        )
        or value.startswith(("\t", "\r", "\n"))
    ):

        return "'" + value

    return value


# Generate CSV threat report

def generate_csv_report(result):

    buffer = StringIO()

    writer = csv.writer(buffer)

    writer.writerow([
        "Scan ID",
        "Timestamp",
        "Sender",
        "Subject",
        "Overall Score",
        "Risk Level",
        "Category",
        "Threat Indicator",
        "Details",
        "Risk Points"
    ])

    findings = result["all_findings"] or [{
        "category": "",
        "indicator": "No indicators detected",
        "details": "",
        "points": 0
    }]

    for finding in findings:

        details = finding.get("details", "")

        if finding["category"] == "URL":

            details = details.replace(
                "https://", "hxxps://"
            ).replace(
                "http://", "hxxp://"
            ).replace(".", "[.]")

        row = [
            result["scan_id"],
            result["timestamp"],
            result["sender"],
            result["subject"],
            result["overall_score"],
            result["risk"],
            finding["category"],
            finding["indicator"],
            details,
            finding["points"]
        ]

        writer.writerow([
            safe_csv_value(value)
            for value in row
        ])

    return buffer.getvalue().encode("utf-8-sig")


# Test report generation

if __name__ == "__main__":

    from database import (
        get_scan_history,
        get_scan_by_id
    )

    print("\n" + "=" * 50)
    print("PHISHTRACE REPORT ENGINE")
    print("=" * 50)

    history = get_scan_history(limit=1)

    if not history:

        print("No scans found in the database.")

    else:

        scan_id = history[0]["scan_id"]

        result = get_scan_by_id(scan_id)

        reports_folder = (
            Path(__file__).resolve().parent
            / "reports"
        )

        reports_folder.mkdir(exist_ok=True)

        pdf_path = reports_folder / (
            f"{scan_id}_Report.pdf"
        )

        csv_path = reports_folder / (
            f"{scan_id}_Report.csv"
        )

        pdf_path.write_bytes(
            generate_pdf_report(result)
        )

        csv_path.write_bytes(
            generate_csv_report(result)
        )

        print("\nScan ID:", scan_id)

        print("\nPDF report generated successfully.")
        print("Location:", pdf_path)

        print("\nCSV report generated successfully.")
        print("Location:", csv_path)

        print("\n" + "=" * 50)
        print("REPORT GENERATION COMPLETED")
        print("=" * 50)
