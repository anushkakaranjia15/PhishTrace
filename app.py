
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

import os
import re
from pathlib import Path

from detector import scan_email, scan_eml
from url_analyzer import analyze_url
from email_analyzer import analyze_headers

from database import (
    initialize_database,
    save_scan,
    get_scan_history,
    get_scan_by_id,
    get_dashboard_stats,
    get_threat_trends,
    delete_scan,
    clear_history
)

from report_generator import (
    generate_pdf_report,
    generate_csv_report
)


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="PhishTrace | Cyber Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BACKGROUND = "#080F1C"
CARD = "#142133"
TEAL = "#2DD4BF"
RED = "#F87171"
YELLOW = "#FBBF24"
BLUE = "#38BDF8"
WHITE = "#F1F5F9"
MUTED = "#9BAFC5"

RISK_COLORS = {
    "High": RED,
    "Medium": YELLOW,
    "Low": TEAL
}

# Shared database is disabled by default.
# Enable only for a private, single-user installation.

LOCAL_HISTORY = (
    os.getenv("PHISHTRACE_LOCAL_HISTORY", "0") == "1"
)

if LOCAL_HISTORY:
    initialize_database()


# ==========================================
# LOAD CSS
# ==========================================

css_path = Path(__file__).resolve().parent / "style.css"

if css_path.exists():
    st.markdown(
        f"<style>{css_path.read_text(encoding='utf-8')}</style>",
        unsafe_allow_html=True
    )


# ==========================================
# SESSION STATE
# ==========================================

if "latest_scan" not in st.session_state:
    st.session_state.latest_scan = None

if "session_scans" not in st.session_state:
    st.session_state.session_scans = {}

if "url_result" not in st.session_state:
    st.session_state.url_result = None

if "header_result" not in st.session_state:
    st.session_state.header_result = None


# ==========================================
# HISTORY AND PRIVACY FUNCTIONS
# ==========================================

def store_scan(result):

    st.session_state.latest_scan = result

    st.session_state.session_scans[
        result["scan_id"]
    ] = result

    if LOCAL_HISTORY:
        save_scan(result)


def history_records():

    if LOCAL_HISTORY:
        return get_scan_history(limit=10000)

    return sorted(
        st.session_state.session_scans.values(),
        key=lambda item: item["timestamp"],
        reverse=True
    )


def retrieve_scan(scan_id):

    if LOCAL_HISTORY:
        return get_scan_by_id(scan_id)

    return st.session_state.session_scans.get(
        scan_id
    )


def remove_scan(scan_id):

    if LOCAL_HISTORY:
        delete_scan(scan_id)

    st.session_state.session_scans.pop(
        scan_id, None
    )

    latest = st.session_state.latest_scan

    if latest and latest["scan_id"] == scan_id:
        st.session_state.latest_scan = None


def dashboard_stats():

    if LOCAL_HISTORY:
        return get_dashboard_stats()

    records = history_records()

    count = len(records)

    return {
        "total_scans": count,

        "high_risk": sum(
            item["risk"] == "High"
            for item in records
        ),

        "medium_risk": sum(
            item["risk"] == "Medium"
            for item in records
        ),

        "low_risk": sum(
            item["risk"] == "Low"
            for item in records
        ),

        "total_urls": sum(
            item["total_urls"]
            for item in records
        ),

        "suspicious_urls": sum(
            item["suspicious_urls"]
            for item in records
        ),

        "total_indicators": sum(
            item["total_indicators"]
            for item in records
        ),

        "average_score": (
            sum(
                item["overall_score"]
                for item in records
            ) / count if count else 0
        ),

        "average_scan_time": (
            sum(
                item["scan_duration"]
                for item in records
            ) / count if count else 0
        )
    }


# ==========================================
# REUSABLE UI COMPONENTS
# ==========================================

def page_header(title, description):

    st.markdown(
        f"""
        <div class="page-header">
            <h2>{title}</h2>
            <p>{description}</p>
        </div>
        """,
        unsafe_allow_html=True
    )


def defang(value):

    return re.sub(
        r"https?://",
        lambda match: match.group(0).replace(
            "tt", "xx"
        ).replace("TT", "XX"),
        str(value),
        flags=re.IGNORECASE
    ).replace(".", "[.]")


def risk_badge(risk):

    if risk not in RISK_COLORS:
        return

    st.markdown(
        f"""
        <span class="risk-{risk.lower()}">
            {risk.upper()} RISK
        </span>
        """,
        unsafe_allow_html=True
    )


def style_chart(fig, height=320):

    fig.update_layout(
        paper_bgcolor=BACKGROUND,
        plot_bgcolor=BACKGROUND,
        font=dict(color=WHITE),
        height=height,
        margin=dict(
            l=25, r=25, t=35, b=25
        ),
        legend=dict(
            font=dict(color=WHITE)
        )
    )

    return fig


def risk_gauge(score, risk):

    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,

        number={
            "suffix": "/100",
            "font": {
                "color": RISK_COLORS[risk],
                "size": 45
            }
        },

        gauge={
            "axis": {
                "range": [0, 100],
                "tickcolor": MUTED
            },

            "bar": {
                "color": RISK_COLORS[risk]
            },

            "bgcolor": CARD,
            "borderwidth": 0,

            "steps": [
                {
                    "range": [0, 30],
                    "color": "#164E48"
                },
                {
                    "range": [30, 60],
                    "color": "#66501A"
                },
                {
                    "range": [60, 100],
                    "color": "#632C36"
                }
            ]
        }
    ))

    return style_chart(fig, 280)


def display_authentication(authentication):

    columns = st.columns(3)

    for column, protocol in zip(
        columns,
        ["SPF", "DKIM", "DMARC"]
    ):

        status = authentication.get(
            protocol, "UNKNOWN"
        )

        with column:

            st.metric(protocol, status)

            if status == "PASS":
                st.success("Reported pass")

            elif status in ["FAIL", "SOFTFAIL"]:
                st.error("Reported failure")

            else:
                st.warning(
                    "Unverified or inconclusive"
                )

    st.caption(
        "Authentication results are extracted "
        "from supplied headers, not independently "
        "verified."
    )


def report_buttons(result, prefix="report"):

    col1, col2 = st.columns(2)

    with col1:

        st.download_button(
            "Download PDF Report",
            data=generate_pdf_report(result),
            file_name=(
                result["scan_id"] + "_Report.pdf"
            ),
            mime="application/pdf",
            key=f"{prefix}_pdf"
        )

    with col2:

        st.download_button(
            "Download CSV Report",
            data=generate_csv_report(result),
            file_name=(
                result["scan_id"] + "_Report.csv"
            ),
            mime="text/csv",
            key=f"{prefix}_csv"
        )


# ==========================================
# DISPLAY COMPLETE SCAN RESULT
# ==========================================

def display_scan(result, prefix="scan"):

    st.divider()

    st.subheader("Threat Assessment")

    left, right = st.columns([1, 1.5])

    with left:

        st.plotly_chart(
            risk_gauge(
                result["overall_score"],
                result["risk"]
            ),
            use_container_width=True
        )

    with right:

        risk_badge(result["risk"])

        st.write(
            "Scan ID:", result["scan_id"]
        )

        st.text(
            "Sender: " + result["sender"]
        )

        st.text(
            "Subject: " + result["subject"]
        )

        st.write(
            "Execution time:",
            result["scan_duration"],
            "seconds"
        )

    a, b, c, d = st.columns(4)

    a.metric(
        "Email Score",
        f"{result['email_score']}/100"
    )

    b.metric(
        "URL Score",
        f"{result['url_score']}/100"
    )

    c.metric(
        "Threat Indicators",
        result["total_indicators"]
    )

    d.metric(
        "Suspicious URLs",
        result["suspicious_urls"]
    )

    tabs = st.tabs([
        "Threat Indicators",
        "URL Intelligence",
        "Authentication",
        "Recommendations"
    ])

    with tabs[0]:

        if not result["all_findings"]:
            st.success(
                "No indicators detected by current rules."
            )

        for finding in result["all_findings"]:

            with st.expander(
                f"{finding['category']} | "
                f"{finding['indicator']} "
                f"(+{finding['points']} points)"
            ):

                st.text(finding["indicator"])

                details = finding.get("details", "")

                if details:
                    st.text(
                        defang(details)
                        if finding["category"] == "URL"
                        else details
                    )

                st.write(
                    "Risk contribution:",
                    finding["points"]
                )

    with tabs[1]:

        if not result["url_results"]:
            st.info("No URLs detected.")

        for item in result["url_results"]:

            with st.expander(
                defang(item["url"])
            ):

                risk_badge(item["risk"])

                st.metric(
                    "URL Risk Score",
                    item["score"]
                )

                st.text(
                    "Domain: " + item["domain"]
                )

                for finding in item["findings"]:
                    st.text(
                        "- " + finding["indicator"]
                    )

    with tabs[2]:

        display_authentication(
            result["authentication"]
        )

    with tabs[3]:

        for index, recommendation in enumerate(
            result["recommendations"], 1
        ):

            st.info(
                f"{index}. {recommendation}"
            )

    st.divider()

    st.subheader("Export Security Report")

    report_buttons(result, prefix)

    st.caption(
        "Risk scores are heuristic, not phishing "
        "probabilities. Low risk does not guarantee "
        "that an email is safe."
    )


# ==========================================
# SCAN EXECUTION
# ==========================================

def execute_scan(function, **kwargs):

    animation = st.empty()

    animation.markdown(
        """
        <div class="scanner-box">
            <h3>ANALYZING THREAT INDICATORS</h3>
            <p>PhishTrace Intelligence Engine</p>
            <div class="scanner-line"></div>
        </div>
        """,
        unsafe_allow_html=True
    )

    try:

        result = function(**kwargs)

        store_scan(result)

        return result

    finally:

        animation.empty()


# ==========================================
# SIDEBAR NAVIGATION
# ==========================================

with st.sidebar:

    st.markdown(
        """
        <div class="brand-title">
            PHISH<span class="brand-accent">TRACE</span>
        </div>
        <div class="brand-tagline">
            DECODE. DETECT. DEFEND.
        </div>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    st.caption("INTELLIGENCE WORKSPACE")

    page = st.radio(
        "Navigation",
        [
            "Dashboard",
            "Email Scanner",
            "URL Intelligence",
            "Header Forensics",
            "Threat Analysis",
            "Scan History",
            "Reports",
            "Demo Mode"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.success("Detection Engine Ready")

    st.caption("SYSTEM INFORMATION")

    st.write("Version: 1.0.0")
    st.write("Engine: Rule-Based")
    st.write("URL Analysis: Offline")

    if LOCAL_HISTORY:
        st.caption("Storage: Local SQLite")
    else:
        st.caption("Storage: Private session")

    st.divider()

    st.caption(
        "Cyber Intelligence & Email Security Platform"
    )


# ==========================================
# PAGE 1 - DASHBOARD
# ==========================================

if page == "Dashboard":

    page_header(
        "Threat Intelligence Overview",
        "Monitor email threats and security "
        "indicators in one unified workspace."
    )

    stats = dashboard_stats()

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Total Scans",
        stats["total_scans"]
    )

    c2.metric(
        "High Risk Emails",
        stats["high_risk"]
    )

    c3.metric(
        "Suspicious URLs",
        stats["suspicious_urls"]
    )

    c4.metric(
        "Threat Indicators",
        stats["total_indicators"]
    )

    c5, c6, c7, c8 = st.columns(4)

    c5.metric(
        "Medium Risk",
        stats["medium_risk"]
    )

    c6.metric(
        "Low Risk",
        stats["low_risk"]
    )

    c7.metric(
        "Average Risk Score",
        f"{stats['average_score']:.1f}"
    )

    c8.metric(
        "Average Scan Time",
        f"{stats['average_scan_time'] * 1000:.1f} ms"
    )

    st.divider()

    left, right = st.columns(2)

    with left:

        st.subheader("Threat Distribution")

        if stats["total_scans"]:

            fig = go.Figure(go.Pie(
                labels=["High", "Medium", "Low"],

                values=[
                    stats["high_risk"],
                    stats["medium_risk"],
                    stats["low_risk"]
                ],

                hole=0.65,

                marker=dict(
                    colors=[RED, YELLOW, TEAL]
                ),

                textinfo="percent"
            ))

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True
            )

        else:
            st.info(
                "Complete a scan to view threat distribution."
            )

    with right:

        st.subheader("Threat Detection Trends")

        if LOCAL_HISTORY:

            trends = get_threat_trends(7)

        else:

            records = history_records()

            trends = []

            if records:

                df = pd.DataFrame(records)

                df["date"] = pd.to_datetime(
                    df["timestamp"],
                    utc=True
                ).dt.strftime("%Y-%m-%d")

                grouped = (
                    df.groupby(["date", "risk"])
                    .size()
                    .unstack(fill_value=0)
                )

                for date, row in grouped.iterrows():

                    trends.append({
                        "date": date,
                        "high": int(row.get("High", 0)),
                        "medium": int(row.get("Medium", 0)),
                        "low": int(row.get("Low", 0))
                    })

        if trends:

            trend_df = pd.DataFrame(trends)

            fig = px.bar(
                trend_df,
                x="date",
                y=["high", "medium", "low"],
                barmode="stack",
                color_discrete_sequence=[
                    RED, YELLOW, TEAL
                ]
            )

            fig.update_layout(
                xaxis_title="Date (UTC)",
                yaxis_title="Scans",
                legend_title="Risk Level"
            )

            st.plotly_chart(
                style_chart(fig),
                use_container_width=True
            )

        else:
            st.info("No threat trends available yet.")

    st.subheader("Recent Threat Activity")

    records = history_records()[:5]

    if records:

        df = pd.DataFrame(records)

        st.dataframe(
            df[[
                "scan_id",
                "subject",
                "risk",
                "overall_score",
                "timestamp"
            ]],
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info(
            "No scans yet. Open Email Scanner "
            "or Demo Mode to begin."
        )


# ==========================================
# PAGE 2 - EMAIL SCANNER
# ==========================================

elif page == "Email Scanner":

    page_header(
        "Email Threat Scanner",
        "Analyze suspicious emails, sender domains, "
        "embedded links and social engineering indicators."
    )

    st.caption(
        "Use synthetic or authorized email data only. "
        "Do not submit confidential emails to a public demo."
    )

    mode = st.radio(
        "Input Method",
        ["Manual Email Input", "Upload EML File"],
        horizontal=True
    )

    if mode == "Manual Email Input":

        with st.form("email_scan_form"):

            col1, col2 = st.columns(2)

            with col1:

                sender = st.text_input(
                    "Sender Email Address",
                    placeholder="sender@example.com",
                    max_chars=1000
                )

            with col2:

                reply_to = st.text_input(
                    "Reply-To Address (Optional)",
                    max_chars=1000
                )

            subject = st.text_input(
                "Email Subject",
                max_chars=2000
            )

            body = st.text_area(
                "Email Body",
                height=220,
                max_chars=200000,
                placeholder="Paste the email content here..."
            )

            with st.expander(
                "Advanced Forensic Information"
            ):

                headers = st.text_area(
                    "Email Authentication Headers",
                    placeholder="spf=pass dkim=pass dmarc=pass",
                    max_chars=50000
                )

                attachments = st.text_input(
                    "Attachment Filenames",
                    placeholder="invoice.pdf, document.docx",
                    max_chars=5000
                )

            submitted = st.form_submit_button(
                "Initiate Threat Scan",
                use_container_width=True
            )

        if submitted:

            if not sender.strip() or not body.strip():

                st.warning(
                    "Enter a sender address and email body."
                )

            else:

                try:

                    execute_scan(
                        scan_email,
                        sender=sender,
                        subject=subject,
                        body=body,
                        reply_to=reply_to,
                        headers=headers,
                        attachments=[
                            item.strip()
                            for item in attachments.split(",")
                            if item.strip()
                        ]
                    )

                    st.success("Threat scan completed.")

                except Exception:

                    st.error(
                        "Scan failed. Check the email input."
                    )

    else:

        uploaded_file = st.file_uploader(
            "Upload an EML Email File",
            type=["eml"]
        )

        st.caption(
            "Maximum file size: 10 MB. "
            "Attachments are never executed."
        )

        if st.button("Analyze Uploaded Email"):

            if uploaded_file is None:

                st.warning("Upload an EML file first.")

            else:

                try:

                    execute_scan(
                        scan_eml,
                        file_bytes=uploaded_file.getvalue()
                    )

                    st.success("Email analysis completed.")

                except Exception:

                    st.error(
                        "Unable to parse this email file."
                    )

    if st.session_state.latest_scan:

        display_scan(
            st.session_state.latest_scan,
            "email"
        )


# ==========================================
# PAGE 3 - URL INTELLIGENCE
# ==========================================

elif page == "URL Intelligence":

    page_header(
        "URL Intelligence",
        "Inspect suspicious links without visiting "
        "their destinations."
    )

    url = st.text_input(
        "Enter URL",
        placeholder="https://example.com",
        max_chars=8192
    )

    if st.button("Analyze URL"):

        if not url.strip():

            st.warning("Please enter a URL.")

        else:

            try:

                st.session_state.url_result = (
                    analyze_url(url.strip())
                )

            except Exception:

                st.error("Unable to analyze this URL.")

    result = st.session_state.url_result

    if result:

        st.divider()

        left, right = st.columns(2)

        with left:

            st.plotly_chart(
                risk_gauge(
                    result["score"],
                    result["risk"]
                ),
                use_container_width=True
            )

        with right:

            risk_badge(result["risk"])

            st.text(
                "URL: " + defang(result["url"])
            )

            st.text(
                "Domain: " + result["domain"]
            )

            st.metric(
                "Detected Indicators",
                len(result["findings"])
            )

        st.subheader("URL Threat Indicators")

        if result["findings"]:

            for finding in result["findings"]:

                st.warning(
                    f"{finding['indicator']} "
                    f"(+{finding['points']} points)"
                )

        else:

            st.success(
                "No suspicious URL patterns detected."
            )

        st.caption(
            "Offline heuristic analysis only. "
            "No live reputation or destination checks "
            "are performed."
        )


# ==========================================
# PAGE 4 - HEADER FORENSICS
# ==========================================

elif page == "Header Forensics":

    page_header(
        "Email Header Forensics",
        "Inspect reported SPF, DKIM and DMARC "
        "authentication results."
    )

    headers = st.text_area(
        "Paste Email Headers",
        height=250,
        max_chars=100000,
        placeholder=(
            "Authentication-Results: "
            "spf=fail dkim=fail dmarc=fail"
        )
    )

    if st.button("Analyze Email Headers"):

        if not headers.strip():

            st.warning("Please enter email headers.")

        else:

            st.session_state.header_result = (
                analyze_headers(headers)
            )

    if st.session_state.header_result:

        authentication, findings = (
            st.session_state.header_result
        )

        display_authentication(authentication)

        st.subheader("Forensic Findings")

        for finding in findings:

            st.warning(
                finding["indicator"]
            )

        if not findings:

            st.info(
                "No authentication failure indicators "
                "were detected by the current rules."
            )

    st.divider()

    with st.expander("What is SPF?"):

        st.write(
            "Sender Policy Framework helps identify "
            "whether a sending server is authorized "
            "to send email for a domain."
        )

    with st.expander("What is DKIM?"):

        st.write(
            "DomainKeys Identified Mail uses digital "
            "signatures to verify signed email content "
            "and its signing domain."
        )

    with st.expander("What is DMARC?"):

        st.write(
            "DMARC uses SPF and DKIM alignment to "
            "help protect the visible sender domain "
            "against spoofing."
        )


# ==========================================
# PAGE 5 - THREAT ANALYSIS
# ==========================================

elif page == "Threat Analysis":

    page_header(
        "Detailed Threat Analysis",
        "Investigate detected threats and review "
        "actionable security recommendations."
    )

    if st.session_state.latest_scan:

        display_scan(
            st.session_state.latest_scan,
            "threat"
        )

    else:

        st.info(
            "Perform an email scan to view "
            "detailed threat analysis."
        )


# ==========================================
# PAGE 6 - SCAN HISTORY
# ==========================================

elif page == "Scan History":

    page_header(
        "Scan History",
        "Search, filter and investigate previous "
        "email security assessments."
    )

    col1, col2 = st.columns(2)

    with col1:

        search = st.text_input(
            "Search Scan Records"
        )

    with col2:

        risk_filter = st.selectbox(
            "Filter Risk Level",
            ["All", "High", "Medium", "Low"]
        )

    records = history_records()

    if risk_filter != "All":

        records = [
            item for item in records
            if item["risk"] == risk_filter
        ]

    if search:

        records = [
            item for item in records
            if search.lower() in " ".join(
                str(item.get(field, ""))
                for field in [
                    "scan_id", "sender", "subject"
                ]
            ).lower()
        ]

    if records:

        df = pd.DataFrame(records)

        st.dataframe(
            df[[
                "scan_id",
                "sender",
                "subject",
                "risk",
                "overall_score",
                "timestamp"
            ]],
            use_container_width=True,
            hide_index=True
        )

        selected = st.selectbox(
            "Select Scan Record",
            [item["scan_id"] for item in records]
        )

        col1, col2 = st.columns(2)

        with col1:

            if st.button("Load Threat Analysis"):

                st.session_state.latest_scan = (
                    retrieve_scan(selected)
                )

                st.success(
                    "Scan loaded. Open Threat Analysis."
                )

        with col2:

            confirm_delete = st.checkbox(
                "Confirm scan deletion"
            )

            if st.button(
                "Delete Selected Scan",
                disabled=not confirm_delete
            ):

                remove_scan(selected)

                st.rerun()

    else:

        st.info("No matching scan records.")

    st.divider()

    with st.expander("Manage Scan History"):

        confirm_clear = st.checkbox(
            "I understand that all stored scans "
            "will be deleted."
        )

        if st.button(
            "Clear All History",
            disabled=not confirm_clear
        ):

            if LOCAL_HISTORY:
                clear_history()

            st.session_state.session_scans = {}
            st.session_state.latest_scan = None

            st.rerun()


# ==========================================
# PAGE 7 - REPORTS
# ==========================================

elif page == "Reports":

    page_header(
        "Security Report Center",
        "Generate and export professional "
        "email threat assessment reports."
    )

    records = history_records()

    if records:

        selected = st.selectbox(
            "Select Scan for Report Generation",
            [item["scan_id"] for item in records]
        )

        result = retrieve_scan(selected)

        if result:

            a, b, c = st.columns(3)

            a.metric(
                "Risk Score",
                result["overall_score"]
            )

            b.metric(
                "Risk Level",
                result["risk"]
            )

            c.metric(
                "Threat Indicators",
                result["total_indicators"]
            )

            st.text(
                "Subject: " + result["subject"]
            )

            st.text(
                "Sender: " + result["sender"]
            )

            st.divider()

            report_buttons(result, "center")

    else:

        st.info(
            "Complete an email scan to generate reports."
        )


# ==========================================
# PAGE 8 - DEMO MODE
# ==========================================

elif page == "Demo Mode":

    page_header(
        "Phishing Simulation Lab",
        "Explore synthetic email scenarios and "
        "test the PhishTrace detection engine."
    )

    examples = {

        "Brand Impersonation Attack": {

            "sender": "security@paypa1.example",

            "subject": "Urgent! Verify your account",

            "body": (
                "Your account has been suspended. "
                "Verify your password immediately. "
                "Visit http://paypa1.example/verify-password"
            ),

            "reply_to": "support@unknown.example",

            "headers": "spf=fail dkim=fail dmarc=fail",

            "attachments": ["invoice.pdf.exe"]
        },

        "Fake Lottery Scam": {

            "sender": "reward@prize.example",

            "subject": "You have won a free gift",

            "body": (
                "Claim your prize immediately. "
                "Provide your credit card number "
                "and bank account details."
            ),

            "reply_to": "",

            "headers": "spf=fail",

            "attachments": []
        },

        "Suspicious IP-Based URL": {

            "sender": "support@example.com",

            "subject": "Account notification",

            "body": (
                "Visit http://192.0.2.10/login "
                "for more information."
            ),

            "reply_to": "",

            "headers": "",

            "attachments": []
        },

        "Normal Business Email": {

            "sender": "manager@example.com",

            "subject": "Weekly Team Meeting",

            "body": (
                "Hello team, our weekly meeting "
                "is scheduled for Monday at 10 AM. "
                "Please prepare your project updates."
            ),

            "reply_to": "manager@example.com",

            "headers": "spf=pass dkim=pass dmarc=pass",

            "attachments": ["agenda.pdf"]
        }
    }

    selected = st.selectbox(
        "Select Simulation Scenario",
        list(examples.keys())
    )

    sample = examples[selected]

    st.subheader("Sample Email")

    st.text("From: " + sample["sender"])

    st.text("Subject: " + sample["subject"])

    st.code(
        defang(sample["body"]),
        language=None
    )

    if st.button(
        "Launch Simulation",
        use_container_width=True
    ):

        try:

            execute_scan(
                scan_email,
                **sample
            )

            st.success(
                "Simulation completed successfully."
            )

        except Exception:

            st.error("Simulation failed.")

    if st.session_state.latest_scan:

        display_scan(
            st.session_state.latest_scan,
            "demo"
        )


# ==========================================
# APPLICATION FOOTER
# ==========================================

st.markdown(
    """
    <div class="phishtrace-footer">
        PHISHTRACE v1.0 |
        DECODE. DETECT. DEFEND.<br>
        Cyber Intelligence & Email Security Platform
    </div>
    """,
    unsafe_allow_html=True
)
