
# 🛡️ PhishTrace

### Decode. Detect. Defend.
[![Launch Live App](https://img.shields.io/badge/Launch-Live%20Application-FF4B4B?style=for-the-badge&logo=streamlit&logoColor=white)](https://phishtrace-9x48jpstq89qecfnxcm8hu.streamlit.app)

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue)
![Tests](https://img.shields.io/badge/Tests-24%20Passed-brightgreen)
![Version](https://img.shields.io/badge/Version-1.0.0-teal)

## Overview

PhishTrace is a Python-based phishing email detection
and cyber threat intelligence platform designed to
identify suspicious email content, sender impersonation,
malicious URL patterns, authentication failures,
and social engineering indicators.

The platform combines rule-based threat detection,
email header forensics, explainable risk scoring,
interactive visualizations, and professional security
report generation within a unified dashboard.

## Project Objectives

- Detect potential phishing emails.
- Identify suspicious sender domains.
- Analyze URLs without visiting their destinations.
- Identify social engineering techniques.
- Inspect reported email authentication results.
- Generate actionable security recommendations.
- Provide professional threat assessment reports.

## Key Features

### 1. Threat Intelligence Dashboard

- Live scan statistics.
- Interactive threat distribution charts.
- Threat detection trends.
- Recent security activity.
- Risk classification and performance metrics.

### 2. Email Threat Scanner

- Manual email analysis.
- EML file upload support.
- Sender domain analysis.
- Reply-To mismatch detection.
- Credential request detection.
- Urgency and social engineering detection.
- Suspicious attachment filename detection.

### 3. URL Intelligence

- Brand impersonation detection.
- Lookalike domain identification.
- IP-based URL detection.
- URL shortening detection.
- Suspicious domain extension analysis.
- Punycode domain detection.
- HTTP security checks.
- Suspicious keyword detection.
- Offline URL inspection.

### 4. Email Header Forensics

- SPF result inspection.
- DKIM result inspection.
- DMARC result inspection.
- Reported authentication failure detection.

Authentication results are extracted from supplied
headers and are not independently verified.

### 5. Explainable Risk Scoring

PhishTrace assigns weighted risk points to detected
threat indicators and generates an overall risk score
between 0 and 100.

| Score | Risk Classification |
|-------|---------------------|
| 0-29  | Low Risk            |
| 30-59 | Medium Risk         |
| 60-100| High Risk           |

Risk scores are heuristic assessments, not calibrated
probabilities of phishing.

### 6. Scan History

- Session-specific scan storage.
- Optional local SQLite database.
- Searchable scan records.
- Risk-based filtering.
- Previous report retrieval.
- Scan deletion and history management.

### 7. Security Report Generation

- Professional PDF reports.
- CSV threat intelligence exports.
- Unique scan identifiers.
- Detailed threat indicators.
- Security recommendations.
- URL defanging.
- CSV formula injection mitigation.

### 8. Phishing Simulation Lab

Built-in synthetic scenarios include:

- Brand impersonation attack.
- Fake lottery scam.
- Suspicious IP-based URL.
- Normal business email.

## System Architecture

```mermaid
flowchart TD
    A[Email Input or EML Upload] --> B[Email Analysis Engine]
    A --> C[URL Analysis Engine]
    B --> D[Unified Detection Engine]
    C --> D
    D --> E[Risk Scoring]
    E --> F[Threat Classification]
    F --> G[Streamlit Dashboard]
    F --> H[Session or SQLite Storage]
    F --> I[PDF and CSV Reports]
    F --> J[Security Recommendations]
```

## Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Core application development |
| Streamlit | Interactive web interface |
| SQLite | Local scan history |
| Pandas | Data processing |
| Plotly | Interactive visualizations |
| TLDExtract | Domain analysis |
| ReportLab | PDF report generation |
| Pytest | Automated testing |
| CSS | Custom dashboard styling |

## Project Structure

```text
PhishTrace/
│
├── .streamlit/
│   └── config.toml
│
├── app.py
├── detector.py
├── email_analyzer.py
├── url_analyzer.py
├── database.py
├── report_generator.py
├── test_phishtrace.py
├── style.css
├── requirements.txt
├── README.md
└── .gitignore
```

## Installation and Setup

### Step 1: Clone the repository

```bash
git clone YOUR_REPOSITORY_URL
cd PhishTrace
```

### Step 2: Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 3: Launch the application

```bash
python -m streamlit run app.py
```

Open the local URL displayed in the terminal.

## Optional Local Database

The application uses session-specific storage by
default to reduce the risk of exposing scan records
between users.

For a private, single-user installation on Windows
PowerShell, enable SQLite storage using:

```powershell
$env:PHISHTRACE_LOCAL_HISTORY="1"
python -m streamlit run app.py
```

Do not enable shared local history on a public
multi-user deployment.

## Automated Security Testing

PhishTrace includes 24 automated tests implemented
using Pytest.

| Test Category | Passed |
|---------------|--------|
| URL Security | 7/7 |
| Email Security | 5/5 |
| Header Forensics | 2/2 |
| Unified Detection Engine | 6/6 |
| Report Generation | 4/4 |
| Total | 24/24 |

Test execution result:

```text
24 passed in 1.67s
```

Run the tests using:

```bash
python -m pytest test_phishtrace.py -v
```

## Security and Privacy

PhishTrace incorporates the following secure
development practices:

- Parameterized SQL queries.
- Offline URL analysis.
- URL defanging in security reports.
- CSV formula injection mitigation.
- Escaping of untrusted PDF report content.
- Session-specific storage by default.
- Exclusion of local databases and reports from GitHub.
- No execution of email attachments.

Use only synthetic or authorized email data.
Do not submit confidential emails to public demos.

## Screenshots

Dashboard and application screenshots will be
added here.

## Future Enhancements

- Machine learning-based phishing classification.
- VirusTotal API integration.
- Live domain reputation analysis.
- Threat intelligence feed integration.
- Advanced attachment analysis.
- Browser extension integration.
- Additional detection rules.
- Expanded automated security testing.
- User authentication and access control.

## Limitations

PhishTrace is a rule-based cybersecurity portfolio
project and educational threat assessment tool.

It does not independently verify email authentication,
perform live URL reputation checks, execute attachments,
or guarantee detection of every phishing attack.

Passing automated tests demonstrates correct behavior
for selected test cases, not real-world detection accuracy.

## Developer

Developed as a cybersecurity portfolio project
to demonstrate practical skills in:

- Python programming
- Cybersecurity
- Phishing detection
- Threat intelligence
- Email forensics
- Secure software development
- Database management
- Automated testing
- Security reporting

---

### PHISHTRACE

**Decode. Detect. Defend.**
