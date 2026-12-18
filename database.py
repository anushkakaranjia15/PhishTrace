
import sqlite3
import json
from pathlib import Path
from contextlib import contextmanager


# Database file location

DB_PATH = Path(__file__).resolve().parent / "phishtrace.db"


# Establish database connection

@contextmanager
def get_connection():

    connection = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# Initialize database

def initialize_database():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (

                scan_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                sender TEXT,
                sender_domain TEXT,
                subject TEXT,
                email_score INTEGER,
                url_score INTEGER,
                overall_score INTEGER,
                risk TEXT,
                total_urls INTEGER,
                suspicious_urls INTEGER,
                total_attachments INTEGER,
                total_indicators INTEGER,
                scan_duration REAL,
                report_json TEXT NOT NULL

            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_risk
            ON scans(risk)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_timestamp
            ON scans(timestamp)
        """)


# Save scan results

def save_scan(result):

    initialize_database()

    with get_connection() as connection:

        connection.execute("""
            INSERT OR IGNORE INTO scans (

                scan_id,
                timestamp,
                sender,
                sender_domain,
                subject,
                email_score,
                url_score,
                overall_score,
                risk,
                total_urls,
                suspicious_urls,
                total_attachments,
                total_indicators,
                scan_duration,
                report_json

            )

            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?
            )

        """, (

            result["scan_id"],
            result["timestamp"],
            result["sender"],
            result["sender_domain"],
            result["subject"],
            result["email_score"],
            result["url_score"],
            result["overall_score"],
            result["risk"],
            result["total_urls"],
            result["suspicious_urls"],
            result["total_attachments"],
            result["total_indicators"],
            result["scan_duration"],
            json.dumps(result)

        ))

    return result["scan_id"]


# Retrieve scan history

def get_scan_history(
    risk="All",
    search="",
    limit=100
):

    initialize_database()

    query = """
        SELECT
            scan_id,
            timestamp,
            sender,
            sender_domain,
            subject,
            email_score,
            url_score,
            overall_score,
            risk,
            total_urls,
            suspicious_urls,
            total_attachments,
            total_indicators,
            scan_duration

        FROM scans

        WHERE 1 = 1
    """

    parameters = []

    if risk != "All":

        query += " AND risk = ?"
        parameters.append(risk)

    if search:

        query += """
            AND (
                sender LIKE ?
                OR subject LIKE ?
                OR scan_id LIKE ?
                OR sender_domain LIKE ?
            )
        """

        search_value = f"%{search}%"

        parameters.extend(
            [search_value] * 4
        )

    query += """
        ORDER BY timestamp DESC
        LIMIT ?
    """

    parameters.append(
        max(1, min(int(limit), 10000))
    )

    with get_connection() as connection:

        rows = connection.execute(
            query,
            parameters
        ).fetchall()

    return [dict(row) for row in rows]


# Retrieve a complete scan report

def get_scan_by_id(scan_id):

    initialize_database()

    with get_connection() as connection:

        row = connection.execute("""
            SELECT report_json
            FROM scans
            WHERE scan_id = ?
        """, (scan_id,)).fetchone()

    if row:

        return json.loads(
            row["report_json"]
        )

    return None


# Calculate live dashboard statistics

def get_dashboard_stats():

    initialize_database()

    with get_connection() as connection:

        row = connection.execute("""
            SELECT

                COUNT(*) AS total_scans,

                COALESCE(SUM(
                    CASE WHEN risk = 'High'
                    THEN 1 ELSE 0 END
                ), 0) AS high_risk,

                COALESCE(SUM(
                    CASE WHEN risk = 'Medium'
                    THEN 1 ELSE 0 END
                ), 0) AS medium_risk,

                COALESCE(SUM(
                    CASE WHEN risk = 'Low'
                    THEN 1 ELSE 0 END
                ), 0) AS low_risk,

                COALESCE(SUM(total_urls), 0)
                    AS total_urls,

                COALESCE(SUM(suspicious_urls), 0)
                    AS suspicious_urls,

                COALESCE(SUM(total_indicators), 0)
                    AS total_indicators,

                COALESCE(AVG(overall_score), 0)
                    AS average_score,

                COALESCE(AVG(scan_duration), 0)
                    AS average_scan_time

            FROM scans

        """).fetchone()

    stats = dict(row)

    stats["average_score"] = round(
        stats["average_score"], 2
    )

    stats["average_scan_time"] = round(
        stats["average_scan_time"], 4
    )

    return stats


# Generate daily threat detection trends

def get_threat_trends(days=7):

    initialize_database()

    days = max(1, min(int(days), 365))

    with get_connection() as connection:

        rows = connection.execute("""
            SELECT

                DATE(timestamp) AS date,

                COUNT(*) AS total,

                SUM(
                    CASE WHEN risk = 'High'
                    THEN 1 ELSE 0 END
                ) AS high,

                SUM(
                    CASE WHEN risk = 'Medium'
                    THEN 1 ELSE 0 END
                ) AS medium,

                SUM(
                    CASE WHEN risk = 'Low'
                    THEN 1 ELSE 0 END
                ) AS low

            FROM scans

            WHERE DATE(timestamp) >= DATE('now', ?)

            GROUP BY DATE(timestamp)

            ORDER BY date ASC

        """, (f"-{days - 1} days",)).fetchall()

    return [dict(row) for row in rows]


# Delete an individual scan

def delete_scan(scan_id):

    initialize_database()

    with get_connection() as connection:

        cursor = connection.execute("""
            DELETE FROM scans
            WHERE scan_id = ?
        """, (scan_id,))

        return cursor.rowcount > 0


# Clear all scan history

def clear_history():

    initialize_database()

    with get_connection() as connection:

        cursor = connection.execute(
            "DELETE FROM scans"
        )

        return cursor.rowcount


# Test database functionality

if __name__ == "__main__":

    from detector import scan_email

    initialize_database()

    print("\n" + "=" * 50)
    print("PHISHTRACE DATABASE ENGINE")
    print("=" * 50)

    print("\nDatabase initialized successfully.")
    print("Database location:", DB_PATH)

    # Sample phishing email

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

    # Save test scan

    scan_id = save_scan(result)

    print("\nScan saved successfully.")
    print("Scan ID:", scan_id)

    # Test dashboard statistics

    print("\nDASHBOARD STATISTICS")
    print("-" * 50)

    stats = get_dashboard_stats()

    for key, value in stats.items():

        print(
            key.replace("_", " ").title(),
            ":",
            value
        )

    # Test scan history

    print("\nSCAN HISTORY")
    print("-" * 50)

    for scan in get_scan_history():

        print(
            scan["scan_id"],
            "|",
            scan["risk"],
            "|",
            scan["overall_score"]
        )

    # Test report retrieval

    report = get_scan_by_id(scan_id)

    assert report is not None
    assert report["scan_id"] == scan_id

    print("\nReport retrieved successfully.")

    print("\n" + "=" * 50)
    print("DATABASE TEST COMPLETED SUCCESSFULLY")
    print("=" * 50)

