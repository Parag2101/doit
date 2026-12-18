
import sqlite3
import json

from datetime import datetime, timedelta

DB_NAME = "phishing.db"


def get_connection():

    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row

    return conn


def initialize_database():

    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT,
            subject TEXT,
            score INTEGER,
            risk TEXT,
            findings TEXT,
            analyzed_at TEXT
        )
    """)

    # Add new columns safely to an existing database
    existing_columns = {
        row["name"]
        for row in conn.execute(
            "PRAGMA table_info(analyses)"
        ).fetchall()
    }

    if "iocs_json" not in existing_columns:
        conn.execute(
            "ALTER TABLE analyses ADD COLUMN iocs_json TEXT"
        )

    if "virustotal_json" not in existing_columns:
        conn.execute(
            "ALTER TABLE analyses ADD COLUMN virustotal_json TEXT"
        )

    if "source" not in existing_columns:
        conn.execute(
            "ALTER TABLE analyses ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'"
        )

    if "source_id" not in existing_columns:
        conn.execute(
            "ALTER TABLE analyses ADD COLUMN source_id TEXT"
        )

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_analyses_source_id
        ON analyses(source_id)
        WHERE source_id IS NOT NULL
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scanner_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


def save_analysis(sender, subject, result, source="manual", source_id=None):

    conn = get_connection()

    findings = "; ".join(result.get("findings", []))

    iocs_json = json.dumps(
        result.get("iocs", []),
        ensure_ascii=False
    )

    virustotal_json = json.dumps(
        result.get("virustotal", {}),
        ensure_ascii=False
    )

    conn.execute("""
        INSERT INTO analyses
        (
            sender,
            subject,
            score,
            risk,
            findings,
            analyzed_at,
            iocs_json,
            virustotal_json,
            source,
            source_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        sender,
        subject,
        result["score"],
        result["risk"],
        findings,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        iocs_json,
        virustotal_json,
        source,
        source_id
    ))

    conn.commit()
    conn.close()


def get_scanner_value(key):
    conn = get_connection()
    row = conn.execute(
        "SELECT value FROM scanner_state WHERE key = ?",
        (key,)
    ).fetchone()
    conn.close()
    return row["value"] if row else None


def set_scanner_value(key, value):
    conn = get_connection()
    conn.execute("""
        INSERT INTO scanner_state (key, value)
        VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
    """, (key, str(value)))
    conn.commit()
    conn.close()


def was_message_scanned(source_id):
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM analyses WHERE source_id = ?",
        (source_id,)
    ).fetchone()
    conn.close()
    return row is not None


def get_history():

    conn = get_connection()

    records = conn.execute("""
        SELECT *
        FROM analyses
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return records


def get_statistics():

    conn = get_connection()

    total = conn.execute(
        "SELECT COUNT(*) FROM analyses"
    ).fetchone()[0]

    high = conn.execute(
        "SELECT COUNT(*) FROM analyses WHERE risk='High'"
    ).fetchone()[0]

    medium = conn.execute(
        "SELECT COUNT(*) FROM analyses WHERE risk='Medium'"
    ).fetchone()[0]

    low = conn.execute(
        "SELECT COUNT(*) FROM analyses WHERE risk='Low'"
    ).fetchone()[0]

    conn.close()

    return {
        "total": total,
        "high": high,
        "medium": medium,
        "low": low
    }


def get_siem_data():

    conn = get_connection()

    # Last seven calendar days
    today = datetime.now().date()

    dates = [
        today - timedelta(days=i)
        for i in reversed(range(7))
    ]

    labels = []
    daily_counts = []

    for day in dates:

        date_string = day.strftime("%Y-%m-%d")

        count = conn.execute("""
            SELECT COUNT(*)
            FROM analyses
            WHERE DATE(analyzed_at) = ?
        """, (date_string,)).fetchone()[0]

        labels.append(day.strftime("%d %b"))
        daily_counts.append(count)

    # Count common detection findings
    records = conn.execute("""
        SELECT findings
        FROM analyses
    """).fetchall()

    indicator_counts = {}

    for record in records:

        findings = record["findings"] or ""

        for finding in findings.split(";"):

            finding = finding.strip()

            if finding:
                indicator_counts[finding] = (
                    indicator_counts.get(finding, 0) + 1
                )

    top_indicators = sorted(
        indicator_counts.items(),
        key=lambda item: item[1],
        reverse=True
    )[:5]

    # Retrieve five recent analyses
    recent = conn.execute("""
        SELECT *
        FROM analyses
        ORDER BY id DESC
        LIMIT 5
    """).fetchall()

    # Get IOC and VirusTotal information from latest analysis
    latest = conn.execute("""
        SELECT iocs_json, virustotal_json
        FROM analyses
        ORDER BY id DESC
        LIMIT 1
    """).fetchone()

    latest_iocs = []
    virustotal = {}

    if latest:

        try:
            latest_iocs = json.loads(
                latest["iocs_json"] or "[]"
            )
        except (ValueError, TypeError):
            latest_iocs = []

        try:
            virustotal = json.loads(
                latest["virustotal_json"] or "{}"
            )
        except (ValueError, TypeError):
            virustotal = {}

    conn.close()

    return {
        "labels": labels,
        "daily_counts": daily_counts,
        "top_indicators": [
            item[0] for item in top_indicators
        ],
        "indicator_counts": [
            item[1] for item in top_indicators
        ],
        "recent": recent,
        "latest_iocs": latest_iocs,
        "virustotal": virustotal
    }
