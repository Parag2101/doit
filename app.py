
from datetime import datetime

from flask import Flask, render_template, request

from detector import analyze_email
from virustotal import scan_iocs
from gmail_scanner import gmail_is_configured

from database import (
    initialize_database,
    save_analysis,
    get_history,
    get_statistics,
    get_siem_data,
    get_scanner_value,
)

app = Flask(__name__)

initialize_database()


def dashboard_data():

    last_poll = get_scanner_value("gmail_last_poll")
    scanner_running = False
    if last_poll:
        try:
            last_poll_at = datetime.strptime(last_poll, "%Y-%m-%d %H:%M:%S")
            scanner_running = (datetime.now() - last_poll_at).total_seconds() < 120
        except ValueError:
            pass

    return {
        "stats": get_statistics(),
        "siem": get_siem_data(),
        "scanner_status": {
            "configured": gmail_is_configured(),
            "running": scanner_running,
            "last_poll": last_poll,
            "last_error": get_scanner_value("gmail_last_error")
        }
    }


@app.route("/", methods=["GET", "POST"])
def home():

    if request.method == "POST":

        sender = request.form.get(
            "sender", ""
        ).strip()

        subject = request.form.get(
            "subject", ""
        ).strip()

        body = request.form.get(
            "body", ""
        ).strip()

        if not sender or not subject or not body:

            return render_template(
                "index.html",
                error="Please fill in all fields.",
                form_data={"sender": sender, "subject": subject, "body": body},
                **dashboard_data()
            )

        if (
            len(sender) > 254
            or len(subject) > 500
            or len(body) > 10000
        ):

            return render_template(
                "index.html",
                error="Input exceeds the permitted length.",
                form_data={"sender": sender, "subject": subject, "body": body},
                **dashboard_data()
            )

        # Step 1: Phishing detection and IOC extraction
        result = analyze_email(
            sender,
            subject,
            body
        )

        # Step 2: VirusTotal lookup
        result["virustotal"] = scan_iocs(
            result.get("iocs", [])
        )

        # Step 3: Save complete analysis
        save_analysis(
            sender,
            subject,
            result
        )

        # Step 4: Show investigation result
        return render_template(
            "result.html",
            sender=sender,
            subject=subject,
            result=result
        )

    return render_template(
        "index.html",
        **dashboard_data()
    )


@app.route("/history")
def history():

    records = get_history()

    return render_template(
        "history.html",
        records=records,
        stats=get_statistics()
    )


@app.route("/dashboard")
def dashboard():

    return render_template(
        "index.html",
        **dashboard_data()
    )


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
