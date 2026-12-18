"""Poll Gmail history and analyze newly delivered inbox messages."""

import base64
import os
import time
from email.header import decode_header, make_header
from email.utils import parseaddr
from html.parser import HTMLParser

import requests

from database import (
    get_scanner_value,
    initialize_database,
    save_analysis,
    set_scanner_value,
    was_message_scanned,
)
from detector import analyze_email
from virustotal import scan_iocs


GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
POLL_SECONDS = 30
HTTP_TIMEOUT = 20
_CACHED_ACCESS_TOKEN = None
_TOKEN_EXPIRES_AT = 0


class TextExtractor(HTMLParser):
    """Extract readable text from HTML-only email bodies."""

    def __init__(self):
        super().__init__()
        self.parts = []
        self.hidden_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden_depth += 1
        elif tag in ("p", "br", "div", "li", "tr") and not self.hidden_depth:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.hidden_depth:
            self.hidden_depth -= 1
        elif tag in ("p", "div", "li", "tr") and not self.hidden_depth:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden_depth:
            self.parts.append(data)


def gmail_is_configured():
    return all(os.getenv(name) for name in (
        "GMAIL_CLIENT_ID",
        "GMAIL_CLIENT_SECRET",
        "GMAIL_REFRESH_TOKEN",
    ))


def _access_token():
    global _CACHED_ACCESS_TOKEN, _TOKEN_EXPIRES_AT
    if _CACHED_ACCESS_TOKEN and time.time() < _TOKEN_EXPIRES_AT - 60:
        return _CACHED_ACCESS_TOKEN

    if not gmail_is_configured():
        raise RuntimeError(
            "Set GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET, and "
            "GMAIL_REFRESH_TOKEN before starting the Gmail scanner."
        )

    response = requests.post(
        GOOGLE_TOKEN_URL,
        data={
            "client_id": os.environ["GMAIL_CLIENT_ID"],
            "client_secret": os.environ["GMAIL_CLIENT_SECRET"],
            "refresh_token": os.environ["GMAIL_REFRESH_TOKEN"],
            "grant_type": "refresh_token",
        },
        timeout=HTTP_TIMEOUT,
    )
    response.raise_for_status()
    token_data = response.json()
    _CACHED_ACCESS_TOKEN = token_data["access_token"]
    _TOKEN_EXPIRES_AT = time.time() + int(token_data.get("expires_in", 3600))
    return _CACHED_ACCESS_TOKEN


class GmailClient:
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {_access_token()}"})

    def get(self, path, params=None):
        response = self.session.get(
            f"{GMAIL_API}/{path}", params=params, timeout=HTTP_TIMEOUT
        )
        response.raise_for_status()
        return response.json()

    def profile(self):
        return self.get("profile")

    def message(self, message_id):
        return self.get(f"messages/{message_id}", {"format": "full"})

    def history(self, start_history_id):
        ids = set()
        page_token = None
        latest_history_id = str(start_history_id)

        while True:
            params = {"startHistoryId": start_history_id, "historyTypes": "messageAdded"}
            if page_token:
                params["pageToken"] = page_token
            data = self.get("history", params)
            latest_history_id = str(data.get("historyId", latest_history_id))
            for entry in data.get("history", []):
                for added in entry.get("messagesAdded", []):
                    message_id = added.get("message", {}).get("id")
                    if message_id:
                        ids.add(message_id)
            page_token = data.get("nextPageToken")
            if not page_token:
                break

        return ids, latest_history_id


def _decode_body(data):
    if not data:
        return ""
    data += "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data.encode("ascii")).decode(
        "utf-8", errors="replace"
    )


def _walk_parts(part, plain_text, html_text):
    mime_type = part.get("mimeType", "")
    body = _decode_body(part.get("body", {}).get("data", ""))
    if mime_type == "text/plain" and body:
        plain_text.append(body)
    elif mime_type == "text/html" and body:
        html_text.append(body)
    for child in part.get("parts", []):
        _walk_parts(child, plain_text, html_text)


def _message_content(message):
    headers = {
        item.get("name", "").lower(): item.get("value", "")
        for item in message.get("payload", {}).get("headers", [])
    }
    sender = parseaddr(str(make_header(decode_header(headers.get("from", "")))))[1]
    subject = str(make_header(decode_header(headers.get("subject", "(no subject)"))))

    plain_text, html_text = [], []
    _walk_parts(message.get("payload", {}), plain_text, html_text)
    body = "\n".join(plain_text).strip()
    if not body and html_text:
        extractor = TextExtractor()
        for html in html_text:
            extractor.feed(html)
        body = " ".join(" ".join(extractor.parts).split())
    return sender or "unknown", subject or "(no subject)", body


def _scan_message(client, message_id):
    source_id = f"gmail:{message_id}"
    if was_message_scanned(source_id):
        return False

    message = client.message(message_id)
    if "INBOX" not in message.get("labelIds", []):
        return False
    sender, subject, body = _message_content(message)
    sender = sender[:254]
    subject = subject[:500]
    body = body[:10000]
    result = analyze_email(sender, subject, body)
    result["virustotal"] = scan_iocs(result.get("iocs", []))
    save_analysis(
        sender,
        subject,
        result,
        source="gmail",
        source_id=source_id,
    )
    return True


def poll_once(client):
    """Scan messages added since the saved Gmail history checkpoint."""
    set_scanner_value("gmail_last_error", "")
    checkpoint = get_scanner_value("gmail_history_id")
    profile = client.profile()
    current_history_id = str(profile["historyId"])

    if not checkpoint:
        set_scanner_value("gmail_history_id", current_history_id)
        set_scanner_value("gmail_last_poll", time.strftime("%Y-%m-%d %H:%M:%S"))
        print("Gmail scanner ready; monitoring messages delivered from now on.")
        return 0

    try:
        message_ids, new_checkpoint = client.history(checkpoint)
    except requests.HTTPError as exc:
        # Gmail history IDs expire after a period of mailbox inactivity.
        if exc.response is not None and exc.response.status_code == 404:
            set_scanner_value("gmail_history_id", current_history_id)
            set_scanner_value("gmail_last_poll", time.strftime("%Y-%m-%d %H:%M:%S"))
            print("Gmail history expired; monitoring from the current checkpoint.")
            return 0
        raise

    scanned = 0
    failures = []
    for message_id in sorted(message_ids):
        try:
            scanned += int(_scan_message(client, message_id))
        except Exception as exc:
            failures.append(f"{message_id}: {exc}")

    # Keep the old checkpoint if any message failed so it can be retried.
    if not failures:
        set_scanner_value("gmail_history_id", new_checkpoint)
        set_scanner_value("gmail_last_poll", time.strftime("%Y-%m-%d %H:%M:%S"))
    else:
        set_scanner_value("gmail_last_error", "; ".join(failures)[:1000])

    set_scanner_value("gmail_last_scan_count", scanned)
    set_scanner_value("gmail_last_poll", time.strftime("%Y-%m-%d %H:%M:%S"))
    return scanned


def run():
    initialize_database()
    if not gmail_is_configured():
        raise RuntimeError(
            "Gmail scanning is not configured. See README.md for OAuth setup."
        )

    print(f"Gmail inbox scanner started; polling every {POLL_SECONDS} seconds.")
    while True:
        try:
            scanned = poll_once(GmailClient())
            if scanned:
                print(f"Analyzed {scanned} new Gmail message(s).")
        except Exception as exc:
            error = str(exc)
            set_scanner_value("gmail_last_error", error[:1000])
            print(f"Gmail scanner error: {error}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    run()
