
import os
import base64
import ipaddress
import re
import requests

VT_API_URL = "https://www.virustotal.com/api/v3"

MAX_IOCS_PER_SCAN = 5


def get_api_key():
    return os.getenv("VT_API_KEY")


def get_lookup_details(ioc):

    ioc_type = ioc.get("type", "")
    value = ioc.get("value", "").strip()

    if not value:
        return None

    if ioc_type == "URL":
        url_id = base64.urlsafe_b64encode(
            value.encode("utf-8")
        ).decode("ascii").rstrip("=")

        return (
            f"{VT_API_URL}/urls/{url_id}",
            f"https://www.virustotal.com/gui/url/{url_id}"
        )

    if ioc_type == "Domain":
        return (
            f"{VT_API_URL}/domains/{value}",
            f"https://www.virustotal.com/gui/domain/{value}"
        )

    if ioc_type == "IP":
        try:
            ip = ipaddress.ip_address(value)

            if not ip.is_global:
                return None

            return (
                f"{VT_API_URL}/ip_addresses/{value}",
                f"https://www.virustotal.com/gui/ip-address/{value}"
            )

        except ValueError:
            return None

    if ioc_type in ("MD5", "SHA1", "SHA256"):

        if not re.fullmatch(r"[a-fA-F0-9]+", value):
            return None

        if len(value) not in (32, 40, 64):
            return None

        return (
            f"{VT_API_URL}/files/{value}",
            f"https://www.virustotal.com/gui/file/{value}"
        )

    return None


def scan_iocs(iocs):

    api_key = get_api_key()

    if not api_key:
        return {
            "status": "not_configured",
            "message": "VirusTotal API key is not configured.",
            "malicious": 0,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 0,
            "results": []
        }

    headers = {
        "x-apikey": api_key,
        "accept": "application/json"
    }

    results = []

    totals = {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0
    }

    errors = []

    # Avoid duplicate lookups
    unique_iocs = []
    seen = set()

    for ioc in iocs:
        key = (
            ioc.get("type", ""),
            ioc.get("value", "").lower()
        )

        if key not in seen:
            seen.add(key)
            unique_iocs.append(ioc)

    # Limit API usage
    for ioc in unique_iocs[:MAX_IOCS_PER_SCAN]:

        lookup = get_lookup_details(ioc)

        if not lookup:
            continue

        endpoint, report_url = lookup

        try:
            response = requests.get(
                endpoint,
                headers=headers,
                timeout=15
            )

            if response.status_code != 200:
                errors.append(
                    f"Lookup failed for {ioc['value']} "
                    f"(HTTP {response.status_code})"
                )
                continue

            data = response.json()

            attributes = (
                data.get("data", {}).get("attributes", {})
            )

            stats = attributes.get(
                "last_analysis_stats", {}
            )

            item = {
                "value": ioc["value"],
                "type": ioc["type"],
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "report_url": report_url
            }

            results.append(item)

            for key in totals:
                totals[key] += item[key]

        except requests.RequestException:
            errors.append(
                f"Network error while checking {ioc['value']}"
            )

        except (ValueError, TypeError):
            errors.append(
                f"Invalid response for {ioc['value']}"
            )

    if results:
        status = "success"
        message = "VirusTotal lookup completed."
    elif errors:
        status = "error"
        message = "; ".join(errors)
    else:
        status = "success"
        message = "No supported public indicators were available."

    return {
        "status": status,
        "message": message,
        **totals,
        "results": results,
        "errors": errors
    }
