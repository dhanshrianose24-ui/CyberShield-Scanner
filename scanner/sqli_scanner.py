
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse


def scan_sql_injection(url):
    findings = []

    parsed = urlparse(url)

    # Allow only local testing websites
    if parsed.hostname not in ("localhost", "127.0.0.1"):
        return findings

    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, "html.parser")

        forms = soup.find_all("form")

        # Common SQL error indicators
        sql_errors = [
            "sql syntax",
            "mysql_fetch",
            "mysql error",
            "sqlite error",
            "sqlite3.operationalerror",
            "odbc sql",
            "postgresql error",
            "unclosed quotation mark"
        ]

        for form in forms:
            method = form.get("method", "get").lower()
            action = urljoin(url, form.get("action", ""))

            if method not in ("get", "post"):
                continue

            inputs = form.find_all("input")

            data = {}

            for field in inputs:
                name = field.get("name")

                if name:
                    data[name] = field.get("value", "")

            if not data:
                continue

            # Submit ordinary invalid test values.
            # No SQL operators or authentication bypass payloads.
            for name in data:
                data[name] = "scanner_test_value"

            if method == "post":
                test_response = requests.post(
                    action,
                    data=data,
                    timeout=10,
                    allow_redirects=False
                )
            else:
                test_response = requests.get(
                    action,
                    params=data,
                    timeout=10,
                    allow_redirects=False
                )

            page_text = test_response.text.lower()

            if any(error in page_text for error in sql_errors):
                findings.append({
                    "name": "Possible SQL Injection - Form",
                    "severity": "High",
                    "description": (
                        "The application response contains a database "
                        "error indicator after submitting test input. "
                        "This may indicate unsafe database error handling; "
                        "SQL injection is not confirmed."
                    ),
                    "recommendation": (
                        "Use parameterized SQL queries, validate input, "
                        "and avoid exposing database errors to users."
                    )
                })

                break

    except requests.RequestException:
        pass

    return findings
