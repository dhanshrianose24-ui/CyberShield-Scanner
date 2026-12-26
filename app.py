
import os

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv
import requests
from urllib.parse import urlparse

from scanner.header_scanner import scan_security_headers
from scanner.form_scanner import scan_forms
from scanner.xss_scanner import scan_reflected_xss
from scanner.nosql_scanner import scan_nosql_injection
from database import save_scan_result, get_scan_history
from scanner.sqli_scanner import scan_sql_injection

load_dotenv()

app = Flask(__name__)
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response

app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY", "development-secret-key"
)

csrf = CSRFProtect(app)


def validate_target(url):
    try:
        parsed = urlparse(url)

        return (
            parsed.scheme in ("http", "https")
            and parsed.hostname in ("localhost", "127.0.0.1")
            and parsed.port is not None
            and parsed.username is None
            and parsed.password is None
        )

    except ValueError:
        return False


@app.route("/", methods=["GET", "POST"])
def index():

    if request.method == "POST":

        target_url = request.form.get("url", "").strip()

        if not validate_target(target_url):
            return render_template(
                "index.html",
                error="Enter a valid localhost URL with a port."
            )

        try:
            # Send request to the local testing website
            response = requests.get(
                target_url,
                timeout=10,
                allow_redirects=False
            )

            findings = []

            # 1. Security Headers Detection
            findings.extend(
                scan_security_headers(response)
            )

            # 2. Form Security Detection
            findings.extend(
                scan_forms(response)
            )

            # 3. Reflected XSS Detection
            try:
                app.logger.warning(
                    "[XSS DEBUG] Scanner started: %s",
                    target_url
                )

                xss_findings = scan_reflected_xss(target_url)

                app.logger.warning(
                    "[XSS DEBUG] Findings: %s",
                    xss_findings
                )

                findings.extend(xss_findings)

            except Exception:
                app.logger.exception("XSS Scanner failed")

                            

            # 4. NoSQL Injection Detection
            try:
                app.logger.warning(
                    "[NoSQL DEBUG] Scanner started: %s",
                    target_url
                )

                nosql_findings = scan_nosql_injection(target_url)

                app.logger.warning(
                    "[NoSQL DEBUG] Findings: %s",
                    nosql_findings
                )

                findings.extend(nosql_findings)

            except Exception:
                app.logger.exception("NoSQL Scanner failed")


            
            # 5. SQL Injection Detection
                        # 5. SQL Injection Detection
            try:
                app.logger.warning(
                    "[SQLi DEBUG] Scanner started: %s",
                    target_url
                )

                sqli_findings = scan_sql_injection(target_url)

                app.logger.warning(
                    "[SQLi DEBUG] Findings: %s",
                    sqli_findings
                )

                findings.extend(sqli_findings)

            except Exception:
                app.logger.exception("SQL Injection Scanner failed")

                            # 5. SQL Injection Detection
            try:
                app.logger.warning(
                    "[SQLi DEBUG] Scanner started: %s",
                    target_url
                )

                sqli_findings = scan_sql_injection(target_url)

                app.logger.warning(
                    "[SQLi DEBUG] Findings: %s",
                    sqli_findings
                )

                findings.extend(sqli_findings)

            except Exception:
                app.logger.exception("SQL Injection Scanner failed")

            # Save all findings in MySQL / MariaDB
            for item in findings:
                save_scan_result(
                    target_url,
                    item["name"],
                    item["severity"],
                    item["description"],
                    item["recommendation"]
                )

            # Display scan results
            return render_template(
                "results.html",
                url=target_url,
                findings=findings,
                status_code=response.status_code
            )

        except requests.RequestException:
            return render_template(
                "index.html",
                error="Unable to connect to the local testing website."
            )

        except Exception:
            app.logger.exception("Scan failed")

            return render_template(
                "index.html",
                error="An unexpected error occurred. Check the terminal."
            )

    return render_template("index.html")

@app.route("/history")
def history():
    results = get_scan_history()

    return render_template(
        "history.html",
        results=results
    )
if __name__ == "__main__":
    app.run(debug=False)
