
import os
import time
from flask import session, send_file
from io import BytesIO
from datetime import datetime
from html import escape

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    HRFlowable
)

from flask import Flask, render_template, request, redirect
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv
import requests
from urllib.parse import urlparse

from scanner.header_scanner import scan_security_headers
from scanner.form_scanner import scan_forms
from scanner.xss_scanner import scan_reflected_xss
from scanner.nosql_scanner import scan_nosql_injection
from scanner.sqli_scanner import scan_sql_injection


from database import (
    save_scan_result,
    get_scan_history,
    update_verification
)


load_dotenv()

app = Flask(__name__)


# Application security headers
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


# Target URL validation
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

    except (ValueError, TypeError):
        return False


# Main dashboard and scanner
@app.route("/", methods=["GET", "POST"])
def index():

    if request.method == "POST":

        # 1. Get target URL
        target_url = request.form.get("url", "").strip()

        # 2. Check authorization
        consent = request.form.get("consent")
        scope_consent = request.form.get("scope_consent")

        if consent != "yes" or scope_consent != "yes":
            return render_template(
                "index.html",
                error="Authorization is required. Please select both checkboxes before scanning."
            )

        # 3. Validate selected scanning modules
        selected_modules = request.form.getlist("scan_modules")

        allowed_modules = [
            "headers",
            "xss",
            "sqli",
            "csrf"
        ]

        if not selected_modules:
            return render_template(
                "index.html",
                error="Please select at least one scanning module."
            )

        if not all(
            module in allowed_modules
            for module in selected_modules
        ):
            return render_template(
                "index.html",
                error="Invalid scanning module selected."
            )

        # 4. Validate target URL
        if not validate_target(target_url):
            return render_template(
                "index.html",
                error="Enter a valid localhost URL with a port."
            )

        try:

            # 5. Collect HTTP request-response data
            start_time = time.perf_counter()

            response = requests.get(
                target_url,
                timeout=10,
                allow_redirects=False
            )

            end_time = time.perf_counter()

            response_time = round(
                (end_time - start_time) * 1000, 2
            )

            http_details = {
                "method": "GET",
                "status_code": response.status_code,
                "response_time": response_time,
                "content_type": response.headers.get(
                    "Content-Type", "Unknown"
                ),
                "response_size": len(response.content)
            }

            # 6. Initialize findings
            findings = []

            # 7. Security Headers Detection
            findings.extend(
                scan_security_headers(response)
            )

            # 8. Form Identification
            findings.extend(
                scan_forms(response)
            )

            # 9. Reflected XSS Detection
            if "xss" in selected_modules:
                try:
                    app.logger.warning(
                        "[XSS DEBUG] Scanner started: %s",
                        target_url
                    )

                    xss_findings = scan_reflected_xss(
                        target_url
                    )

                    app.logger.warning(
                        "[XSS DEBUG] Findings: %s",
                        xss_findings
                    )

                    findings.extend(xss_findings)

                except Exception:
                    app.logger.exception(
                        "XSS Scanner failed"
                    )

            # 10. NoSQL Injection Detection
            try:
                app.logger.warning(
                    "[NoSQL DEBUG] Scanner started: %s",
                    target_url
                )

                nosql_findings = scan_nosql_injection(
                    target_url
                )

                app.logger.warning(
                    "[NoSQL DEBUG] Findings: %s",
                    nosql_findings
                )

                findings.extend(nosql_findings)

            except Exception:
                app.logger.exception(
                    "NoSQL Scanner failed"
                )

            # 11. SQL Injection Detection
            if "sqli" in selected_modules:
                try:
                    app.logger.warning(
                        "[SQLi DEBUG] Scanner started: %s",
                        target_url
                    )

                    sqli_findings = scan_sql_injection(
                        target_url
                    )

                    app.logger.warning(
                        "[SQLi DEBUG] Findings: %s",
                        sqli_findings
                    )

                    findings.extend(sqli_findings)

                except Exception:
                    app.logger.exception(
                        "SQL Injection Scanner failed"
                    )

            # 12. Save findings in MySQL
            for item in findings:
                save_scan_result(
                    target_url,
                    item["name"],
                    item["severity"],
                    item["description"],
                    item["recommendation"]
                )
            # Store latest scan data for PDF report
            session["latest_scan_report"] = {
                "url": target_url,
                "status_code": response.status_code,
                "http_details": http_details,
                "findings": findings,
                "scan_time": datetime.now().strftime(
                "%d-%m-%Y %H:%M:%S"
            )
}
                

            # 13. Display scan results
            return render_template(
                "results.html",
                url=target_url,
                findings=findings,
                status_code=response.status_code,
                http_details=http_details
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

    # GET request: Display dashboard
    return render_template("index.html")


# Scan History
@app.route("/history")
def history():

    results = get_scan_history()

    return render_template(
        "history.html",
        results=results
    )
# Download Security Scan PDF Report
@app.route("/download-report")
def download_report():

    report = session.get("latest_scan_report")

    if not report:
        return "No scan report available. Please scan a website first.", 404

    buffer = BytesIO()

    pdf = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()
    story = []

    # Report title
    story.append(
        Paragraph("SecureScan Security Report", styles["Title"])
    )

    story.append(Spacer(1, 15))

    # Scan information
    story.append(
        Paragraph("<b>Target URL:</b> " + escape(str(report["url"])),
                  styles["Normal"])
    )

    story.append(
        Paragraph("<b>Scan Date:</b> " + escape(report["scan_time"]),
                  styles["Normal"])
    )

    story.append(
        Paragraph("<b>HTTP Status:</b> " + str(report["status_code"]),
                  styles["Normal"])
    )

    story.append(Spacer(1, 12))

    # HTTP details
    story.append(
        Paragraph("HTTP Request-Response Details", styles["Heading2"])
    )

    details = report["http_details"]

    http_items = [
        ("Request Method", details["method"]),
        ("Response Time", str(details["response_time"]) + " ms"),
        ("Content Type", details["content_type"]),
        ("Response Size", str(details["response_size"]) + " bytes")
    ]

    for label, value in http_items:
        story.append(
            Paragraph(
                "<b>" + escape(str(label)) + ":</b> "
                + escape(str(value)),
                styles["Normal"]
            )
        )

    story.append(Spacer(1, 15))
    story.append(HRFlowable(width="100%"))
    story.append(Spacer(1, 10))

    # Vulnerability findings
    findings = report["findings"]

    story.append(
        Paragraph(
            "Detected Security Issues: " + str(len(findings)),
            styles["Heading2"]
        )
    )

    if findings:

        for index, item in enumerate(findings, start=1):

            story.append(
                Paragraph(
                    f"{index}. {escape(str(item['name']))}",
                    styles["Heading3"]
                )
            )

            story.append(
                Paragraph(
                    "<b>Severity:</b> "
                    + escape(str(item["severity"])),
                    styles["Normal"]
                )
            )

            story.append(Spacer(1, 5))

            story.append(
                Paragraph(
                    "<b>Description:</b> "
                    + escape(str(item["description"])),
                    styles["Normal"]
                )
            )

            story.append(Spacer(1, 5))

            story.append(
                Paragraph(
                    "<b>Recommendation:</b> "
                    + escape(str(item["recommendation"])),
                    styles["Normal"]
                )
            )

            story.append(Spacer(1, 15))

    else:
        story.append(
            Paragraph(
                "No issues were detected by the selected checks.",
                styles["Normal"]
            )
        )

    # Footer
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%"))
    story.append(
        Paragraph(
            "SecureScan | Website Vulnerability Scanner",
            styles["Normal"]
        )
    )

    pdf.build(story)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="SecureScan_Report.pdf",
        mimetype="application/pdf"
    )

# Manual Finding Verification
@app.route("/verify/<int:record_id>", methods=["POST"])
def verify_finding(record_id):

    status = request.form.get("verification_status")
    notes = request.form.get(
        "verification_notes", ""
    ).strip()

    try:
        update_verification(
            record_id,
            status,
            notes
        )

        return redirect("/history")

    except Exception:
        app.logger.exception(
            "Verification update failed"
        )

        return "Unable to update verification", 500


if __name__ == "__main__":
    import os

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000)),
        debug=False
    )
