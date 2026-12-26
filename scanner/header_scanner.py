
def scan_security_headers(response):
    findings = []

    security_headers = {
        "Content-Security-Policy": {
            "severity": "High",
            "description": "Content Security Policy header is missing.",
            "recommendation": "Add a suitable Content-Security-Policy header."
        },
        "X-Content-Type-Options": {
            "severity": "Medium",
            "description": "X-Content-Type-Options header is missing.",
            "recommendation": "Set X-Content-Type-Options to nosniff."
        },
        "X-Frame-Options": {
            "severity": "Medium",
            "description": "X-Frame-Options header is missing.",
            "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN."
        },
        "Strict-Transport-Security": {
            "severity": "Medium",
            "description": "HTTP Strict Transport Security header is missing.",
            "recommendation": "Configure HSTS when the website supports HTTPS."
        }
    }

    for header, details in security_headers.items():
        if header not in response.headers:
            findings.append({
                "name": header,
                "severity": details["severity"],
                "description": details["description"],
                "recommendation": details["recommendation"]
            })

    return findings
