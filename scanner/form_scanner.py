

from bs4 import BeautifulSoup
from urllib.parse import urljoin


def scan_forms(response):
    findings = []

    soup = BeautifulSoup(response.text, "html.parser")
    forms = soup.find_all("form")

    for index, form in enumerate(forms, start=1):

        action = form.get("action", "")
        method = form.get("method", "get").lower()

        form_action = urljoin(response.url, action)

        inputs = form.find_all(
            ["input", "textarea", "select"]
        )

        csrf_fields = []

        for field in inputs:
            name = field.get("name", "").lower()

            if any(
                token in name
                for token in [
                    "csrf",
                    "_csrf",
                    "authenticity_token"
                ]
            ):
                csrf_fields.append(field)

        if method == "post":

            if not csrf_fields:
                findings.append({
                    "name": f"Possible CSRF Issue - Form {index}",
                    "severity": "Medium",
                    "description": (
                        f"POST form found at {form_action}, "
                        "but no recognizable CSRF token field "
                        "was detected."
                    ),
                    "recommendation": (
                        "Implement server-side CSRF token "
                        "generation and validation."
                    )
                })

            else:
                valid_token = any(
                    field.get("value", "").strip()
                    for field in csrf_fields
                )

                if not valid_token:
                    findings.append({
                        "name": f"Possible CSRF Issue - Form {index}",
                        "severity": "Medium",
                        "description": (
                            f"A CSRF token field was found at "
                            f"{form_action}, but its value is empty."
                        ),
                        "recommendation": (
                            "Generate a unique CSRF token and "
                            "validate it on the server for every "
                            "state-changing request."
                        )
                    })

    return findings
