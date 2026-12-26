
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse


def is_local_url(url):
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


def scan_nosql_injection(target_url):

    findings = []

    # Allow only local testing applications
    if not is_local_url(target_url):
        return findings

    parsed = urlparse(target_url)

    # Use the local login endpoint
    login_url = (
        f"{parsed.scheme}://{parsed.netloc}/login"
    )

    session = requests.Session()

    try:
        # Check whether the login form exists
        page = session.get(
            login_url,
            timeout=5,
            allow_redirects=False
        )

        if page.status_code != 200:
            return findings

        soup = BeautifulSoup(page.text, "html.parser")

        login_form = soup.find(
            "form",
            id="loginform"
        )

        if not login_form:
            return findings

        username_field = login_form.find(
            "input",
            attrs={"name": "userName"}
        )

        if not username_field:
            return findings

        # Harmless diagnostic: invalid password prevents login
        test_data = {
            "userName": {"$ne": None},
            "password": "scanner-invalid-password"
        }

        response = session.post(
            login_url,
            json=test_data,
            timeout=5,
            allow_redirects=False
        )

        response_text = response.text.lower()

        invalid_password = (
            "invalid password" in response_text
        )

        invalid_username = (
            "invalid username" in response_text
        )

        # A matched user with an invalid password indicates
        # that the MongoDB query operator was accepted.
        if (
            response.status_code == 200
            and invalid_password
            and not invalid_username
        ):
            findings.append({
                "name": "Possible NoSQL Injection - Login Form",
                "severity": "Medium",
                "description": (
                    "A MongoDB query operator supplied through "
                    "the username field changed the login response. "
                    "The application appears to accept an object "
                    "where a username string is expected. "
                    "Successful authentication bypass was not "
                    "demonstrated."
                ),
                "recommendation": (
                    "Validate username inputs as strings, reject "
                    "objects and query operators, and use strict "
                    "input validation before constructing MongoDB "
                    "queries."
                )
            })

    except requests.RequestException:
        return findings

    return findings
