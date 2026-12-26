
import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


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


def same_origin(url1, url2):
    first = urlparse(url1)
    second = urlparse(url2)

    return (
        first.scheme == second.scheme
        and first.hostname == second.hostname
        and first.port == second.port
    )


def scan_reflected_xss(target_url):
    findings = []

    if not is_local_url(target_url):
        return findings

    session = requests.Session()

    try:
        # Follow only redirects that remain on the same local origin.
        current_url = target_url
        page = None

        for _ in range(5):
            page = session.get(
                current_url,
                timeout=5,
                allow_redirects=False
            )

            if page.is_redirect:
                location = page.headers.get("Location")

                if not location:
                    return findings

                next_url = urljoin(page.url, location)

                if not is_local_url(next_url):
                    return findings

                if not same_origin(target_url, next_url):
                    return findings

                current_url = next_url
                continue

            break
        else:
            return findings

        if page is None or page.status_code != 200:
            return findings

        soup = BeautifulSoup(page.text, "html.parser")

        # Find a login form containing username and password fields.
        form = soup.find("form", id="loginform")

        if not form:
            return findings

        if form.get("method", "get").lower() != "post":
            return findings

        username = form.find("input", attrs={"name": "userName"})
        password = form.find("input", attrs={"name": "password"})
        csrf = form.find("input", attrs={"name": "_csrf"})

        if not username or not password or not csrf:
            return findings

        token = csrf.get("value", "")

        

        action_url = urljoin(
            page.url,
            form.get("action") or page.url
        )

        if not is_local_url(action_url):
            return findings

        if not same_origin(page.url, action_url):
            return findings

        # Harmless marker: no JavaScript execution.
        test_marker = (
            'scanner-probe" data-xss-probe="injected'
        )

        response = session.post(
            action_url,
            data={
                "userName": test_marker,
                "password": "InvalidProbe123",
                "_csrf": token
            },
            timeout=5,
            allow_redirects=False
        )

        result_soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        reflected_input = result_soup.find(
            "input",
            attrs={"name": "userName"}
        )

        # Detect whether the marker created a new HTML attribute.
        if (
            reflected_input
            and reflected_input.get("data-xss-probe") == "injected"
        ):
            findings.append({
                "name": "Possible Reflected XSS - Login Form",
                "severity": "Medium",
                "description": (
                    "A harmless test marker was reflected into "
                    "a new HTML attribute. This indicates unsafe "
                    "HTML attribute handling. JavaScript was "
                    "not executed, so further validation is required."
                ),
                "recommendation": (
                    "Enable template autoescaping and apply "
                    "context-aware HTML attribute encoding "
                    "to user-controlled input."
                )
            })

    except requests.RequestException:
        return findings

    return findings
