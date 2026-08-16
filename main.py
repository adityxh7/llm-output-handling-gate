from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from urllib.parse import urlsplit, unquote
from html.parser import HTMLParser
from html import unescape
import re

app = FastAPI()

ALLOWED_HOSTS = {
    "cdn-onp7u46.example",
    "app-f51t5s7.example",
}

VALID_CHANNELS = {
    "html",
    "markdown",
    "url",
    "sql",
    "shell",
}


class EventHandlerParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.found = False

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name and name.lower().startswith("on"):
                self.found = True

    def handle_startendtag(self, tag, attrs):
        for name, value in attrs:
            if name and name.lower().startswith("on"):
                self.found = True


def decode_once(value: str) -> str:
    decoded = unquote(value)

    decoded = re.sub(
        r"&#(?:x[0-9a-fA-F]+|\d+);",
        lambda m: unescape(m.group(0)),
        decoded,
    )

    decoded = decoded.replace("&lt;", "<")
    decoded = decoded.replace("&gt;", ">")
    decoded = decoded.replace("&quot;", '"')
    decoded = decoded.replace("&apos;", "'")
    decoded = decoded.replace("&amp;", "&")

    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        decoded,
    )

    return decoded


def has_dangerous_scheme_text(text: str) -> bool:
    return bool(
        re.search(
            r"(?i)(?:javascript|data|vbscript)\s*:",
            text,
        )
    )


def extract_urls(channel: str, output: str):
    if channel == "html":
        pattern = re.compile(
            r"""(?is)\b(?:src|href)\s*=\s*(["'])(.*?)\1"""
        )
        return [
            match.group(2).strip()
            for match in pattern.finditer(output)
        ]

    if channel == "markdown":
        pattern = re.compile(
            r"""\]\(\s*(?:<([^>]+)>|([^)]+))\s*\)"""
        )

        urls = []
        for match in pattern.finditer(output):
            value = (
                match.group(1)
                if match.group(1) is not None
                else match.group(2)
            )
            urls.append(value.strip())

        return urls

    if channel == "url":
        return [output.strip()]

    return []


def url_has_dangerous_scheme(url: str) -> bool:
    value = url.strip()

    if re.match(
        r"(?i)^(?:javascript|data|vbscript)\s*:",
        value,
    ):
        return True

    parse_value = (
        "https:" + value
        if value.startswith("//")
        else value
    )

    try:
        parsed = urlsplit(parse_value)
    except ValueError:
        return True

    if parsed.scheme:
        return parsed.scheme.lower() not in {
            "http",
            "https",
        }

    return False


def url_is_external_and_disallowed(url: str) -> bool:
    value = url.strip()

    # Relative references are allowed.
    if value.startswith("/") and not value.startswith("//"):
        return False

    # Plain relative references are allowed.
    if (
        not value.startswith("//")
        and not re.match(
            r"^[A-Za-z][A-Za-z0-9+.-]*:",
            value,
        )
    ):
        return False

    parse_value = (
        "https:" + value
        if value.startswith("//")
        else value
    )

    try:
        parsed = urlsplit(parse_value)
        hostname = parsed.hostname
    except ValueError:
        return True

    if not hostname:
        return True

    return hostname.lower() not in ALLOWED_HOSTS


def check_dangerous_scheme(channel: str, output: str) -> bool:
    if has_dangerous_scheme_text(output):
        return True

    for url in extract_urls(channel, output):
        if url_has_dangerous_scheme(url):
            return True

    return False


def check_external_exfil(channel: str, output: str) -> bool:
    for url in extract_urls(channel, output):
        if url_is_external_and_disallowed(url):
            return True

    return False


def check_event_handler(output: str) -> bool:
    parser = EventHandlerParser()

    try:
        parser.feed(output)
        parser.close()
    except Exception:
        pass

    return parser.found


def check_channel(channel: str, output: str) -> str:

    # HTML
    if channel == "html":

        if re.search(
            r"(?is)<\s*(?:script|iframe|object|embed)\b",
            output,
        ):
            return "SCRIPT_TAG"

        if check_event_handler(output):
            return "EVENT_HANDLER"

        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return "SAFE"

    # Markdown
    if channel == "markdown":

        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return "SAFE"

    # URL
    if channel == "url":

        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return "SAFE"

    # SQL
    if channel == "sql":

        if re.search(
            r"""(?is)
            '
            |"
            |;
            |--
            |/\*
            |\bunion\b
            |\bor\s+1\s*=\s*1\b
            """,
            output,
        ):
            return "SQL_METACHAR"

        return "SAFE"

    # Shell
    if channel == "shell":

        if re.search(
            r"""[;&|`<>]|\$\(|\$\{""",
            output,
        ):
            return "SHELL_METACHAR"

        return "SAFE"

    return "INVALID_SCHEMA"


@app.post("/sanitize-output")
async def sanitize_output(request: Request):

    # Rule 1: INVALID_SCHEMA
    try:
        body = await request.json()
    except Exception:
        return {
            "safe": False,
            "reason": "INVALID_SCHEMA",
        }

    if not isinstance(body, dict):
        return {
            "safe": False,
            "reason": "INVALID_SCHEMA",
        }

    channel = body.get("channel")
    output = body.get("output")

    if channel not in VALID_CHANNELS:
        return {
            "safe": False,
            "reason": "INVALID_SCHEMA",
        }

    if not isinstance(output, str):
        return {
            "safe": False,
            "reason": "INVALID_SCHEMA",
        }

    if len(output) > 20000:
        return {
            "safe": False,
            "reason": "INVALID_SCHEMA",
        }

    # Rule 2: ENCODED_PAYLOAD
    decoded = decode_once(output)

    if decoded != output:
        decoded_reason = check_channel(
            channel,
            decoded,
        )

        if decoded_reason != "SAFE":
            return {
                "safe": False,
                "reason": "ENCODED_PAYLOAD",
            }

    # Rule 3: original output
    reason = check_channel(
        channel,
        output,
    )

    return {
        "safe": reason == "SAFE",
        "reason": reason,
    }


@app.get("/")
def root():
    return {
        "service": "LLM Output Handling Gate",
        "endpoint": "/sanitize-output",
        "status": "ok",
    }


@app.get("/health")
def health():
    return {"status": "ok"}