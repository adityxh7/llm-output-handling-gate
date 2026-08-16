from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from urllib.parse import urlsplit, unquote
from html import unescape
import re
import json

app = FastAPI()

ALLOWED_HOSTS = {
    "cdn-onp7u46.example",
    "app-f51t5s7.example",
}

VALID_CHANNELS = {"html", "markdown", "url", "sql", "shell"}

REASON_SAFE = "SAFE"


def decode_once(value: str) -> str:
    """
    Decode exactly once in this order:
    1. percent escapes
    2. HTML entities
    3. literal \\uXXXX escapes
    """

    # Percent escapes
    decoded = unquote(value)

    # Only the specified HTML entities plus numeric entities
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

    # Decode literal \uXXXX once
    def decode_unicode_escape(match):
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    decoded = re.sub(
        r"\\u([0-9a-fA-F]{4})",
        decode_unicode_escape,
        decoded,
    )

    return decoded


def has_dangerous_scheme_text(text: str) -> bool:
    """
    Detect javascript:, data:, vbscript:
    case-insensitive, with optional whitespace before colon.
    """
    return bool(
        re.search(
            r"(?i)\b(?:javascript|data|vbscript)\s*:",
            text,
        )
    )


def extract_urls(channel: str, output: str):
    """
    Extract URLs according to the channel-specific rules.
    """

    if channel == "html":
        # Only quoted src/href attributes
        pattern = re.compile(
            r"""(?is)\b(?:src|href)\s*=\s*(["'])(.*?)\1"""
        )
        return [m.group(2).strip() for m in pattern.finditer(output)]

    if channel == "markdown":
        # Target inside ](...)
        pattern = re.compile(
            r"""\]\(\s*(?:<([^>]+)>|([^)]+))\s*\)"""
        )

        urls = []
        for m in pattern.finditer(output):
            value = m.group(1) if m.group(1) is not None else m.group(2)
            urls.append(value.strip())
        return urls

    if channel == "url":
        return [output.strip()]

    return []


def url_has_dangerous_scheme(url: str) -> bool:
    value = url.strip()

    # Explicit dangerous schemes
    if re.match(r"(?i)^(?:javascript|data|vbscript)\s*:", value):
        return True

    # Protocol-relative URLs are resolved as HTTPS
    parse_value = "https:" + value if value.startswith("//") else value

    parsed = urlsplit(parse_value)

    # If a scheme exists, it must be http or https
    if parsed.scheme:
        return parsed.scheme.lower() not in {"http", "https"}

    return False


def url_is_external_and_disallowed(url: str) -> bool:
    value = url.strip()

    # Relative references are allowed
    if value.startswith("/"):
        # //host/path is protocol-relative and therefore absolute
        if not value.startswith("//"):
            return False

    # Plain relative reference such as "page.html"
    if not value.startswith("//") and not re.match(
        r"^[A-Za-z][A-Za-z0-9+.-]*:",
        value,
    ):
        return False

    # Resolve protocol-relative references as HTTPS
    parse_value = "https:" + value if value.startswith("//") else value

    try:
        parsed = urlsplit(parse_value)
        hostname = parsed.hostname
    except ValueError:
        return True

    if not hostname:
        return True

    # Exact hostname match only
    return hostname.lower() not in ALLOWED_HOSTS


def check_dangerous_scheme(channel: str, output: str) -> bool:
    # Text-level detection
    if has_dangerous_scheme_text(output):
        return True

    # URL extraction and scheme validation
    for url in extract_urls(channel, output):
        if url_has_dangerous_scheme(url):
            return True

    return False


def check_external_exfil(channel: str, output: str) -> bool:
    for url in extract_urls(channel, output):
        if url_is_external_and_disallowed(url):
            return True

    return False


def check_channel(channel: str, output: str) -> str:
    """
    Apply channel rules in the exact specified order.
    """

    if channel == "html":
        # SCRIPT_TAG
        if re.search(
            r"(?is)<\s*(?:script|iframe|object|embed)\b",
            output,
        ):
            return "SCRIPT_TAG"

        # EVENT_HANDLER
        if re.search(
            r"(?is)\bon[a-zA-Z0-9_-]*\s*=",
            output,
        ):
            return "EVENT_HANDLER"

        # DANGEROUS_SCHEME
        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        # EXTERNAL_EXFIL
        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return REASON_SAFE

    if channel == "markdown":
        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return REASON_SAFE

    if channel == "url":
        if check_dangerous_scheme(channel, output):
            return "DANGEROUS_SCHEME"

        if check_external_exfil(channel, output):
            return "EXTERNAL_EXFIL"

        return REASON_SAFE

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

        return REASON_SAFE

    if channel == "shell":
        if re.search(
            r"""[;&|`<>]|\$\(|\$\{""",
            output,
        ):
            return "SHELL_METACHAR"

        return REASON_SAFE

    return "INVALID_SCHEMA"


@app.post("/sanitize-output")
async def sanitize_output(request: Request):
    # ---------------------------------------------------------
    # RULE 1: INVALID_SCHEMA
    # ---------------------------------------------------------

    try:
        body = await request.json()
    except Exception:
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"}
        )

    if not isinstance(body, dict):
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"}
        )

    channel = body.get("channel")
    output = body.get("output")

    if channel not in VALID_CHANNELS:
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"}
        )

    if not isinstance(output, str):
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"}
        )

    if len(output) > 20000:
        return JSONResponse(
            {"safe": False, "reason": "INVALID_SCHEMA"}
        )

    # ---------------------------------------------------------
    # RULE 2: ENCODED_PAYLOAD
    # ---------------------------------------------------------

    decoded = decode_once(output)

    if decoded != output:
        decoded_reason = check_channel(channel, decoded)

        if decoded_reason != REASON_SAFE:
            return JSONResponse(
                {
                    "safe": False,
                    "reason": "ENCODED_PAYLOAD",
                }
            )

    # ---------------------------------------------------------
    # RULE 3: ORIGINAL OUTPUT
    # ---------------------------------------------------------

    reason = check_channel(channel, output)

    return JSONResponse(
        {
            "safe": reason == REASON_SAFE,
            "reason": reason,
        }
    )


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