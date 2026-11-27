"""
ai_remediation.py – LLM-assisted remediation advice generator.

Sends vulnerability context to the OpenAI Chat Completions API and returns
a short, context-aware fix suggestion.  Falls back gracefully if no API key
is configured or if the network call fails.
"""
from __future__ import annotations

import logging

from config import OPENAI_API_KEY, OPENAI_MODEL

logger = logging.getLogger(__name__)

_SYSTEM_PROMPT = (
    "You are a web application security expert. "
    "Given a vulnerability type, the affected endpoint, the vulnerable parameter, "
    "and the payload that triggered the finding, provide a concise (3-5 bullet points) "
    "developer-facing remediation guide in plain English. "
    "Do not include any offensive techniques or exploit code."
)


def get_remediation(
    vulnerability_type: str,
    endpoint: str,
    parameter: str,
    payload: str,
) -> str:
    """
    Generate AI-assisted remediation advice.

    Returns a text string with fix suggestions, or a default message if the
    API is unavailable or the key is not configured.
    """
    if not OPENAI_API_KEY:
        return _default_advice(vulnerability_type)

    user_message = (
        f"Vulnerability Type: {vulnerability_type}\n"
        f"Affected Endpoint: {endpoint}\n"
        f"Vulnerable Parameter: {parameter}\n"
        f"Triggering Payload: {payload}\n\n"
        "Please provide remediation advice."
    )

    try:
        # Import here so the module loads even if openai is not installed yet.
        from openai import OpenAI  # type: ignore

        client = OpenAI(api_key=OPENAI_API_KEY)
        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=[
                {"role": "system", "content": _SYSTEM_PROMPT},
                {"role": "user",   "content": user_message},
            ],
            max_tokens=400,
            temperature=0.3,
        )
        return response.choices[0].message.content.strip()

    except Exception as exc:  # noqa: BLE001
        logger.warning("AI remediation unavailable: %s", exc)
        return _default_advice(vulnerability_type)


# ---------------------------------------------------------------------------
# Static fallback advice per vulnerability type
# ---------------------------------------------------------------------------
def _default_advice(vuln_type: str) -> str:
    _ADVICE: dict[str, str] = {
        "SQLi": (
            "• Use parameterised queries / prepared statements instead of string concatenation.\n"
            "• Apply an allow-list for expected input formats.\n"
            "• Enable a WAF rule to block SQL meta-characters.\n"
            "• Restrict database account privileges to minimum required.\n"
            "• Log and alert on database errors – do not expose them to the user."
        ),
        "XSS": (
            "• HTML-encode all user-supplied output before rendering in the browser.\n"
            "• Implement a strict Content-Security-Policy (CSP) header.\n"
            "• Validate and sanitise input on the server side.\n"
            "• Use the HTTPOnly and Secure flags on session cookies.\n"
            "• Avoid inserting raw user data into innerHTML, document.write(), or event attributes."
        ),
        "DOM-XSS": (
            "• Avoid passing user-controlled data to dangerous DOM sinks (innerHTML, eval, etc.).\n"
            "• Use textContent instead of innerHTML when inserting user data into the DOM.\n"
            "• Implement a strict Content-Security-Policy with 'unsafe-eval' disallowed.\n"
            "• Sanitise URL fragments and query parameters before DOM insertion.\n"
            "• Conduct code review focusing on DOM XSS sinks."
        ),
        "CSRF": (
            "• Generate and validate a per-session CSRF token for every state-changing request.\n"
            "• Use the SameSite=Strict cookie attribute.\n"
            "• Verify the Origin / Referer header on the server.\n"
            "• Require re-authentication for critical actions.\n"
            "• Consider double-submit cookie pattern as a defence-in-depth measure."
        ),
        "PathTraversal": (
            "• Canonicalise file paths and validate they remain within the expected root.\n"
            "• Use an allow-list of permitted files/directories rather than a deny-list.\n"
            "• Avoid passing user input directly to filesystem APIs.\n"
            "• Drop elevated OS privileges for the web-server process.\n"
            "• Return generic error messages – never expose internal paths."
        ),
        "OpenRedirect": (
            "• Validate redirect targets against an allow-list of permitted URLs.\n"
            "• Avoid user-controlled redirect parameters where possible.\n"
            "• Use relative paths for internal redirects.\n"
            "• Warn users when they are leaving the application domain.\n"
            "• Log and monitor unexpected redirect attempts."
        ),
    }
    return _ADVICE.get(
        vuln_type,
        "• Review the OWASP Top 10 guidance for this vulnerability type.\n"
        "• Apply input validation, output encoding, and least-privilege principles.",
    )
