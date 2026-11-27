"""
target_validator.py – Validates target URLs against the AUTHORIZED_TARGETS list.
The scanner must refuse to run unless the host is explicitly authorised.
"""
from urllib.parse import urlparse

from config import AUTHORIZED_TARGETS


class UnauthorisedTargetError(ValueError):
    """Raised when the caller supplies a target not in AUTHORIZED_TARGETS."""


def validate_target(url: str) -> str:
    """
    Validate *url* against AUTHORIZED_TARGETS.

    Returns the normalised URL (trailing slash stripped) on success.
    Raises UnauthorisedTargetError if the target is not on the allow-list.
    """
    if not url:
        raise UnauthorisedTargetError("Target URL must not be empty.")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnauthorisedTargetError(
            f"Invalid scheme '{parsed.scheme}'. Only http/https are allowed."
        )

    normalised = url.rstrip("/")

    # Match on scheme + host + (optional) port prefix
    for allowed in AUTHORIZED_TARGETS:
        if normalised.startswith(allowed):
            return normalised

    raise UnauthorisedTargetError(
        f"Target '{url}' is NOT in AUTHORIZED_TARGETS.\n"
        f"Allowed targets: {', '.join(AUTHORIZED_TARGETS)}"
    )
