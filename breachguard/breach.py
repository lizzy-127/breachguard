"""Breach lookup using the Have I Been Pwned range API (k-anonymity)."""

import hashlib

import requests

API_URL = "https://api.pwnedpasswords.com/range/"


class BreachCheckError(Exception):
    """Raised when the breach lookup cannot be completed."""


def sha1_hash(password: str) -> str:
    """Return the uppercase SHA-1 hex digest of a password."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_breach(password: str, timeout: int = 10) -> int:
    """Return how many times a password appears in known breaches (0 = not found).

    Only the first 5 characters of the hash are sent to the API. The rest of
    the hash is compared locally, so the password never leaves this computer.
    The Add-Padding header makes responses a uniform size, which stops an
    observer from guessing the prefix from the response length.
    """
    digest = sha1_hash(password)
    prefix, suffix = digest[:5], digest[5:]

    try:
        response = requests.get(
            API_URL + prefix,
            headers={"Add-Padding": "true", "User-Agent": "breachguard"},
            timeout=timeout,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise BreachCheckError(f"Could not reach the breach database: {exc}") from exc

    for line in response.text.splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix:
            return int(count.strip() or 0)  # padded fake entries have count 0
    return 0
