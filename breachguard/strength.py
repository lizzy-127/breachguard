"""Simple password strength estimation. Runs fully offline."""

import math
import re

COMMON_PASSWORDS = {
    "password", "password1", "123456", "12345678", "123456789", "qwerty",
    "abc123", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "football", "111111",
}
LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]


def _pool_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"[0-9]", password):
        size += 10
    if re.search(r"[^A-Za-z0-9]", password):
        size += 32
    return size


def _has_sequence(password: str) -> bool:
    p = password.lower()
    return any(
        ord(p[i + 1]) - ord(p[i]) == 1 and ord(p[i + 2]) - ord(p[i + 1]) == 1
        for i in range(len(p) - 2)
    )


def evaluate(password: str) -> dict:
    """Return score (0-4), label, estimated entropy in bits and feedback tips."""
    if not password:
        return {"score": 0, "label": LABELS[0], "entropy_bits": 0.0,
                "feedback": ["Password is empty."]}

    feedback = []
    entropy = len(password) * math.log2(_pool_size(password))

    if password.lower() in COMMON_PASSWORDS:
        entropy = min(entropy, 10.0)
        feedback.append("This is one of the most commonly used passwords.")
    if re.search(r"(.)\1{2,}", password):
        entropy *= 0.8
        feedback.append("Avoid repeating the same character.")
    if _has_sequence(password):
        entropy *= 0.8
        feedback.append("Avoid sequences like abc or 123.")
    if len(password) < 12:
        feedback.append("Use at least 12 characters.")
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        feedback.append("Mix upper and lower case letters.")
    if not re.search(r"[0-9]", password):
        feedback.append("Add some numbers.")
    if not re.search(r"[^A-Za-z0-9]", password):
        feedback.append("Add a symbol.")

    score = 0 if entropy < 28 else 1 if entropy < 36 else 2 if entropy < 60 else 3 if entropy < 80 else 4
    return {"score": score, "label": LABELS[score],
            "entropy_bits": round(entropy, 1), "feedback": feedback}
