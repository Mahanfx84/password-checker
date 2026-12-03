"""Core password strength analysis.

The score is based on an entropy estimate, then reduced by penalties for
patterns attackers try first: common passwords, keyboard walks, sequences
and repeated characters.
"""

from __future__ import annotations

import hashlib
import math
import re
import string
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890")
SEQUENCES = (string.ascii_lowercase, string.digits)

LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i",
                          "0": "o", "$": "s", "5": "s", "7": "t"})

LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")


@dataclass
class Result:
    password_length: int
    entropy_bits: float
    score: int  # 0..4
    label: str
    warnings: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    crack_time: str = ""

    def to_dict(self) -> dict:
        return {
            "length": self.password_length,
            "entropy_bits": round(self.entropy_bits, 1),
            "score": self.score,
            "label": self.label,
            "crack_time_offline": self.crack_time,
            "warnings": self.warnings,
            "suggestions": self.suggestions,
        }


def _load_common_passwords() -> set[str]:
    try:
        lines = COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return set()
    return {line.strip().lower() for line in lines if line.strip() and not line.startswith("#")}


COMMON_PASSWORDS = _load_common_passwords()


def charset_size(password: str) -> int:
    """Size of the character pool the password draws from."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation or c == " " for c in password):
        size += 33
    if any(ord(c) > 127 for c in password):
        size += 100  # rough allowance for non-ASCII characters
    return size


def estimate_entropy(password: str) -> float:
    """Naive brute-force entropy in bits: length * log2(pool size)."""
    pool = charset_size(password)
    if not password or pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def has_sequence(password: str, min_run: int = 4) -> bool:
    """Detect runs like 'abcd', '4321' or keyboard walks like 'qwer'."""
    lowered = password.lower()
    sources = SEQUENCES + KEYBOARD_ROWS
    for i in range(len(lowered) - min_run + 1):
        chunk = lowered[i:i + min_run]
        for src in sources:
            if chunk in src or chunk[::-1] in src:
                return True
    return False


def has_repeats(password: str, min_run: int = 3) -> bool:
    """Detect the same character repeated, e.g. 'aaa' or '1111'."""
    return re.search(r"(.)\1{%d,}" % (min_run - 1), password) is not None


def is_common(password: str) -> bool:
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        return True
    # Catch "P@ssw0rd"-style substitutions and trailing digits/symbols.
    stripped = re.sub(r"[\d\W_]+$", "", lowered)
    candidates = {lowered.translate(LEET_MAP), stripped, stripped.translate(LEET_MAP)}
    return any(len(c) >= 4 and c in COMMON_PASSWORDS for c in candidates)


def crack_time(entropy_bits: float, guesses_per_second: float = 1e10) -> str:
    """Human-readable average time for an offline attack (fast hash, GPU rig)."""
    seconds = (2 ** entropy_bits) / 2 / guesses_per_second
    units = (("centuries", 3153600000), ("years", 31536000), ("days", 86400),
             ("hours", 3600), ("minutes", 60), ("seconds", 1))
    if seconds < 1:
        return "instantly"
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "centuries" and value > 1000:
                return "more than 1,000 centuries"
            return f"about {value:,.0f} {name}"
    return "instantly"


def check_password(password: str) -> Result:
    """Analyze a password and return a scored Result."""
    entropy = estimate_entropy(password)
    warnings: list[str] = []
    suggestions: list[str] = []

    if is_common(password):
        warnings.append("This is one of the most commonly used passwords.")
        entropy = min(entropy, 10.0)
    if has_sequence(password):
        warnings.append("Contains a sequence or keyboard pattern (e.g. 'abcd', 'qwer').")
        entropy *= 0.75
    if has_repeats(password):
        warnings.append("Contains repeated characters (e.g. 'aaa').")
        entropy *= 0.85

    if len(password) < 12:
        suggestions.append("Use at least 12 characters; length matters most.")
    if not any(c.isupper() for c in password) or not any(c.islower() for c in password):
        suggestions.append("Mix uppercase and lowercase letters.")
    if not any(c.isdigit() for c in password):
        suggestions.append("Add some digits.")
    if not any(c in string.punctuation for c in password):
        suggestions.append("Add symbols such as ! ? # or %.")
    if warnings:
        suggestions.append("Try a passphrase of 4+ random words, e.g. 'river-lamp-orbit-tiger'.")

    if entropy < 28:
        score = 0
    elif entropy < 36:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 80:
        score = 3
    else:
        score = 4

    return Result(
        password_length=len(password),
        entropy_bits=entropy,
        score=score,
        label=LABELS[score],
        warnings=warnings,
        suggestions=suggestions if score < 4 else [],
        crack_time=crack_time(entropy),
    )


def pwned_count(password: str, timeout: float = 5.0) -> int:
    """Return how many times the password appears in known data breaches.

    Uses the Have I Been Pwned range API with k-anonymity: only the first
    5 characters of the SHA-1 hash leave this machine, never the password.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
