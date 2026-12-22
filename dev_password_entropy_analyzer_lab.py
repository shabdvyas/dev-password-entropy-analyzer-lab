"""Estimate password strength with entropy maths plus pattern penalties.

Raw entropy assumes random characters, which humans rarely type, so the
analyzer also detects dictionary words, keyboard walks, sequences,
repeats and dates, then converts the adjusted entropy into crack-time
estimates for online, offline and GPU attackers.
"""

import math
import re
from dataclasses import dataclass, field

COMMON_WORDS = {"password", "admin", "welcome", "letmein", "qwerty",
                "football", "monkey", "dragon", "india", "shabd",
                "secret", "login", "master", "sunshine", "iloveyou"}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
# Guesses per second for three attacker models.
ATTACKERS = {"online (throttled)": 100, "offline (bcrypt)": 10_000,
             "offline GPU (fast hash)": 10_000_000_000}


@dataclass
class PasswordReport:
    password: str
    charset_size: int
    raw_entropy_bits: float
    penalty_bits: float
    findings: list = field(default_factory=list)

    @property
    def effective_bits(self):
        return max(0.0, self.raw_entropy_bits - self.penalty_bits)

    @property
    def grade(self):
        bits = self.effective_bits
        if bits < 28:
            return "very weak"
        if bits < 40:
            return "weak"
        if bits < 60:
            return "reasonable"
        if bits < 80:
            return "strong"
        return "excellent"

    def crack_times(self):
        """Average time to guess half the search space, per attacker."""
        guesses = 2 ** max(self.effective_bits - 1, 0)
        return {name: humanise_seconds(guesses / rate)
                for name, rate in ATTACKERS.items()}

    def describe(self):
        masked = self.password[:2] + "*" * max(len(self.password) - 2, 0)
        lines = [f"{masked:<18} len={len(self.password):2d} "
                 f"charset={self.charset_size:3d} "
                 f"entropy={self.effective_bits:5.1f} bits  [{self.grade}]"]
        lines.extend(f"    - {finding}" for finding in self.findings)
        times = self.crack_times()
        lines.append("    crack time: " +
                     ", ".join(f"{k}={v}" for k, v in times.items()))
        return "\n".join(lines)


def charset_size(password):
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^A-Za-z0-9]", password):
        size += 33
    return size


def humanise_seconds(seconds):
    if seconds < 1:
        return "instant"
    units = [("years", 365.25 * 24 * 3600), ("days", 24 * 3600),
             ("hours", 3600), ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1_000_000:
                return f"{value:.1e} {name}"
            return f"{value:,.0f} {name}"
    return "instant"


def _pattern_penalties(password):
    """Return (penalty_bits, findings) for human-predictable patterns."""
    penalty, findings = 0.0, []
    lowered = password.lower()
    for word in COMMON_WORDS:
        if word in lowered:
            penalty += 18
            findings.append(f"contains common word '{word}' (-18 bits)")
    for row in KEYBOARD_ROWS:
        for start in range(len(row) - 3):
            walk = row[start:start + 4]
            if walk in lowered or walk[::-1] in lowered:
                penalty += 10
                findings.append(f"keyboard walk '{walk}' (-10 bits)")
                break
    if re.search(r"(.)\1{2,}", password):
        penalty += 8
        findings.append("repeated character run (-8 bits)")
    if re.search(r"(19|20)\d{2}", password):
        penalty += 8
        findings.append("contains a year/date (-8 bits)")
    sequences = sum(1 for a, b, c in zip(lowered, lowered[1:], lowered[2:])
                    if ord(b) - ord(a) == 1 and ord(c) - ord(b) == 1)
    if sequences:
        penalty += 4 * sequences
        findings.append(f"{sequences} ascending sequence(s) (-{4 * sequences} bits)")
    if password.islower() or password.isupper():
        findings.append("single case only; mixing cases adds entropy")
    if len(password) < 8:
        penalty += 10
        findings.append("shorter than 8 characters (-10 bits)")
    return penalty, findings


def analyze(password):
    if not password:
        raise ValueError("password must not be empty")
    size = charset_size(password)
    raw = len(password) * math.log2(size) if size else 0.0
    penalty, findings = _pattern_penalties(password)
    return PasswordReport(password, size, raw, penalty, findings)


def demo():
    samples = ["password123", "qwerty2024", "Shabd@2010",
               "correct-horse-battery-staple", "Xk9#mQ2$vL8p",
               "Tr7!woven-Cactus-42-lantern"]
    for sample in samples:
        print(analyze(sample).describe())
        print()
    print("Lesson: length beats clever substitutions - a long passphrase")
    print("of ordinary words outlasts a short 'complex' password.")


if __name__ == "__main__":
    demo()
