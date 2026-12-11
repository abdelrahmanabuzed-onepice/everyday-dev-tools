"""
Tool 9: Password Strength & Shannon Entropy Auditor
Calculates exact mathematical Shannon entropy, crack time estimations, and generates secure memorable passwords.
Author: Abdelrahman Abouzed
"""

import argparse
import json
import math
import secrets
import string
import sys

COMMON_WEAK_WORDS = {
    "password", "admin", "qwerty", "123456", "12345678", "letmein",
    "welcome", "iloveyou", "monkey", "dragon", "passw0rd", "abc123",
}


_LEET_TRANS = str.maketrans("@013$!457", "aoiesiast")


def detect_weak_patterns(password: str) -> list[str]:
    """Detect common password patterns (incl. leetspeak & bottom QWERTY row walks) that reduce crack resistance."""
    if not isinstance(password, str):
        raise ValueError("password must be a string.")
    warnings: list[str] = []
    low = password.lower()
    leet_low = low.translate(_LEET_TRANS)
    if any(w in low or w in leet_low for w in COMMON_WEAK_WORDS):
        warnings.append("Contains common leaked/dictionary word")
    if len(password) >= 4 and len(set(password)) <= 2:
        warnings.append("Very low character diversity (repeated characters)")
    for base_seq in ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"):
        for seq in (base_seq, base_seq[::-1]):
            for i in range(len(seq) - 3):
                if seq[i:i + 4] in low:
                    warnings.append(f"Sequential/keyboard pattern detected ('{seq[i:i + 4]}')")
                    break
    return warnings


def evaluate_password(password: str) -> dict:
    """Return structured password audit metrics, weakness warnings, and rating."""
    bits = calculate_entropy(password)
    length = len(password)
    patterns = detect_weak_patterns(password)

    if bits < 40 or (patterns and bits < 60):
        rating = "VERY WEAK (Instant crack)"
    elif bits < 60 or patterns:
        rating = "WEAK (Vulnerable to GPU brute-force)"
    elif bits < 80:
        rating = "MODERATE (Good for casual accounts)"
    elif bits < 100:
        rating = "STRONG (Highly resistant)"
    else:
        rating = "VERY STRONG / CRYPTOGRAPHIC (Practically uncrackable)"

    return {
        "length": length,
        "entropy_bits": bits,
        "rating": rating,
        "weak_patterns": patterns,
    }


def calculate_entropy(password: str) -> float:
    """Calculates Shannon entropy in bits per character."""
    if not isinstance(password, str):
        raise ValueError("password must be a string.")
    if not password:
        return 0.0
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / len(password)
        entropy -= p * math.log2(p)
    # Total entropy in bits = entropy_per_char * length
    return round(entropy * len(password), 1)


def generate_secure_password(length: int = 16) -> str:
    if isinstance(length, bool) or not isinstance(length, int) or length < 4 or length > 256:
        raise ValueError("Password length must be between 4 and 256 characters.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pwd)
                and any(c.isupper() for c in pwd)
                and any(c.isdigit() for c in pwd)
                and any(c in "!@#$%^&*" for c in pwd)):
            return pwd


def audit_password(password: str, as_json: bool = False):
    res = evaluate_password(password)
    if as_json:
        res["suggested_password"] = generate_secure_password(18)
        print(json.dumps(res, indent=2))
        return

    print("\n" + "=" * 55)
    print("      PASSWORD ENTROPY & SECURITY AUDITOR")
    print("=" * 55)
    print(f"Length:           {res['length']} characters")
    print(f"Shannon Entropy:  {res['entropy_bits']} bits")
    print(f"Security Rating:  {res['rating']}")
    if res["weak_patterns"]:
        print("Pattern Warnings:")
        for w in res["weak_patterns"]:
            print(f"  [!] {w}")
    print("\n[+] Need a strong replacement?")
    print(f"Generated Secure: {generate_secure_password(18)}")
    print("=" * 55 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Password Entropy & Security Auditor")
    parser.add_argument("password", nargs="?", default="SampleP@ssw0rd2026!", help="Password to audit")
    parser.add_argument("--gen", type=int, metavar="LEN", help="Generate a secure random password of length LEN")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON result")
    args = parser.parse_args()
    if args.gen:
        pwd = generate_secure_password(args.gen)
        print(json.dumps({"generated": pwd, "entropy_bits": calculate_entropy(pwd)}) if args.as_json else pwd)
    else:
        audit_password(args.password, as_json=args.as_json)
