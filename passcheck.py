"""PassCheck - password strength scorer and breach checker.

The breach check uses the Have I Been Pwned "range" API with k-anonymity:
only the first 5 characters of the SHA-1 hash are sent, never the password.

Usage:
    python passcheck.py              (asks for a password without echoing it)
    python passcheck.py --offline    (skip the breach check)
"""
import argparse
import getpass
import hashlib
import math
import re
import string
import urllib.error
import urllib.request

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123", "111111",
    "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon", "football",
    "password1", "passw0rd", "qwerty123", "1q2w3e4r", "sunshine", "princess",
}
SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def charset_size(password: str) -> int:
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    return size


def has_sequence(password: str, length: int = 4) -> bool:
    p = password.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - length + 1):
                if s[i:i + length] in p:
                    return True
    return False


def evaluate(password: str) -> dict:
    """Return score (0-100), label, entropy in bits and a list of tips."""
    tips = []
    if not password:
        return {"score": 0, "label": "Very Weak", "entropy": 0.0, "tips": ["Enter a password."]}

    entropy = len(password) * math.log2(max(charset_size(password), 1))
    score = min(entropy / 80 * 100, 100)

    if len(password) < 12:
        tips.append("Use at least 12 characters.")
    if not re.search(r"[A-Z]", password) or not re.search(r"[a-z]", password):
        tips.append("Mix upper and lower case letters.")
    if not re.search(r"\d", password):
        tips.append("Add numbers.")
    if not re.search(r"[^\w\s]", password):
        tips.append("Add symbols such as ! @ # $.")
    if re.search(r"(.)\1{2,}", password):
        score -= 15
        tips.append("Avoid repeating the same character.")
    if has_sequence(password):
        score -= 15
        tips.append("Avoid sequences like abcd, 1234 or qwerty.")
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 5)
        tips.append("This is one of the most common passwords.")

    score = int(max(0, min(100, score)))
    if score < 25:
        label = "Very Weak"
    elif score < 50:
        label = "Weak"
    elif score < 70:
        label = "Fair"
    elif score < 90:
        label = "Strong"
    else:
        label = "Very Strong"
    return {"score": score, "label": label, "entropy": round(entropy, 1), "tips": tips}


def sha1_parts(password: str):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def count_in_response(body: str, suffix: str) -> int:
    for line in body.splitlines():
        hash_suffix, _, count = line.partition(":")
        if hash_suffix.strip() == suffix:
            return int(count.strip() or 0)
    return 0


def breach_count(password: str, timeout: int = 8) -> int:
    """Return how many times the password appears in known breaches, or -1 if the check failed."""
    prefix, suffix = sha1_parts(password)
    req = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "PassCheck-student-project", "Add-Padding": "true"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return count_in_response(resp.read().decode("utf-8"), suffix)
    except (urllib.error.URLError, TimeoutError, OSError):
        return -1


def main():
    ap = argparse.ArgumentParser(description="Password strength and breach checker")
    ap.add_argument("--offline", action="store_true", help="skip the breach check")
    args = ap.parse_args()

    password = getpass.getpass("Enter password to check: ")
    result = evaluate(password)
    print(f"\nStrength : {result['label']} ({result['score']}/100)")
    print(f"Entropy  : {result['entropy']} bits")
    for tip in result["tips"]:
        print(f"  - {tip}")

    if not args.offline:
        n = breach_count(password)
        if n == -1:
            print("\nBreach check: could not reach the API (check your internet connection).")
        elif n == 0:
            print("\nBreach check: not found in known data breaches.")
        else:
            print(f"\nBreach check: FOUND {n:,} times in known breaches. Do not use this password.")


if __name__ == "__main__":
    main()
