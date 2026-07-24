"""
Password Strength Checker
--------------------------
A command-line tool that analyzes a password and rates its strength
based on length, character variety, entropy, and common-password checks.

Author: Aman
"""

import re
import math
import getpass


# A small sample of extremely common / breached passwords.
# In a real-world tool this list would be loaded from a much larger
# file such as the "rockyou.txt" wordlist.
COMMON_PASSWORDS = {
    "123456", "123456789", "password", "12345", "12345678",
    "qwerty", "111111", "123123", "abc123", "password1",
    "iloveyou", "admin", "welcome", "monkey", "letmein",
    "dragon", "football", "1234567", "sunshine", "master",
}


def calculate_entropy(password: str) -> float:
    """
    Estimate password entropy in bits.
    Entropy = length * log2(pool_size)
    pool_size is the size of the character set the password draws from.
    """
    pool_size = 0
    if re.search(r"[a-z]", password):
        pool_size += 26
    if re.search(r"[A-Z]", password):
        pool_size += 26
    if re.search(r"[0-9]", password):
        pool_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool_size += 32  # approximate size of common symbol set

    if pool_size == 0:
        return 0.0

    return len(password) * math.log2(pool_size)


def check_password_strength(password: str) -> dict:
    """
    Analyze a password and return a dictionary containing:
      - score (0-6)
      - rating (Very Weak / Weak / Moderate / Strong / Very Strong)
      - entropy (bits)
      - feedback (list of suggestions)
      - checks (dict of individual pass/fail results)
    """
    feedback = []
    score = 0

    checks = {
        "length_8": len(password) >= 8,
        "length_12": len(password) >= 12,
        "has_lower": bool(re.search(r"[a-z]", password)),
        "has_upper": bool(re.search(r"[A-Z]", password)),
        "has_digit": bool(re.search(r"[0-9]", password)),
        "has_symbol": bool(re.search(r"[^a-zA-Z0-9]", password)),
        "not_common": password.lower() not in COMMON_PASSWORDS,
        "no_repeats": not bool(re.search(r"(.)\1\1", password)),  # aaa, 111
        "no_sequential": not has_sequential_chars(password),
    }

    # --- Scoring ---
    if checks["length_8"]:
        score += 1
    else:
        feedback.append("Use at least 8 characters (12+ is recommended).")

    if checks["length_12"]:
        score += 1

    if checks["has_lower"]:
        score += 0.5
    else:
        feedback.append("Add lowercase letters.")

    if checks["has_upper"]:
        score += 0.5
    else:
        feedback.append("Add uppercase letters.")

    if checks["has_digit"]:
        score += 1
    else:
        feedback.append("Add at least one number.")

    if checks["has_symbol"]:
        score += 1
    else:
        feedback.append("Add a special character (e.g. ! @ # $ %).")

    if checks["not_common"]:
        score += 1
    else:
        feedback.append("This password is extremely common and easily guessed. Avoid it.")

    if checks["no_repeats"]:
        score += 0.5
    else:
        feedback.append("Avoid repeating the same character three or more times in a row.")

    if checks["no_sequential"]:
        score += 0.5
    else:
        feedback.append("Avoid sequential characters like 'abcd' or '1234'.")

    entropy = calculate_entropy(password)

    # Cap score at 6 and map to a rating
    score = min(score, 6)
    if not checks["not_common"]:
        # A known breached/common password is always Very Weak,
        # regardless of length or character variety.
        rating = "Very Weak"
    elif entropy < 28 or score <= 1.5:
        rating = "Very Weak"
    elif entropy < 36 or score <= 3:
        rating = "Weak"
    elif entropy < 60 or score <= 4.5:
        rating = "Moderate"
    elif entropy < 80 or score <= 5.5:
        rating = "Strong"
    else:
        rating = "Very Strong"

    if not feedback:
        feedback.append("Great job! This password follows strong security practices.")

    return {
        "score": round(score, 1),
        "max_score": 6,
        "rating": rating,
        "entropy_bits": round(entropy, 2),
        "feedback": feedback,
        "checks": checks,
    }


def has_sequential_chars(password: str, run_length: int = 4) -> bool:
    """Detect ascending/descending sequential runs, e.g. 'abcd' or '4321'."""
    lowered = password.lower()
    for i in range(len(lowered) - run_length + 1):
        chunk = lowered[i:i + run_length]
        if all(ord(chunk[j + 1]) - ord(chunk[j]) == 1 for j in range(len(chunk) - 1)):
            return True
        if all(ord(chunk[j]) - ord(chunk[j + 1]) == 1 for j in range(len(chunk) - 1)):
            return True
    return False


def print_report(password: str) -> None:
    result = check_password_strength(password)

    bar_length = 30
    filled = int(bar_length * (result["score"] / result["max_score"]))
    bar = "█" * filled + "░" * (bar_length - filled)

    print("\n" + "=" * 50)
    print(" PASSWORD STRENGTH REPORT")
    print("=" * 50)
    print(f" Rating       : {result['rating']}")
    print(f" Score        : {result['score']} / {result['max_score']}")
    print(f" [{bar}]")
    print(f" Entropy      : {result['entropy_bits']} bits")
    print("-" * 50)
    print(" Checks:")
    for name, passed in result["checks"].items():
        symbol = "✔" if passed else "✘"
        print(f"   {symbol} {name.replace('_', ' ')}")
    print("-" * 50)
    print(" Suggestions:")
    for tip in result["feedback"]:
        print(f"   - {tip}")
    print("=" * 50 + "\n")


def main():
    print("Password Strength Checker")
    print("Type a password to analyze it (input is hidden). Ctrl+C to exit.\n")
    while True:
        try:
            password = getpass.getpass("Enter password: ")
        except KeyboardInterrupt:
            print("\nExiting.")
            break

        if not password:
            print("Please enter a non-empty password.\n")
            continue

        print_report(password)

        again = input("Check another password? (y/n): ").strip().lower()
        if again != "y":
            break


if __name__ == "__main__":
    main()
