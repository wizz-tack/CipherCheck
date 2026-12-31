"""Educational password strength checker using only the Python standard library.

This script demonstrates basic concepts behind password strength evaluation:
length, character variety, common-password detection, simple pattern checks,
and a rough entropy estimate.

NOTE: Do not use this in place of established libraries or breach databases
(such as Have I Been Pwned / zxcvbn) for real-world security systems.
"""

import getpass
import math
import re
import string

# A small sample of notoriously common passwords (lowercase for comparison).
# Real systems check against lists of millions of breached passwords.
COMMON_PASSWORDS = {
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "password",
    "password1",
    "qwerty",
    "qwerty123",
    "abc123",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
}

# Common sequential patterns to check (checked both forward and backward).
SEQUENCES = (
    string.ascii_lowercase,  # "abcdefghijklmnopqrstuvwxyz"
    string.digits,           # "0123456789"
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def has_sequence(password: str, min_length: int = 4) -> bool:
    """Return True if the password contains a straight or reverse sequence."""
    lower = password.lower()
    if len(lower) < min_length:
        return False

    for i in range(len(lower) - min_length + 1):
        chunk = lower[i : i + min_length]
        reversed_chunk = chunk[::-1]
        for seq in SEQUENCES:
            if chunk in seq or reversed_chunk in seq:
                return True
    return False


def estimate_entropy(password: str) -> float:
    """Estimate rough password entropy in bits assuming random selection.

    Formula: length * log2(character_pool_size)
    """
    pool_size = 0

    if any(ch in string.ascii_lowercase for ch in password):
        pool_size += 26
    if any(ch in string.ascii_uppercase for ch in password):
        pool_size += 26
    if any(ch in string.digits for ch in password):
        pool_size += 10
    if any(ch in string.punctuation for ch in password):
        pool_size += len(string.punctuation)
    if any(ch.isspace() for ch in password):
        pool_size += 1
    if any(ord(ch) > 127 for ch in password):
        # Rough conservative allowance for non-ASCII / Unicode characters.
        pool_size += 50

    if pool_size == 0:
        return 0.0

    return len(password) * math.log2(pool_size)


def check_password_strength(password: str) -> dict:
    """Analyze a password and return a score, rating, entropy, and feedback."""
    score = 0
    feedback = []

    length = len(password)
    if length == 0:
        return {
            "score": 0,
            "max_score": 6,
            "rating": "Very Weak",
            "entropy_bits": 0.0,
            "length": 0,
            "feedback": ["Password cannot be empty."],
        }

    # 1. Check length (the single biggest factor in password strength).
    if length >= 16:
        score += 3
    elif length >= 12:
        score += 2
    elif length >= 8:
        score += 1
        feedback.append("Use at least 12 characters (16+ is even better).")
    else:
        feedback.append("Too short. Aim for at least 12 characters.")

    # 2. Check character variety.
    has_lower = any(ch in string.ascii_lowercase for ch in password)
    has_upper = any(ch in string.ascii_uppercase for ch in password)
    has_digit = any(ch in string.digits for ch in password)
    has_symbol = any(ch in string.punctuation for ch in password)
    has_space = any(ch.isspace() for ch in password)

    categories_used = sum([has_lower, has_upper, has_digit, has_symbol, has_space])
    if categories_used >= 4:
        score += 3
    elif categories_used == 3:
        score += 2
        feedback.append("Consider adding one more character type (e.g., symbols or uppercase).")
    elif categories_used == 2:
        score += 1
        feedback.append("Mix more character types: lowercase, uppercase, digits, and symbols.")
    else:
        feedback.append("Only one character type used. Mix letters, numbers, and symbols—or use a longer passphrase.")

    # Bonus: Very long passphrases (e.g., 4+ random words with spaces) are strong
    # even without symbols or digits.
    if length >= 20 and has_space and score < 5:
        score = 5

    # 3. Penalize easily guessed patterns.
    lower = password.lower()
    stripped_common = re.sub(r"[\d\W_]+$", "", lower)

    is_common = lower in COMMON_PASSWORDS or (
        len(stripped_common) >= 4 and stripped_common in COMMON_PASSWORDS
    )
    if is_common:
        score = 0
        feedback.append("Avoid common passwords (even with numbers or symbols added at the end).")

    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("Avoid repeating the same character 3 or more times in a row (e.g., 'aaa').")

    if has_sequence(password):
        score -= 1
        feedback.append("Avoid predictable sequences like '1234', 'abcd', or 'qwerty'.")

    # Clamp score into the valid range [0, 6].
    score = max(0, min(6, score))

    # 4. Convert numeric score to a readable rating.
    ratings = {
        0: "Very Weak",
        1: "Very Weak",
        2: "Weak",
        3: "Fair",
        4: "Fair",
        5: "Strong",
        6: "Very Strong",
    }

    entropy = estimate_entropy(password)

    if not feedback and score >= 5:
        feedback.append("Great! This password meets the basic checks.")

    return {
        "score": score,
        "max_score": 6,
        "rating": ratings[score],
        "entropy_bits": round(entropy, 1),
        "length": length,
        "feedback": feedback,
    }


def display_report(result: dict) -> None:
    """Print a friendly summary of the password analysis."""
    print("\n--- Password Strength Report ---")
    print(f"Length:            {result['length']} characters")
    print(f"Score:             {result['score']} / {result['max_score']}")
    print(f"Rating:            {result['rating']}")
    print(f"Estimated entropy: {result['entropy_bits']} bits (rough upper bound)")
    print("Suggestions:")
    for tip in result["feedback"]:
        print(f"  - {tip}")


def main() -> None:
    print("Educational Password Strength Checker")
    print("Checks run locally on your machine and nothing is saved or sent online.\n")

    try:
        password = getpass.getpass("Enter a password to check (typing is hidden): ")
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.")
        return

    if not password:
        print("No password entered. Exiting.")
        return

    result = check_password_strength(password)
    display_report(result)


if __name__ == "__main__":
    main()
