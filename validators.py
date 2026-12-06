"""Input validation rules for registration and passwords."""

import re
import string

import config

# Full name: letters (including accented ones such as ñ) separated by single
# spaces. No numbers or symbols.
FULL_NAME_RE = re.compile(r"^[^\W\d_]+(?: [^\W\d_]+)*$")

# Student ID: digits (ASCII 0-9) with single dashes between digit groups,
# e.g. 2021-00123. Must start and end with a digit; up to 30 characters.
STUDENT_ID_RE = re.compile(r"^(?=.{1,30}$)[0-9]+(?:-[0-9]+)*$")


def password_problem(password):
    """Return a message describing why the password is too weak, or None.

    Policy: 8-128 characters with at least one uppercase letter, one
    lowercase letter, one number and one special character.
    """
    low, high = config.PASSWORD_MIN_LENGTH, config.PASSWORD_MAX_LENGTH
    if not (low <= len(password) <= high):
        return f"Password must be {low}–{high} characters long."
    if not re.search(r"[A-Z]", password):
        return "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must include at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return "Password must include at least one number."
    if not any(ch in string.punctuation for ch in password):
        return "Password must include at least one special character (for example ! @ # $ % & *)."
    return None
