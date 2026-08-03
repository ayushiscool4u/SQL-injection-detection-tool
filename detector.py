"""
detector.py
===========

The Detection Engine.

This module takes a piece of text (URL, SQL query, or any user input),
compares it against the signatures stored in payloads.py, and returns a
list of all the signatures that were matched.

HOW DETECTION WORKS:
    1. Import the signature list from payloads.py.
    2. Convert the user input to lowercase (for case-insensitive matching).
    3. For every signature, check if its (lowercase) pattern appears as a
       substring inside the (lowercase) input using the 'in' operator.
    4. If it appears, add that signature to the list of matches.
    5. Return the complete list of matches.

WHY NOT REGEX?
    Using a simple 'pattern in text' check is easier to understand for
    beginners, and it is perfectly fine for signature-based detection.
    Regex would add complexity without a big benefit here.
"""

# Import the signature database from payloads.py
from payloads import get_signatures


def detect(input_text):
    """
    Scan the given text for SQL injection signatures.

    This is the core detection function. It performs case-insensitive
    substring matching against every signature in the database.

    Args:
        input_text (str): The text to scan (URL, SQL query, or user input).

    Returns:
        list: A list of matched signature dictionaries.
              Returns an empty list if nothing is detected.
    """
    # Make sure we are working with a string, then convert to lowercase.
    # Lowercasing BOTH the input and the patterns gives us case-insensitive
    # matching (e.g. "UNION SELECT" and "union select" are treated the same).
    text = str(input_text).lower()

    # Get the list of all known signatures from payloads.py.
    signatures = get_signatures()

    # This list will store every signature that matched the input.
    matches = []

    # Loop over each signature in the database.
    for signature in signatures:
        # Each signature has a "pattern" key holding the text to look for.
        # Patterns are already stored in lowercase, so they compare cleanly
        # against our lowercased input.
        if signature["pattern"] in text:
            # The pattern was found -- add the whole signature dict to matches.
            matches.append(signature)

    # Return the list of all matched signatures (empty if no matches).
    return matches


def is_suspicious(input_text):
    """
    Quick yes/no check: does the input contain any SQL injection signature?

    This is a convenience helper for cases where we only need a boolean
    answer rather than the details of every match.

    Args:
        input_text (str): The text to check.

    Returns:
        bool: True if any signature was detected, False otherwise.
    """
    # detect() returns a list; it is truthy when non-empty.
    result = detect(input_text)
    if result:
        return True
    return False


# ---------------------------------------------------------------------------
# Quick self-test when this file is run directly.
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # A few test inputs to demonstrate the detector works.
    test_inputs = [
        "SELECT * FROM users WHERE id = 1 OR 1=1",
        "Just a normal sentence with no SQL.",
        "username=admin'--",
        "https://example.com/page?id=1 UNION SELECT username, password FROM users",
    ]

    # Scan each test input and print the results.
    for test in test_inputs:
        print("=" * 60)
        print("INPUT:", test)
        print("SUPPICIOUS:", is_suspicious(test))
        print("MATCHED:", detect(test))

