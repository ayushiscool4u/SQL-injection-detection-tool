"""
report.py
=========

The Reporting and Analysis Module.

This module is responsible for:
    1. Assigning a risk level (Low / Medium / High) based on the matches found.
    2. Saving every scan to a history file (scan_history.txt) with a timestamp.
    3. Displaying a clear, formatted summary of the scan results.

It uses the 'datetime' module (from the standard library) to timestamp scans,
and the 'os' module to check whether the history file already exists.
"""

# Import datetime for timestamping each scan.
from datetime import datetime

# Import os to check if the history file exists.
import os

# Name of the file where scan history is saved.
HISTORY_FILE = "scan_history.txt"


def assign_risk_level(matches):
    """
    Determine the overall risk level based on the matched signatures.

    Scoring logic (simple and explainable):
        - 0 matches          -> "Low" (no risk detected)
        - Any High signature -> "High"
        - 3+ matches OR any
          Medium signature   -> "Medium"
        - Otherwise          -> "Low"

    Args:
        matches (list): A list of matched signature dictionaries.

    Returns:
        str: The risk level, one of "Low", "Medium", or "High".
    """
    # If there are no matches at all, there is no risk detected.
    if not matches:
        return "Low"

    # Count how many matches of each severity exist.
    high_count = 0
    medium_count = 0

    for match in matches:
        if match["severity"] == "High":
            high_count += 1
        elif match["severity"] == "Medium":
            medium_count += 1

    # If any High-severity signature was found, the risk is High.
    if high_count > 0:
        return "High"

    # If there are several matches, or any Medium signature, risk is Medium.
    if medium_count > 0 or len(matches) >= 3:
        return "Medium"

    # Otherwise, the risk is Low.
    return "Low"


def save_to_history(input_text, matches, risk_level):
    """
    Append a scan record to the history file with a timestamp.

    Each record is saved as a formatted block so it is easy to read later.

    Args:
        input_text (str): The text that was scanned.
        matches (list): The list of matched signatures.
        risk_level (str): The overall risk level ("Low", "Medium", "High").
    """
    # Get the current date and time as a readable string.
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build a human-readable block of text for this scan.
    record = "\n" + "=" * 50 + "\n"
    record += f"Timestamp : {timestamp}\n"
    record += f"Scanned   : {input_text}\n"
    record += f"Risk Level: {risk_level}\n"
    record += f"Matches   : {len(matches)}\n"

    # If there were matches, list them with their severity.
    if matches:
        record += "Detected Patterns:\n"
        for match in matches:
            record += f"  - [{match['severity']}] {match['pattern']}\n"
    else:
        record += "  - No SQL injection patterns detected.\n"

    # Open the history file in append mode ('a') and write the record.
    # Appending means we never lose previous scans.
    with open(HISTORY_FILE, "a", encoding="utf-8") as file:
        file.write(record)

    # Let the user know the scan was saved.
    print(f"\n[+] Scan saved to {HISTORY_FILE}")


def view_history():
    """
    Display the full scan history file.

    If the file does not exist yet, print a friendly message instead
    of crashing.
    """
    # Check if the history file exists.
    if not os.path.exists(HISTORY_FILE):
        print("\n[!] No scan history found yet. Run a scan first.")
        return

    # Open and read the history file.
    with open(HISTORY_FILE, "r", encoding="utf-8") as file:
        content = file.read()

    # Print the contents.
    print("\n" + "=" * 50)
    print("SCAN HISTORY")
    print("=" * 50)
    print(content if content.strip() else "(History is empty)")


def display_summary(input_text, matches, risk_level):
    """
    Print a clear, formatted summary of the scan results.

    Args:
        input_text (str): The text that was scanned.
        matches (list): The list of matched signatures.
        risk_level (str): The overall risk level.
    """
    # Header divider.
    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)

    # Show what was scanned.
    print(f"Input Scanned : {input_text}")
    print(f"Total Matches : {len(matches)}")
    print(f"Risk Level    : {risk_level}")
    print("-" * 60)

    # Show the details of each matched pattern.
    if matches:
        print("Detected SQL Injection Patterns:")
        for match in matches:
            print(f"  [{match['severity']:<6}] {match['pattern']}")
            print(f"             -> {match['description']}")
    else:
        print("No SQL injection patterns were detected.")

    print("=" * 60)
