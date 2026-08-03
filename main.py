"""
main.py
=======

The Main Controller / Entry Point.

This is the file the user runs to start the tool. It:
    1. Shows a title banner.
    2. Displays a menu of options.
    3. Reads user input (URL, SQL query, or custom text).
    4. Calls detector.detect() to find matching signatures.
    5. Calls report functions to decide risk, save history, and show summary.
    6. Loops until the user chooses to exit.

It ties together the other modules:
    - payloads.py  -> the signature database
    - detector.py  -> the detection engine
    - report.py    -> risk assessment, history, and summary display

NOTE: This is a DEFENSIVE security tool for education. It only analyzes
      text for signatures. It never connects to or attacks live targets.
"""

# Import our own modules.
from detector import detect
from report import assign_risk_level, save_to_history, view_history, display_summary


def show_banner():
    """
    Print a simple ASCII title banner for the tool.
    """
    print("=" * 60)
    print("      SQL INJECTION DETECTION TOOL")
    print("      Detect common SQLi patterns in text")
    print("      For educational / defensive use only")
    print("=" * 60)


def show_menu():
    """
    Print the menu of options the user can choose from.
    """
    print("\nWhat would you like to scan?")
    print("  1. Scan a URL")
    print("  2. Scan a SQL query")
    print("  3. Scan custom input")
    print("  4. View scan history")
    print("  5. Exit")


def get_valid_input(prompt):
    """
    Get non-empty input from the user.

    This prevents the program from crashing on empty or whitespace input.

    Args:
        prompt (str): The message to show when asking for input.

    Returns:
        str: The cleaned, non-empty input provided by the user.
    """
    while True:
        user_input = input(prompt).strip()
        # If the input is empty, ask again.
        if user_input == "":
            print("[!] Input cannot be empty. Please try again.")
        else:
            return user_input


def perform_scan(input_text):
    """
    Run a full scan on the given text and produce the report.

    This function connects the detector and the reporting modules:
        1. Detect matching signatures.
        2. Assign a risk level.
        3. Save the scan to history.
        4. Display a summary.

    Args:
        input_text (str): The text to scan.
    """
    # Step 1: Detect any SQL injection signatures.
    matches = detect(input_text)

    # Step 2: Assign a risk level based on the matches.
    risk_level = assign_risk_level(matches)

    # Step 3: Save the scan to the history file.
    save_to_history(input_text, matches, risk_level)

    # Step 4: Display a clear summary of the results.
    display_summary(input_text, matches, risk_level)


def main():
    """
    Main program loop.

    Shows the banner and menu, then waits for the user's choice.
    It keeps running until the user selects the "Exit" option.
    """
    # Show the title banner.
    show_banner()

    # The main loop keeps the program running until the user exits.
    while True:
        # Show the menu options.
        show_menu()

        # Ask the user to select an option.
        choice = get_valid_input("\nEnter your choice (1-5): ")

        # Handle each option.
        if choice == "1":
            # Scan a URL.
            url = get_valid_input("Enter the URL to scan: ")
            perform_scan(url)

        elif choice == "2":
            # Scan a SQL query.
            query = get_valid_input("Enter the SQL query to scan: ")
            perform_scan(query)

        elif choice == "3":
            # Scan custom input.
            custom = get_valid_input("Enter the custom input to scan: ")
            perform_scan(custom)

        elif choice == "4":
            # View the scan history.
            view_history()

        elif choice == "5":
            # Exit the program.
            print("\n[+] Exiting. Stay safe and keep learning!")
            break

        else:
            # Invalid choice (not 1-5).
            print("[!] Invalid choice. Please enter a number between 1 and 5.")


# This is the standard way to run the program only when this file is executed
# directly (not when it is imported by another module).
if __name__ == "__main__":
    main()
