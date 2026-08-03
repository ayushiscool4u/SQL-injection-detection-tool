# 🛡️ SQL Injection Detection Tool

A **defensive, educational** command-line tool that detects common SQL Injection (SQLi) patterns in URLs, SQL queries, and custom user input using **signature-based detection**.

> ⚠️ **Disclaimer:** This tool is for **defensive security and educational purposes only**. It analyzes text for known patterns and **never** connects to, sends requests to, or attacks live targets. Use it responsibly and only on systems you own or have permission to test.

---

## 📌 Project Overview

SQL Injection is one of the most common and dangerous web application vulnerabilities. Attackers inject malicious SQL code into input fields to manipulate database queries — potentially bypassing authentication, extracting sensitive data, or even deleting records.

This tool helps **developers and security learners** identify potential SQL injection patterns in their code or input so they can fix them before deployment. It works entirely offline by comparing input against a built-in database of known SQLi signatures.

---

## ✨ Features

- ✅ **Scan URLs, SQL queries, or any custom input** from the terminal
- ✅ **Signature-based detection** using a separate, easy-to-extend database (`payloads.py`)
- ✅ **Case-insensitive matching** — `OR 1=1` and `or 1=1` are treated the same
- ✅ **Displays matched patterns** with severity and a plain-English description
- ✅ **Risk level assignment** — `Low`, `Medium`, or `High` based on the number and severity of matches
- ✅ **Automatic scan history** — every scan is saved to `scan_history.txt` with a timestamp
- ✅ **Clear, formatted scan summary**
- ✅ **Beginner-friendly** — simple functions, heavy commenting, no advanced concepts
- ✅ **PEP-8 compliant** & uses **only the Python standard library** (no extra installs)

---

## 📁 Folder Structure

```
sql-injection-detection-tool/
├── main.py           # Entry point: CLI menu, input handling, ties modules together
├── detector.py       # Detection engine: scans input against signatures
├── payloads.py       # Signature database: SQLi patterns, severity, descriptions
├── report.py         # Risk assessment, history logging, and summary display
├── requirements.txt  # Dependencies (none — pure Python stdlib)
├── README.md         # This documentation
└── scan_history.txt  # (auto-generated) Log of all scans with timestamps
```

---

## 🚀 Installation

This project requires **Python 3** and has **no external dependencies**.

```bash
# 1. Clone or download the repository
git clone https://github.com/yourusername/sql-injection-detection-tool.git
cd sql-injection-detection-tool

# 2. (Optional) Set up a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS / Linux:
source venv/bin/activate

# 3. Install dependencies (no-op — none needed, but keeps things standard)
pip install -r requirements.txt
```

---

## 🖥️ Usage

Run the tool from the project directory:

```bash
python main.py
```

You'll see a menu:

```
============================================================
      SQL INJECTION DETECTION TOOL
      Detect common SQLi patterns in text
      For educational / defensive use only
============================================================

What would you like to scan?
  1. Scan a URL
  2. Scan a SQL query
  3. Scan custom input
  4. View scan history
  5. Exit
```

Choose an option and enter the text to scan. The tool will detect patterns, assign a risk level, save the scan to history, and display a summary.

---

## 📄 Sample Output

```
Enter your choice (1-5): 1
Enter the URL to scan: https://example.com/page?id=1 OR 1=1 UNION SELECT username FROM users

[+] Scan saved to scan_history.txt

============================================================
SCAN SUMMARY
============================================================
Input Scanned : https://example.com/page?id=1 OR 1=1 UNION SELECT username FROM users
Total Matches : 2
Risk Level    : High
------------------------------------------------------------
Detected SQL Injection Patterns:
  [High  ] or 1=1
             -> Classic tautology: 'OR 1=1' forces the query to always be true.
  [High  ] union select
             -> UNION-based injection: attempts to extract data from other tables.
============================================================
```

---

## 🧠 How It Works

1. **`payloads.py`** stores every known SQLi signature as a dictionary with a `pattern`, `severity`, and `description`.
2. **`detector.py`** lowercases the input and checks whether each pattern appears as a substring (`if pattern in text`).
3. **`report.py`** assigns a risk level and saves the scan to `scan_history.txt` with a timestamp.
4. **`main.py`** ties it all together with a friendly CLI menu.

### Risk Scoring Logic

| Condition | Risk Level |
|-----------|------------|
| No matches found | `Low` |
| Any **High**-severity signature | `High` |
| Any **Medium** signature, or 3+ total matches | `Medium` |
| Otherwise | `Low` |

---

## 🔧 Extending the Signature Database

Adding new detection patterns is easy — just append to the `SIGNATURES` list in `payloads.py`:

```python
{
    "pattern": "new_attack_pattern",
    "severity": "High",
    "description": "What this attack does.",
},
```

No changes to the detection logic are needed.

---

## 🗺️ Future Improvements

These are planned enhancements (not yet implemented):

- 🌐 **Flask web interface** — run the tool in a browser instead of the terminal
- 🗄️ **SQLite database** — store scan history in a database instead of a text file
- 📄 **PDF report generation** — export professional security reports
- 🏆 **OWASP Top 10 checks** — expand coverage to the full OWASP Top 10
- 🧷 **XSS detection** — detect cross-site scripting patterns
- 💻 **Command Injection detection** — detect OS command injection patterns
- 📤 **File Upload vulnerability detection** — flag risky file uploads

---

## 🛠️ Contributing

This project is designed for learning and a cybersecurity portfolio. Feel free to fork it, add features, or improve the signature database. Contributions and pull requests are welcome!

---

## 📝 License

This project is for educational purposes. Use it responsibly and ethically.
