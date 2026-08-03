"""
payloads.py
===========

The SQL Injection Signature Database.

This file stores a collection of common SQL Injection patterns (signatures)
that the detector will look for inside user-supplied input.

Each signature is a dictionary with three keys:
    - "pattern"     : The actual text to search for (stored in lowercase).
    - "severity"    : Risk level if this pattern is found (High / Medium / Low).
    - "description" : A short explanation of what kind of attack this pattern
                      represents. Useful for learning and interview prep.

WHY IS THIS SEPARATE?
    Keeping the signatures in their own file means we can add, remove, or update
    patterns without changing the detection logic. This is a clean separation of
    concerns: the "data" lives here, and the "logic" lives in detector.py.

NOTE: This tool is for DEFENSIVE security and EDUCATION only.
      It only detects patterns in text. It never attacks live targets.
"""

# ---------------------------------------------------------------------------
# List of SQL Injection signatures.
# Each entry is a dictionary with a pattern, severity, and description.
# ---------------------------------------------------------------------------
SIGNATURES = [
    # -----------------------------------------------------------------------
    # 1. CLASSIC TAUTOLOGY (always-true) ATTACKS
    #    These try to make the WHERE clause always evaluate to true.
    # -----------------------------------------------------------------------
    {
        "pattern": "or 1=1",
        "severity": "High",
        "description": "Classic tautology: 'OR 1=1' forces the query to always be true.",
    },
    {
        "pattern": "or 1=1--",
        "severity": "High",
        "description": "Tautology with comment to ignore the rest of the query.",
    },
    {
        "pattern": "or '1'='1'",
        "severity": "High",
        "description": "Tautology using string comparison.",
    },
    {
        "pattern": "or 'a'='a'",
        "severity": "High",
        "description": "Tautology using string comparison with letters.",
    },
    {
        "pattern": "or 1=1;--",
        "severity": "High",
        "description": "Tautology with a semicolon and comment to chain queries.",
    },
    {
        "pattern": "or 1=1#",
        "severity": "High",
        "description": "Tautology using a MySQL-style comment (#).",
    },

    # -----------------------------------------------------------------------
    # 2. UNION-BASED ATTACKS
    #    These try to combine the original query with a second SELECT to
    #    extract data from other tables.
    # -----------------------------------------------------------------------
    {
        "pattern": "union select",
        "severity": "High",
        "description": "UNION-based injection: attempts to extract data from other tables.",
    },
    {
        "pattern": "union all select",
        "severity": "High",
        "description": "UNION ALL for data extraction, preserves duplicates.",
    },
    {
        "pattern": "union select null",
        "severity": "High",
        "description": "UNION with NULLs to determine the number of columns.",
    },
    {
        "pattern": "union select 1,2,3",
        "severity": "High",
        "description": "UNION with column enumeration to map the database schema.",
    },

    # -----------------------------------------------------------------------
    # 3. TIME-BASED BLIND ATTACKS
    #    These use a delay (sleep) to confirm an injection without direct output.
    # -----------------------------------------------------------------------
    {
        "pattern": "sleep(",
        "severity": "High",
        "description": "Time-based blind injection: uses SLEEP() to create a delay.",
    },
    {
        "pattern": "waitfor delay",
        "severity": "High",
        "description": "SQL Server time-based blind injection: WAITFOR DELAY.",
    },
    {
        "pattern": "benchmark(",
        "severity": "Medium",
        "description": "MySQL time-based attack using BENCHMARK() to slow the DB.",
    },

    # -----------------------------------------------------------------------
    # 4. COMMENT INJECTION
    #    Comments are used to ignore the rest of the original SQL query.
    # -----------------------------------------------------------------------
    {
        "pattern": "--",
        "severity": "Medium",
        "description": "SQL comment (--) used to ignore the remainder of the query.",
    },
    {
        "pattern": "/*",
        "severity": "Medium",
        "description": "Block comment (/*) to comment out parts of the query.",
    },
    {
        "pattern": "#",
        "severity": "Medium",
        "description": "MySQL-style single-line comment (#).",
    },

    # -----------------------------------------------------------------------
    # 5. ERROR-BASED ATTACKS
    #    These try to trigger database errors to leak information.
    # -----------------------------------------------------------------------
    {
        "pattern": "extractvalue(",
        "severity": "High",
        "description": "MySQL error-based injection using EXTRACTVALUE().",
    },
    {
        "pattern": "updatexml(",
        "severity": "High",
        "description": "MySQL error-based injection using UPDATEXML().",
    },
    {
        "pattern": "group_concat",
        "severity": "Medium",
        "description": "Used to concatenate column values into one result.",
    },
    {
        "pattern": "concat(",
        "severity": "Medium",
        "description": "Concatenation function often used to build error messages.",
    },

    # -----------------------------------------------------------------------
    # 6. STACKED QUERIES
    #    These try to run multiple statements separated by a semicolon.
    # -----------------------------------------------------------------------
    {
        "pattern": ";%00",
        "severity": "High",
        "description": "Null byte combined with semicolon to break out of a query.",
    },
    {
        "pattern": "; drop table",
        "severity": "High",
        "description": "Stacked query attempting to drop a database table.",
    },
    {
        "pattern": "; truncate",
        "severity": "High",
        "description": "Stacked query attempting to truncate a database table.",
    },

    # -----------------------------------------------------------------------
    # 7. INFORMATION_SCHEMA / DATABASE METADATA
    #    These try to read database metadata (tables, columns, users).
    # -----------------------------------------------------------------------
    {
        "pattern": "information_schema",
        "severity": "High",
        "description": "Access to database metadata tables (listing tables/columns).",
    },
    {
        "pattern": "from information_schema.tables",
        "severity": "High",
        "description": "Attempt to enumerate all tables in the database.",
    },
    {
        "pattern": "from information_schema.columns",
        "severity": "High",
        "description": "Attempt to enumerate all columns in the database.",
    },
    {
        "pattern": "table_schema",
        "severity": "Medium",
        "description": "Used to read schema names from information_schema.",
    },

    # -----------------------------------------------------------------------
    # 8. AUTHENTICATION BYPASS (OR-based login bypass)
    #    These are common login-form bypass attacks.
    # -----------------------------------------------------------------------
    {
        "pattern": "' or '1'='1",
        "severity": "High",
        "description": "Login bypass: always-true condition in an authentication query.",
    },
    {
        "pattern": "' or 'x'='x",
        "severity": "High",
        "description": "Login bypass using a letter-based always-true condition.",
    },
    {
        "pattern": "admin'--",
        "severity": "High",
        "description": "Login bypass: logs in as admin and comments out the password check.",
    },
    {
        "pattern": "' or 1=1--",
        "severity": "High",
        "description": "Login bypass combining tautology with a comment.",
    },

    # -----------------------------------------------------------------------
    # 9. WILDCARD / OPERATOR-BASED PATTERNS
    #    These are often used in blind injection to test conditions.
    # -----------------------------------------------------------------------
    {
        "pattern": "like '%",
        "severity": "Medium",
        "description": "Wildcard LIKE pattern used to probe or extract data.",
    },
    {
        "pattern": "substring(",
        "severity": "Medium",
        "description": "SUBSTRING() used in blind injection to extract characters one by one.",
    },
    {
        "pattern": "ascii(",
        "severity": "Medium",
        "description": "ASCII() used in blind injection to compare character codes.",
    },
    {
        "pattern": "between",
        "severity": "Low",
        "description": "BETWEEN operator used to guess ranges in blind injection.",
    },
]

# ---------------------------------------------------------------------------
# Helper function: return all signatures.
# ---------------------------------------------------------------------------
def get_signatures():
    """
    Return the full list of SQL injection signatures.

    This is a small helper so other modules can import the list without
    relying on the internal variable name 'SIGNATURES'.

    Returns:
        list: A list of signature dictionaries.
    """
    return SIGNATURES
