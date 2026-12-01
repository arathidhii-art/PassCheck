# PassCheck: Password Strength and Breach Checker

A tool that scores a password's strength, explains how to improve it, and checks whether it appears in known data breaches without ever sending the password anywhere.

## Problem Statement
Weak and reused passwords are the most common cause of account compromise. Users need instant feedback on a password's quality and a safe way to check if it has already leaked.

## What's in this repository
| File | Description |
|------|-------------|
| `passcheck.py` | Command-line tool: strength scoring, entropy and breach check |
| `app.py` | Optional local web interface (Flask) |
| `test_passcheck.py` | Unit tests |
| `requirements.txt` | Python dependencies |

## Methodology
1. **Strength:** entropy is calculated from length and character variety, then reduced for repeated characters, keyboard or alphabet sequences, and common passwords.
2. **Breach check:** the password is hashed with SHA-1 and only the **first 5 characters** of the hash are sent to the Have I Been Pwned range API (*k-anonymity*). The matching is done locally, so the password never leaves the computer.

## How to Run
```bash
pip install -r requirements.txt
python passcheck.py              # command line (input is hidden)
python passcheck.py --offline    # skip the breach check
python app.py                    # web page at http://127.0.0.1:5000 (local use only)
python -m unittest -v            # run the tests
```

## Tools Used
- **Python** (`hashlib`, `urllib`, `getpass`), **Flask**, Have I Been Pwned Passwords API

## Key Result
| Password | Result |
|----------|--------|
| `password` | Very Weak (5/100), listed as a common password |
| `Summer2024` | Strong (74/100), tip: use 12+ characters and symbols |
| `Tr0ub4dor&3-Cloud!Lamp` | Very Strong (100/100) |

All 5 unit tests pass.

## Future Work
- Larger common-password dictionary
- Passphrase generator
- Browser extension

## Author
Arathi — B.Tech Computer Science Engineering (IoT and Cyber Security including Blockchain Technology), Manakula Vinayagar Institute of Technology, Puducherry
