# Password Strength Checker

A Python command-line tool that evaluates how strong (or weak) a password is,
based on the kind of checks real-world security tools use.

## Features

- **Length checks** – flags passwords under 8 characters, rewards 12+.
- **Character variety** – checks for lowercase, uppercase, digits, and symbols.
- **Common password detection** – flags passwords found in known breach lists
  (e.g. `password`, `123456`, `qwerty`).
- **Pattern detection** – catches repeated characters (`aaa`, `111`) and
  sequential runs (`abcd`, `4321`).
- **Entropy estimation** – calculates password entropy in bits, a standard
  measure of how hard a password is to brute-force.
- **Actionable feedback** – tells the user exactly what to fix.
- **CLI interface** – input is hidden using `getpass`, so the password never
  echoes to the screen.
- **Unit tested** – includes a test suite covering the core scoring logic.

## How it works

The tool scores a password out of 6 points across several checks (length,
character variety, entropy, and pattern avoidance), then maps that score to
one of five ratings:

| Rating       | Meaning                                   |
|--------------|--------------------------------------------|
| Very Weak    | Common password or trivially guessable    |
| Weak         | Missing several important criteria        |
| Moderate     | Reasonable but improvable                 |
| Strong       | Good length and variety                   |
| Very Strong  | High entropy, passes every check          |

Entropy is estimated using the classic formula:

```
entropy = password_length * log2(character_pool_size)
```

where `character_pool_size` depends on which character classes (lowercase,
uppercase, digits, symbols) appear in the password.

## Usage

```bash
python password_checker.py
```

Example session:

```
Password Strength Checker
Type a password to analyze it (input is hidden). Ctrl+C to exit.

Enter password:

==================================================
 PASSWORD STRENGTH REPORT
==================================================
 Rating       : Strong
 Score        : 5.0 / 6
 [██████████████████████████░░░░]
 Entropy      : 65.34 bits
--------------------------------------------------
 Checks:
   ✔ length 8
   ✔ length 12
   ✔ has lower
   ✔ has upper
   ✔ has digit
   ✔ has symbol
   ✔ not common
   ✔ no repeats
   ✘ no sequential
--------------------------------------------------
 Suggestions:
   - Avoid sequential characters like 'abcd' or '1234'.
==================================================
```

## Running the tests

```bash
python -m unittest test_password_checker.py -v
```

## Project structure

```
password-strength-checker/
├── password_checker.py       # Main application logic + CLI
├── test_password_checker.py  # Unit tests
└── README.md                 # Project documentation
```

## Possible future improvements

- Load a much larger common-password wordlist (e.g. `rockyou.txt`) instead of
  the small built-in sample.
- Add a simple web UI (Flask) for interactive checking.
- Integrate the [Have I Been Pwned API](https://haveibeenpwned.com/API/v3)
  to check if a password has appeared in a real data breach.

## Author

Aman

**Intern ID:** CITS7652
