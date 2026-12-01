# Password Strength Evaluator

## Overview
A Python-based Password Strength Evaluator that checks password strength using length, character complexity, entropy, and pattern detection.

## Features
- Checks password length and character complexity.
- Estimates password entropy.
- Detects common passwords, repeated characters, and sequential patterns.
- Checks password uniqueness against a predefined list.
- Suggests improvements.
- Generates stronger passwords using Python's `secrets` module.

## Technologies Used
- Python
- math module
- string module
- secrets module

## How to Run
1. Install Python.
2. Download or clone this repository.
3. Open a terminal in the project folder.
4. Run:

```bash
python password_strength.py
```

Replace `password_strength.py` with your actual Python filename if it is different.

## Note
The used-password list is predefined for demonstration. It is not a permanent password history database.
