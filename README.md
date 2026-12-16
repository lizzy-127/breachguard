# breachguard

Password strength and data-breach checker using k-anonymity, so your password never leaves your device.

## Features
- **Breach check** against the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) Pwned Passwords database
- **Strength estimate** (entropy-based) with specific tips to improve a password
- **Hidden input**: the password is prompted for, never typed as an argument, so it stays out of shell history
- **Offline mode** for the strength check only
- Unit-tested, including mocked network failures

## How it works
1. The password is hashed locally with SHA-1.
2. Only the **first 5 characters** of the hash are sent to the API (k-anonymity).
3. The API returns hundreds of matching hash suffixes; breachguard compares them **locally**.
4. The `Add-Padding` header is used so response size doesn't leak which prefix was requested.

The full password and the full hash are never sent anywhere.

## Install (Windows)
```
git clone https://github.com/lizzy-127/breachguard.git
cd breachguard
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
```

## Usage
```
python -m breachguard            # strength + breach check
python -m breachguard --offline  # strength check only
```
Exit codes: `0` not found, `1` found in breaches, `2` lookup failed.

## Run the tests
```
pytest
```

## Security notes and limitations
- SHA-1 is used only because the HIBP API requires it. It is not used to store passwords.
- A password that is "not found" is not guaranteed safe; it may simply not be in the dataset.
- The strength estimate is a heuristic, not a substitute for a password manager.

## Roadmap
- Check a list of passwords from a file
- Simple web interface
- Passphrase generator

## Licence
MIT
