# PassAudit

A password security auditing toolkit with a clean web interface. PassAudit brings
four common password-security checks into one tool and rolls the results up into a
report mapped to CWE weakness identifiers.

Built as a project for **Ethical Hacking and Penetration Testing**.

> For educational use only. Run it against your own password hashes on your own
> machine. Do not use it against systems or accounts you do not own.

## Features

| Module | What it does |
| --- | --- |
| **Hash Identifier** | Guesses which algorithm produced an unknown hash, from its length and structure (MD5, SHA family, NTLM, bcrypt, MySQL). |
| **Hash Cracker** | Dictionary attack with mutation rules, plus a short brute-force mode, against MD5, SHA-1/256/512, NTLM and bcrypt. |
| **Strength Analyser** | Entropy, character pool, estimated crack time at realistic attacker speeds, and concrete advice. |
| **Breach Check** | Looks a password up in Have I Been Pwned using k-anonymity, so the password never leaves your machine. |
| **Report** | Collects weak findings, maps each to a CWE, and exports a standalone HTML report. |

## Screenshots

**Home**

![Home](docs/01-home.png)

**Hash Identifier** — the same length can map to more than one algorithm, so every plausible match is reported.

![Hash Identifier](docs/02-identify.png)

**Hash Cracker** — a fast, unsalted MD5 falls in milliseconds.

![Cracking MD5](docs/03-crack-md5.png)

The same weak password behind bcrypt is still cracked, but at a far lower guess rate, which is the whole point of a slow hash.

![Cracking bcrypt](docs/04-crack-bcrypt.png)

**Strength Analyser** — a complex-looking password is still flagged Critical because it is a known password.

![Weak password](docs/05-strength-weak.png)

A genuinely random passphrase scores as very strong.

![Strong password](docs/06-strength-strong.png)

**Breach Check** — k-anonymity lookup against Have I Been Pwned.

![Breach check](docs/07-breach.png)

**Report** — findings collected during the session, mapped to CWE identifiers, exportable as a standalone file ([sample](docs/audit_report.html)).

![Report](docs/08-report.png)

## Setup

```bash
# 1. clone
git clone https://github.com/<your-username>/passaudit.git
cd passaudit

# 2. create a virtual environment (recommended)
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

# 3. install dependencies
pip install -r requirements.txt

# 4. run
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## Trying it out

The file [`samples/sample_hashes.txt`](samples/sample_hashes.txt) contains ready-made
hashes whose plaintext lives in the bundled wordlist, so the cracker will recover them.

1. Open the **Crack** tab, paste the MD5 sample hash, choose `MD5`, and start the attack.
2. Open the **Strength** tab and try a weak password like `password123` and a strong one.
3. Open the **Breach** tab and check a known-leaked password (needs internet).
4. Open the **Report** tab to see the collected findings and export the report.

## How the breach check protects your password

The password is hashed locally with SHA-1. Only the **first five characters** of that
hash are sent to the API, which returns every hash suffix that shares the prefix. The
match is then done on your machine. The API never sees your password or its full hash.

## Project structure

```
passaudit/
├── app.py                 # Flask routes
├── config.py              # auditor details + wordlist path
├── core/                  # the four auditing modules
│   ├── hash_identifier.py
│   ├── cracker.py
│   ├── strength.py
│   ├── breach_check.py
│   └── _md4.py            # vendored MD4 for NTLM
├── reporting/report.py    # CWE-mapped HTML report builder
├── templates/             # Jinja2 UI templates
├── static/                # CSS + JS
├── wordlists/             # common-password list for attacks
└── samples/               # demo hashes
```

## Swapping in a bigger wordlist

The bundled list is small and fast, enough to demonstrate the attacks. For a more
realistic test, drop a larger list (for example `rockyou.txt`) into `wordlists/` and
point `WORDLIST` in `config.py` at it.

## References

- OWASP Top 10 - A07:2021 Identification and Authentication Failures
- CWE-521 Weak Password Requirements
- CWE-916 Use of Password Hash With Insufficient Computational Effort
- CWE-759 Use of a One-Way Hash Without a Salt
- Have I Been Pwned - Pwned Passwords (k-anonymity API)

## License

MIT. See [LICENSE](LICENSE).
