# SecureVault

**A self-hosted, encrypted cloud drive with a retro Windows look, built to show defence in depth.**
It runs on your own laptop: every file is encrypted with its own key, sign-in needs a second factor, and the vault watches for
attacks, bans attackers and keeps a tamper-evident log. Even the administrator cannot read users' files.

![Dashboard with encrypted files and the storage chart](docs/screenshots/dashboard.png)

## Highlights

- **Per-file encryption:** a new 256-bit key for every file (AES-256-GCM, ChaCha20-Poly1305, AES-GCM-SIV or AES-OCB3, your choice), wrapped by a master key only your password unlocks. File names are encrypted too.
- **Strong sign-in:** Argon2id with a pepper, breached-password check, mandatory second factor (authenticator app, passkey or emailed code), lockout and a proof-of-work puzzle against guessing.
- **Detects and responds:** web application firewall, honeypot pages, intrusion detection rules, automatic bans, alert emails and a hash-chained audit log.
- **Safe uploads:** disguised programs, macros, zip bombs and malware signatures are refused; Microsoft Defender scans each upload; Aadhaar, PAN and card numbers are detected (DLP).
- **Explains itself:** an animated Pipeline page shows how requests travel through the system; Reports hold a STRIDE threat model, risk register, user risk scores and an Indian compliance mapping (DPDP Act 2023, IT Act, CERT-In).
- **Tested:** 344 automated security checks, Bandit with 0 open issues, Semgrep findings reviewed, no known vulnerable libraries (pip-audit).

## Quick start (Windows)

Needs **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/), tick "Add Python to PATH").

| File | What it does |
|---|---|
| `start.bat` | Starts the vault at **https://localhost:8443**. The first run installs what it needs. The first account you register becomes the administrator. |
| `trust-cert.bat` | Run once (click Yes). Makes the browser trust the vault's certificate, which removes the warning and enables passkeys. |
| `start-demo.bat` | Starts a **practice copy** with its own `data-demo` folder. Admin console → Demo data loads demo users, files and simulated attacks. Your real vault is never touched. |
| `start-wifi.bat` | Lets a phone or laptop on the same Wi-Fi open the vault. Admin console → Open on your phone shows QR codes. Use only on networks you trust. |
| `restore.bat` | Drag a `.svbak` encrypted backup onto it to restore. |
| `security-scan.bat` | Runs Bandit, Semgrep, pip-audit and an SBOM against the code; results appear under Reports → Scan results. |

Other systems: `pip install -r requirements.txt`, then `python app.py` (add `--demo` for the practice copy, `--lan` for Wi-Fi access).

## Security features

| Area | Controls |
|---|---|
| **Accounts and sign-in** | Argon2id password hashing with a server-side pepper; 12+ character passwords checked against usernames, keyboard sequences, common words and known breaches (Have I Been Pwned, only 5 hash characters leave the laptop); mandatory two-factor sign-in with one-use authenticator codes, passkeys (WebAuthn) or emailed codes; recovery codes and a recovery key; lockout after 5 wrong passwords; rate limits; proof-of-work puzzle after repeated failures; sign-in hours and device limits; re-confirmation before sensitive actions. |
| **Sessions** | Random 256-bit tokens, only a hash stored; `__Host-` cookies with HttpOnly, Secure and SameSite=Strict; CSRF token on every form; rotation at each sign-in step; 10-minute idle sign-out with a visible countdown; 8-hour maximum. |
| **Files** | Per-file keys wrapped by the user's master key; encrypted file names; ECDSA P-256 signature on every upload and a **Verify** button; 10 versions per file; 30-day recycle bin; 200 MB quota per user; expiring, download-limited share links with optional passwords; watermarked copies; key rotation. |
| **Upload inspection** | Blocks programs and disguised programs, content that does not match its extension, hidden Office macros, zip bombs, the EICAR test signature and script droppers (YARA-style rules); Microsoft Defender scan; DLP for Aadhaar (Verhoeff check), PAN, card numbers (Luhn check) and bank details. |
| **Detection and response** | Web application firewall (SQL injection, XSS, path traversal, command and template injection); honeypot pages; rules for brute force, credential stuffing, repeated MFA failures, probing, mass downloads, new devices, decoy files and integrity failures; automatic 15-minute bans and an IP allowlist; alert emails; security dashboard; per-user risk scores (High, Medium, Low). |
| **Integrity and recovery** | Hash-chained audit log with a **Verify log now** check; program integrity monitor; decoy files; encrypted manual and scheduled backups with restore. |
| **Transport and headers** | HTTPS with TLS 1.2+ (cheroot); certificate from a one-off local authority whose private key is discarded; CSP without inline scripts, HSTS, no framing. |
| **Privacy** | Privacy notice and consent; export of all your data; account erasure; logs kept 365 days (DPDP Rules 2025, Rule 8(3)); full IP addresses kept only 24 hours. |

## Screenshots

| | |
|---|---|
| ![Retro sign-in window](docs/screenshots/login.png) | ![Retro copy dialog while a file is encrypted](docs/screenshots/upload-animation.png) |
| Sign-in | Upload with the retro copy dialog |
| ![Alerts and automatically banned addresses](docs/screenshots/alerts-and-bans.png) | ![Trust boundaries](docs/screenshots/trust-boundaries.png) |
| Alerts, detection rules and automatic bans | Trust boundaries |
| ![Risk pies and user risk scores](docs/screenshots/risk-pies.png) | ![STRIDE threat model charts](docs/screenshots/threat-charts.png) |
| Risks and users by level | STRIDE threat model in charts |
| ![Compliance score](docs/screenshots/compliance.png) | ![Session cookie panel](docs/screenshots/session-cookie.png) |
| Compliance mapping and score | Security page: score and session cookie |

All screenshots come from demo mode: the users, files and attacking addresses are made up. The attackers use 203.0.113.x and 198.51.100.x, ranges reserved for documentation.


## Tests and scans

```
python tests/run_all.py
```

Runs 14 suites (344 checks) against fresh copies of the vault in a temporary folder: sign-in and MFA, lockout, sessions, CSRF, access control between users, encryption and signatures, upload inspection, DLP, sharing, backups and restore, firewall, honeypots, intrusion detection, user risk scoring, reports and demo mode. Written for Linux, macOS or WSL (on Windows, Defender may remove the EICAR test file the upload tests create).

The latest scan results are in [`reports/`](reports): Bandit (0 open issues; every `# nosec` has a reason), Semgrep (35 findings, each reviewed: none exploitable), pip-audit (no known vulnerabilities) and a CycloneDX SBOM.

## Project layout

```
app.py              the whole application (Flask, served by cheroot over HTTPS)
static/             browser scripts: upload dialog, passkeys, pipeline animation, idle sign-out, proof-of-work
rules/              extra YARA rules for upload scanning (used when yara-python is installed)
reports/            security scan results
tests/              automated tests (python tests/run_all.py)
docs/screenshots/   images for this page
*.bat               Windows launchers
data/               created on first run: database, encrypted files, keys (never commit this)
```

## Things to know

- **Forgot password needs your recovery key.** Without it, files cannot be recovered by anyone, including the administrator. That is the price of real encryption.
- **Back up** with the encrypted backup, or copy the whole `data` folder; `data/.pepper` must stay with it.
- **Passkeys** work only at `https://localhost:8443` after `trust-cert.bat`. On a phone, sign in with the password and authenticator code.
- **This laptop is never banned**, so you cannot lock yourself out; bans and the allowlist apply to other devices in Wi-Fi mode.
- **Emailed codes** are weaker than the authenticator app or a passkey, because the mail provider sees them.
- Set `DEFENDER_SCAN = False` or `HIBP_CHECK = False` near the top of `app.py` to turn those checks off.

## Disclaimer

SecureVault is a personal project for learning and demonstration. It has been tested extensively but not independently audited.
Keep backups, and do not use it as the only copy of important data.

## Author

Manjunath Padgetwar ([github.com/Maninwild](https://github.com/Maninwild))

_Last updated: December 2026_
