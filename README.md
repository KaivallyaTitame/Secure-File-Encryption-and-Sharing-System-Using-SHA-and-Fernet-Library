# Secure File Encryption and Sharing System

> Granted South African Patent **No. 2025/08370** (CIPC, Republic of South Africa) — May 2026.
> Assignee: **Vishwakarma Institute of Technology**.

A Python system that combines **SHA-256 hashing** (integrity) with the **Fernet** symmetric
encryption scheme (confidentiality + authenticity) to encrypt files and share them
securely over untrusted channels.

## How it works

```
 Sender                                             Receiver
 ------                                             --------
 file ──► SHA-256 hash ──► Fernet encrypt ──► .zip  ──► verify SHA-256 ──► Fernet decrypt ──► file
              │                  │           package        ▲                    │
              └── recorded in .meta.json ────┘──────────────┘         key shared out-of-band
```

- **SHA-256** digests of both plaintext and ciphertext are recorded in a sidecar
  `.meta.json` file and re-verified on receipt (tamper detection).
- **Fernet** = AES-128-CBC + HMAC-SHA256 with random IV — authenticated encryption,
  so wrong keys or modified ciphertext are rejected (`InvalidToken`).
- **PBKDF2-HMAC-SHA256** (480k iterations) derives Fernet keys from passwords,
  so users don't have to manage raw key files.
- **Share packages** are self-contained `.zip` bundles (ciphertext + metadata +
  manifest with expiry). The key is never inside the package — it is exchanged
  out-of-band.

## Project structure

```
src/
  crypto_core.py   SHA-256 hashing, key management, Fernet encrypt/decrypt
  sharing.py       Share-package creation / receipt with expiry + manifest checks
  cli.py           Command-line interface
tests/
  test_system.py   Round-trip, tamper-detection, expiry, password-key tests
```

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
```

## Usage

```bash
# Generate a key
python -m src.cli keygen --out my.key

# Encrypt / decrypt with a key file
python -m src.cli encrypt report.pdf --key my.key
python -m src.cli decrypt report.pdf.enc --key my.key

# Or use a password (PBKDF2-derived key; note the printed salt)
python -m src.cli encrypt report.pdf --password
python -m src.cli decrypt report.pdf.enc --password --salt <hex-salt>

# Hash a file
python -m src.cli hash report.pdf

# Create a share package that expires in 48 hours
python -m src.cli share report.pdf --key my.key --expires 48

# Receive: verify integrity + expiry, then decrypt
python -m src.cli receive storage/share_<id>.zip --key my.key --out-dir inbox
```

## Run tests

```bash
pytest -v
```

## Security properties

| Threat                         | Defence                                        |
|--------------------------------|------------------------------------------------|
| Eavesdropping                  | Fernet (AES-128-CBC) encryption                |
| Ciphertext tampering           | Fernet HMAC-SHA256 + recorded SHA-256 digest   |
| Wrong / guessed key            | `InvalidToken` rejection; PBKDF2 slows brute force |
| Stale shared links             | Manifest expiry enforcement                    |
| Silent corruption in transit   | End-to-end SHA-256 verification vs. manifest   |
