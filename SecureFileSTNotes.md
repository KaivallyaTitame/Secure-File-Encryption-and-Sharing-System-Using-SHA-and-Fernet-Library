# Secure File Encryption and Sharing System — Interview Notes

## Patent Details

- **Patent Title:** Secure File Encryption and Sharing System Using SHA and Fernet Library
- **Patent No.:** 2025/08370
- **Granted By:** CIPC (Companies and Intellectual Property Commission), Republic of South Africa
- **Date:** May 2026
- **Role:** Co-inventor
- **Assignee:** Vishwakarma Institute of Technology, Pune, India

---

## 1. What Problem Does This Solve?

When files are shared over untrusted channels like email, cloud storage, or USB drives:

- **Eavesdropping** — anyone with access to the channel can read the file contents.
- **Tampering** — a man-in-the-middle can silently modify the file without the sender or receiver knowing.
- **No expiry** — once shared, the file remains accessible indefinitely with no control.
- **Weak passwords** — users pick simple passwords; without key stretching, brute-force attacks are fast.

Our system addresses **all four** threats in a single, lightweight Python tool.

---

## 2. What Technologies Are Used and Why?

| Technology | Purpose | Why This Choice? |
|---|---|---|
| **SHA-256** | File integrity hashing | Industry-standard, collision-resistant, 256-bit digest |
| **Fernet** (from `cryptography` library) | Symmetric encryption | Combines AES-128-CBC + HMAC-SHA256 + random IV in one secure, easy-to-use API |
| **PBKDF2-HMAC-SHA256** | Password-to-key derivation | 480,000 iterations make brute-force attacks computationally expensive |
| **Python `cryptography`** | Core crypto library | Well-audited, actively maintained, follows best practices |

### What is Fernet exactly?

Fernet is an **authenticated encryption** scheme. Under the hood it does:

1. Generates a random 128-bit IV (Initialization Vector)
2. Encrypts plaintext using **AES-128-CBC**
3. Computes **HMAC-SHA256** over the version, timestamp, IV, and ciphertext
4. Packages everything into a single URL-safe base64 token

On decryption, it **first verifies the HMAC** — if the ciphertext was modified or the key is wrong, it raises `InvalidToken` immediately **before** attempting decryption. This prevents padding oracle attacks.

---

## 3. System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        SENDER SIDE                          │
│                                                             │
│  Input File ──► SHA-256 Hash (record digest)                │
│       │                                                     │
│       ▼                                                     │
│  Fernet Encrypt (using key or password-derived key)         │
│       │                                                     │
│       ├──► Encrypted File (.enc)                            │
│       └──► Metadata File (.meta.json)                       │
│              • original_sha256                              │
│              • encrypted_sha256                             │
│              • algorithm info                               │
│                                                             │
│  Bundle into Share Package (.zip)                           │
│       • .enc file                                           │
│       • .meta.json file                                     │
│       • manifest.json (share_id, expiry, timestamps)        │
└─────────────────────────────────────────────────────────────┘
                          │
          Send .zip over ANY channel (email, drive, USB)
          Send KEY separately (out-of-band)
                          │
┌─────────────────────────────────────────────────────────────┐
│                       RECEIVER SIDE                         │
│                                                             │
│  Open .zip ──► Check manifest expiry                        │
│       │                                                     │
│       ▼                                                     │
│  Verify ciphertext SHA-256 vs metadata (tamper check #1)    │
│       │                                                     │
│       ▼                                                     │
│  Fernet Decrypt (HMAC verified internally = tamper check #2)│
│       │                                                     │
│       ▼                                                     │
│  Verify recovered plaintext SHA-256 vs metadata (check #3)  │
│       │                                                     │
│       ▼                                                     │
│  Original file recovered and integrity confirmed            │
└─────────────────────────────────────────────────────────────┘
```

**Key insight to mention in interview:** There are **3 layers of integrity verification** — this is what makes the system robust:

1. **SHA-256 of ciphertext** — detects if the encrypted file was modified in transit
2. **Fernet's built-in HMAC-SHA256** — cryptographic authentication during decryption
3. **SHA-256 of recovered plaintext** — end-to-end verification that the original file is intact

---

## 4. Project Structure

```
secure-file-encryption-sharing/
├── src/
│   ├── crypto_core.py     # Core module: SHA-256 hashing, Fernet encrypt/decrypt, key management
│   ├── sharing.py         # Share package creation/receipt with expiry and manifest
│   └── cli.py             # Command-line interface (keygen, encrypt, decrypt, hash, share, receive)
├── tests/
│   └── test_system.py     # 8 automated tests covering all security scenarios
├── requirements.txt       # cryptography, flask, pytest
└── README.md
```

---

## 5. Key Design Decisions (Good Interview Points)

### Why SHA-256 AND Fernet HMAC? Isn't one enough?

> Fernet's HMAC protects the ciphertext, but our SHA-256 layer adds **defense-in-depth**. The metadata hash lets us detect tampering *before* even attempting decryption, and the plaintext hash gives an **end-to-end** guarantee that spans the entire pipeline. This is a belt-and-suspenders approach recommended in security engineering.

### Why is the key never inside the share package?

> This follows the principle of **separation of secrets**. Even if the package is intercepted, without the key it is useless. The key must be shared through a different channel (in-person, phone call, separate encrypted message). This is called **out-of-band key exchange**.

### Why PBKDF2 with 480,000 iterations?

> OWASP recommends at least 600,000 for SHA-256 PBKDF2 as of 2023. We use 480,000 which is a strong default. Each password guess takes ~0.3 seconds, making brute-force impractical. A 6-character random password would take years to crack.

### Why constant-time hash comparison?

> We use `hmac.compare_digest()` instead of `==` to compare hashes. Regular string comparison returns `False` on the first mismatched character, which leaks timing information. An attacker could measure response times to guess the hash byte-by-byte. Constant-time comparison prevents this **timing side-channel attack**.

### Why share package expiry?

> Files shared indefinitely are a security risk. If a package is leaked months later, expiry ensures it is no longer valid. The manifest records a creation timestamp and expiry time, checked before decryption.

---

## 6. Security Threat Model

| Threat | How We Defend | Layer |
|---|---|---|
| Eavesdropping / data theft | Fernet encryption (AES-128-CBC) | Confidentiality |
| Ciphertext modification | Fernet HMAC-SHA256 + SHA-256 hash check | Integrity |
| Wrong or guessed key | `InvalidToken` exception; PBKDF2 slows brute-force | Authentication |
| Timing side-channel attack | `hmac.compare_digest()` for constant-time comparison | Implementation security |
| Stale / leaked share links | Manifest expiry enforcement | Access control |
| Silent corruption in transit | End-to-end SHA-256 of plaintext vs manifest | Integrity |

---

## 7. How to Demo (Live or Interview)

```bash
# Setup
pip install -r requirements.txt

# Step 1: Generate a Fernet key
python -m src.cli keygen --out demo.key

# Step 2: Create a sample file
echo "Confidential report data" > report.txt

# Step 3: Encrypt the file
python -m src.cli encrypt report.txt --key demo.key
# Output: report.txt.enc + report.txt.enc.meta.json with SHA-256 hashes

# Step 4: Show the hash
python -m src.cli hash report.txt

# Step 5: Decrypt and verify integrity
python -m src.cli decrypt report.txt.enc --key demo.key
# Output: "Integrity verified (SHA-256). Recovered: report.txt"

# Step 6: Create a share package
python -m src.cli share report.txt --key demo.key --expires 48
# Output: storage/share_<id>.zip

# Step 7: Simulate receiving the package
python -m src.cli receive storage/share_<id>.zip --key demo.key --out-dir inbox
# Output: "Verified and recovered: inbox/report.txt"

# Step 8: Run all automated tests
pytest tests -v
# All 8 tests pass: roundtrip, tamper detection, wrong key, expiry, password keys
```

---

## 8. Test Coverage

| Test | What It Proves |
|---|---|
| `test_sha256_is_deterministic` | Same file always produces same hash |
| `test_encrypt_decrypt_roundtrip` | Encryption + decryption recovers original file exactly |
| `test_wrong_key_rejected` | Decryption with wrong key raises `InvalidToken` |
| `test_tampered_ciphertext_detected` | Flipping a single bit in ciphertext is caught |
| `test_metadata_records_hashes` | SHA-256 digests are correctly stored in metadata |
| `test_password_derived_key_roundtrip` | Same password + salt reproduces the same key |
| `test_share_package_roundtrip` | Full share → receive flow works end-to-end |
| `test_expired_share_rejected` | Expired packages are refused before decryption |

---

## 9. How to Explain in 2 Minutes (Interview Script)

> "I co-invented a **Secure File Encryption and Sharing System** that was granted **South African Patent No. 2025/08370**. The system solves the problem of securely sharing files over untrusted channels like email or cloud storage.
>
> It uses a **two-layer approach**: **SHA-256 hashing** for file integrity verification, and the **Fernet encryption scheme** — which internally uses AES-128-CBC with HMAC-SHA256 — for confidentiality and authentication.
>
> When a sender encrypts a file, the system computes SHA-256 hashes of both the plaintext and ciphertext and records them in a metadata file. Everything is bundled into a share package with an expiry timestamp. The encryption key is shared separately through a different channel — this is the out-of-band key exchange principle.
>
> When the receiver opens the package, the system performs **three integrity checks**: it verifies the ciphertext hash against metadata, Fernet's built-in HMAC verifies during decryption, and finally the recovered plaintext hash is checked end-to-end. If any check fails — wrong key, tampered file, or expired link — the system rejects it immediately.
>
> For usability, users can also derive keys from passwords using **PBKDF2 with 480,000 iterations**, and we use constant-time hash comparison to prevent timing attacks.
>
> The project includes 8 automated tests covering round-trip encryption, tamper detection, wrong-key rejection, and expiry enforcement."

---

## 10. Potential Follow-Up Questions and Answers

**Q: Why Fernet and not raw AES?**
> Fernet is a high-level recipe that handles IV generation, padding, HMAC, and key formatting correctly. Using raw AES requires getting dozens of details right — wrong padding mode, reused IVs, or missing authentication are common mistakes that break security. Fernet eliminates these pitfalls.

**Q: What is the difference between SHA-256 and HMAC-SHA256?**
> SHA-256 is a plain hash function — anyone can compute it. HMAC-SHA256 is a keyed hash — it combines SHA-256 with a secret key, so only someone with the key can produce or verify it. Fernet uses HMAC-SHA256 internally to authenticate the ciphertext.

**Q: Can this system handle large files?**
> Yes. The SHA-256 hashing reads files in 64 KB chunks (streaming), so memory usage stays constant regardless of file size. Fernet encryption currently loads the full file into memory, but for production use on very large files, we would switch to chunked encryption.

**Q: What would you improve?**
> Three things: (1) Add **asymmetric key exchange** (RSA or ECDH) so users don't have to share the symmetric key out-of-band. (2) Support **chunked/streaming encryption** for multi-GB files. (3) Add a **web UI** with Flask for non-technical users.

**Q: Why was this patented in South Africa?**
> South Africa has a **non-examination patent system** — patents are granted based on formal compliance without substantive examination of novelty. This makes it faster to secure IP protection. The patent documents the novel combination of SHA-256 integrity verification with Fernet authenticated encryption in a unified file-sharing workflow.
