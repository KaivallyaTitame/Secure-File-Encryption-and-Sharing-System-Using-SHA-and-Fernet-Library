"""
Core cryptographic module for the Secure File Encryption and Sharing System.

Combines:
- SHA-256 hashing for file integrity verification
- Fernet (AES-128-CBC + HMAC-SHA256) symmetric encryption for confidentiality
- PBKDF2-HMAC-SHA256 for deriving Fernet keys from user passwords
"""

import base64
import hashlib
import os
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 480_000
SALT_SIZE = 16
CHUNK_SIZE = 64 * 1024  # 64 KB chunks for hashing large files


# ---------------------------------------------------------------------------
# SHA-256 hashing (integrity layer)
# ---------------------------------------------------------------------------

def sha256_file(path: str | Path) -> str:
    """Compute the SHA-256 hex digest of a file, streamed in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute the SHA-256 hex digest of in-memory bytes."""
    return hashlib.sha256(data).hexdigest()


def verify_integrity(path: str | Path, expected_hash: str) -> bool:
    """Verify a file against an expected SHA-256 digest (constant-time compare)."""
    actual = sha256_file(path)
    return hashlib.compare_digest is not None and _ct_equal(actual, expected_hash)


def _ct_equal(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())


# ---------------------------------------------------------------------------
# Key management (Fernet + PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------

def generate_key() -> bytes:
    """Generate a random URL-safe base64-encoded 32-byte Fernet key."""
    return Fernet.generate_key()


def derive_key_from_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """
    Derive a Fernet key from a password using PBKDF2-HMAC-SHA256.

    Returns (key, salt). Store the salt alongside the ciphertext; it is not secret.
    """
    if salt is None:
        salt = os.urandom(SALT_SIZE)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key, salt


def save_key(key: bytes, path: str | Path) -> None:
    Path(path).write_bytes(key)


def load_key(path: str | Path) -> bytes:
    return Path(path).read_bytes()


# ---------------------------------------------------------------------------
# Encryption / Decryption with integrity metadata
# ---------------------------------------------------------------------------

@dataclass
class EncryptionResult:
    encrypted_path: str
    metadata_path: str
    original_sha256: str
    encrypted_sha256: str


def encrypt_file(input_path: str | Path, key: bytes,
                 output_path: str | Path | None = None) -> EncryptionResult:
    """
    Encrypt a file with Fernet and record SHA-256 hashes of both the
    plaintext and the ciphertext in a sidecar .meta.json file.
    """
    input_path = Path(input_path)
    if output_path is None:
        output_path = input_path.with_suffix(input_path.suffix + ".enc")
    output_path = Path(output_path)

    plaintext = input_path.read_bytes()
    original_hash = sha256_bytes(plaintext)

    token = Fernet(key).encrypt(plaintext)
    output_path.write_bytes(token)
    encrypted_hash = sha256_bytes(token)

    metadata = {
        "original_filename": input_path.name,
        "original_sha256": original_hash,
        "encrypted_sha256": encrypted_hash,
        "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
        "hash_algorithm": "SHA-256",
    }
    metadata_path = output_path.with_suffix(output_path.suffix + ".meta.json")
    metadata_path.write_text(json.dumps(metadata, indent=2))

    return EncryptionResult(
        encrypted_path=str(output_path),
        metadata_path=str(metadata_path),
        original_sha256=original_hash,
        encrypted_sha256=encrypted_hash,
    )


def decrypt_file(encrypted_path: str | Path, key: bytes,
                 output_path: str | Path | None = None,
                 verify: bool = True) -> str:
    """
    Decrypt a Fernet-encrypted file. If a sidecar .meta.json exists and
    verify=True, the ciphertext and recovered plaintext hashes are checked
    against the recorded SHA-256 values.

    Raises:
        InvalidToken: wrong key or tampered ciphertext (Fernet HMAC failure).
        IntegrityError: SHA-256 mismatch against recorded metadata.
    """
    encrypted_path = Path(encrypted_path)
    token = encrypted_path.read_bytes()

    metadata = None
    metadata_path = encrypted_path.with_suffix(encrypted_path.suffix + ".meta.json")
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text())

    if verify and metadata:
        if not _ct_equal(sha256_bytes(token), metadata["encrypted_sha256"]):
            raise IntegrityError("Ciphertext SHA-256 mismatch: file was modified in transit.")

    plaintext = Fernet(key).decrypt(token)  # raises InvalidToken on tamper/wrong key

    if verify and metadata:
        if not _ct_equal(sha256_bytes(plaintext), metadata["original_sha256"]):
            raise IntegrityError("Plaintext SHA-256 mismatch: decryption produced unexpected data.")

    if output_path is None:
        if metadata and "original_filename" in metadata:
            output_path = encrypted_path.parent / metadata["original_filename"]
        else:
            output_path = encrypted_path.with_suffix("")  # strip .enc
    output_path = Path(output_path)
    output_path.write_bytes(plaintext)
    return str(output_path)


class IntegrityError(Exception):
    """Raised when a SHA-256 integrity check fails."""


__all__ = [
    "sha256_file",
    "sha256_bytes",
    "verify_integrity",
    "generate_key",
    "derive_key_from_password",
    "save_key",
    "load_key",
    "encrypt_file",
    "decrypt_file",
    "EncryptionResult",
    "IntegrityError",
    "InvalidToken",
]
