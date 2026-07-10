"""Tests for the Secure File Encryption and Sharing System."""

import json
from pathlib import Path

import pytest
from cryptography.fernet import InvalidToken

from src.crypto_core import (
    sha256_file,
    sha256_bytes,
    generate_key,
    derive_key_from_password,
    encrypt_file,
    decrypt_file,
    IntegrityError,
)
from src.sharing import (
    create_share_package,
    receive_share_package,
    ShareExpiredError,
)


@pytest.fixture
def sample_file(tmp_path):
    f = tmp_path / "secret.txt"
    f.write_bytes(b"Confidential patent demo content." * 100)
    return f


def test_sha256_is_deterministic(sample_file):
    assert sha256_file(sample_file) == sha256_file(sample_file)
    assert sha256_file(sample_file) == sha256_bytes(sample_file.read_bytes())


def test_encrypt_decrypt_roundtrip(sample_file):
    key = generate_key()
    result = encrypt_file(sample_file, key)
    assert Path(result.encrypted_path).exists()
    assert Path(result.metadata_path).exists()
    # Ciphertext must differ from plaintext
    assert Path(result.encrypted_path).read_bytes() != sample_file.read_bytes()

    recovered = decrypt_file(result.encrypted_path, key,
                             output_path=sample_file.parent / "recovered.txt")
    assert Path(recovered).read_bytes() == sample_file.read_bytes()


def test_wrong_key_rejected(sample_file):
    result = encrypt_file(sample_file, generate_key())
    with pytest.raises(InvalidToken):
        decrypt_file(result.encrypted_path, generate_key())


def test_tampered_ciphertext_detected(sample_file):
    key = generate_key()
    result = encrypt_file(sample_file, key)
    enc = Path(result.encrypted_path)
    data = bytearray(enc.read_bytes())
    data[len(data) // 2] ^= 0xFF  # flip a bit
    enc.write_bytes(bytes(data))
    with pytest.raises((IntegrityError, InvalidToken)):
        decrypt_file(enc, key)


def test_metadata_records_hashes(sample_file):
    key = generate_key()
    result = encrypt_file(sample_file, key)
    meta = json.loads(Path(result.metadata_path).read_text())
    assert meta["original_sha256"] == sha256_file(sample_file)
    assert meta["hash_algorithm"] == "SHA-256"


def test_password_derived_key_roundtrip(sample_file):
    key, salt = derive_key_from_password("S3cure-P@ss")
    result = encrypt_file(sample_file, key)
    same_key, _ = derive_key_from_password("S3cure-P@ss", salt)
    recovered = decrypt_file(result.encrypted_path, same_key,
                             output_path=sample_file.parent / "pw.txt")
    assert Path(recovered).read_bytes() == sample_file.read_bytes()


def test_share_package_roundtrip(sample_file, tmp_path):
    key = generate_key()
    package = create_share_package(sample_file, key, out_dir=tmp_path / "storage")
    out_dir = tmp_path / "inbox"
    recovered = receive_share_package(package, key, out_dir)
    assert Path(recovered).read_bytes() == sample_file.read_bytes()


def test_expired_share_rejected(sample_file, tmp_path):
    key = generate_key()
    package = create_share_package(sample_file, key,
                                   out_dir=tmp_path / "storage",
                                   expires_in_hours=-1)
    with pytest.raises(ShareExpiredError):
        receive_share_package(package, key, tmp_path / "inbox")
