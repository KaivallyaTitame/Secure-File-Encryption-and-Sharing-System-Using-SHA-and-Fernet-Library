"""
Secure file sharing layer.

Implements a share-package model: an encrypted file, its integrity metadata,
and a manifest are bundled together so the package can be sent over any
untrusted channel (email, cloud drive, USB). The Fernet key is exchanged
out-of-band (never inside the package).
"""

import json
import shutil
import time
import uuid
import zipfile
from pathlib import Path

from src.crypto_core import (
    encrypt_file,
    decrypt_file,
    sha256_file,
)

DEFAULT_STORAGE = Path("storage")


def create_share_package(input_path: str | Path, key: bytes,
                         out_dir: str | Path = DEFAULT_STORAGE,
                         expires_in_hours: int | None = 72) -> str:
    """
    Encrypt a file and bundle it into a portable .zip share package containing:
      - <file>.enc            Fernet ciphertext
      - <file>.enc.meta.json  SHA-256 integrity metadata
      - manifest.json         share id, timestamps, expiry

    Returns the path to the created package.
    """
    input_path = Path(input_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    share_id = uuid.uuid4().hex[:12]
    work_dir = out_dir / f"share_{share_id}"
    work_dir.mkdir()

    result = encrypt_file(input_path, key, work_dir / (input_path.name + ".enc"))

    manifest = {
        "share_id": share_id,
        "original_filename": input_path.name,
        "created_at": int(time.time()),
        "expires_at": int(time.time() + expires_in_hours * 3600) if expires_in_hours else None,
        "encrypted_file": Path(result.encrypted_path).name,
        "metadata_file": Path(result.metadata_path).name,
        "original_sha256": result.original_sha256,
    }
    (work_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    package_path = out_dir / f"share_{share_id}.zip"
    with zipfile.ZipFile(package_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in work_dir.iterdir():
            zf.write(file, file.name)
    shutil.rmtree(work_dir)
    return str(package_path)


def receive_share_package(package_path: str | Path, key: bytes,
                          out_dir: str | Path = ".") -> str:
    """
    Open a share package, enforce expiry, verify SHA-256 integrity,
    decrypt with the provided key, and write the recovered file to out_dir.

    Returns the path of the recovered plaintext file.
    """
    package_path = Path(package_path)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    extract_dir = out_dir / f".unpack_{package_path.stem}"
    extract_dir.mkdir(exist_ok=True)
    try:
        with zipfile.ZipFile(package_path) as zf:
            zf.extractall(extract_dir)

        manifest = json.loads((extract_dir / "manifest.json").read_text())
        if manifest.get("expires_at") and time.time() > manifest["expires_at"]:
            raise ShareExpiredError(
                f"Share {manifest['share_id']} expired at {manifest['expires_at']}."
            )

        encrypted_path = extract_dir / manifest["encrypted_file"]
        recovered = decrypt_file(
            encrypted_path, key,
            output_path=out_dir / manifest["original_filename"],
            verify=True,
        )
        # Final end-to-end check against the manifest's recorded hash.
        if sha256_file(recovered) != manifest["original_sha256"]:
            raise ShareIntegrityError("Recovered file hash does not match manifest.")
        return recovered
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)


class ShareExpiredError(Exception):
    """Raised when a share package is past its expiry time."""


class ShareIntegrityError(Exception):
    """Raised when the recovered file fails the manifest hash check."""
