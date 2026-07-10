"""
Command-line interface for the Secure File Encryption and Sharing System.

Usage examples:
    python -m src.cli keygen --out my.key
    python -m src.cli encrypt report.pdf --key my.key
    python -m src.cli decrypt report.pdf.enc --key my.key
    python -m src.cli encrypt report.pdf --password
    python -m src.cli hash report.pdf
    python -m src.cli share report.pdf --key my.key --expires 48
    python -m src.cli receive storage/share_ab12cd34ef56.zip --key my.key
"""

import argparse
import getpass
import sys

from src.crypto_core import (
    generate_key,
    derive_key_from_password,
    save_key,
    load_key,
    encrypt_file,
    decrypt_file,
    sha256_file,
    IntegrityError,
    InvalidToken,
)
from src.sharing import (
    create_share_package,
    receive_share_package,
    ShareExpiredError,
    ShareIntegrityError,
)


def _resolve_key(args) -> bytes:
    """Get a Fernet key either from a key file or a password prompt."""
    if getattr(args, "key", None):
        return load_key(args.key)
    if getattr(args, "password", False):
        password = getpass.getpass("Password: ")
        salt_hex = getattr(args, "salt", None)
        if salt_hex:
            key, _ = derive_key_from_password(password, bytes.fromhex(salt_hex))
        else:
            key, salt = derive_key_from_password(password)
            print(f"[i] Save this salt to decrypt later: {salt.hex()}")
        return key
    print("error: provide --key <file> or --password", file=sys.stderr)
    sys.exit(2)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="secure-share",
        description="Secure File Encryption and Sharing System (SHA-256 + Fernet)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="Generate a new Fernet key file")
    p.add_argument("--out", default="fernet.key", help="Output key file path")

    p = sub.add_parser("encrypt", help="Encrypt a file")
    p.add_argument("file")
    p.add_argument("--key", help="Path to Fernet key file")
    p.add_argument("--password", action="store_true", help="Derive key from a password")
    p.add_argument("--out", help="Output path for the encrypted file")

    p = sub.add_parser("decrypt", help="Decrypt a file and verify integrity")
    p.add_argument("file")
    p.add_argument("--key", help="Path to Fernet key file")
    p.add_argument("--password", action="store_true", help="Derive key from a password")
    p.add_argument("--salt", help="Hex salt printed during password-based encryption")
    p.add_argument("--out", help="Output path for the decrypted file")

    p = sub.add_parser("hash", help="Print the SHA-256 digest of a file")
    p.add_argument("file")

    p = sub.add_parser("share", help="Create an encrypted share package (.zip)")
    p.add_argument("file")
    p.add_argument("--key", help="Path to Fernet key file")
    p.add_argument("--password", action="store_true", help="Derive key from a password")
    p.add_argument("--expires", type=int, default=72, help="Expiry in hours (default 72)")
    p.add_argument("--out-dir", default="storage", help="Directory for the package")

    p = sub.add_parser("receive", help="Verify and decrypt a share package")
    p.add_argument("package")
    p.add_argument("--key", help="Path to Fernet key file")
    p.add_argument("--password", action="store_true", help="Derive key from a password")
    p.add_argument("--salt", help="Hex salt printed during password-based encryption")
    p.add_argument("--out-dir", default=".", help="Directory for the recovered file")

    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            key = generate_key()
            save_key(key, args.out)
            print(f"[+] Key written to {args.out} (keep it secret, share out-of-band)")

        elif args.command == "hash":
            print(sha256_file(args.file))

        elif args.command == "encrypt":
            key = _resolve_key(args)
            result = encrypt_file(args.file, key, args.out)
            print(f"[+] Encrypted : {result.encrypted_path}")
            print(f"[+] Metadata  : {result.metadata_path}")
            print(f"[+] SHA-256   : {result.original_sha256}")

        elif args.command == "decrypt":
            key = _resolve_key(args)
            out = decrypt_file(args.file, key, args.out)
            print(f"[+] Integrity verified (SHA-256). Recovered: {out}")

        elif args.command == "share":
            key = _resolve_key(args)
            package = create_share_package(args.file, key, args.out_dir, args.expires)
            print(f"[+] Share package: {package}")
            print("[i] Send the .zip over any channel; share the key separately.")

        elif args.command == "receive":
            key = _resolve_key(args)
            out = receive_share_package(args.package, key, args.out_dir)
            print(f"[+] Verified and recovered: {out}")

    except InvalidToken:
        print("[!] Decryption failed: wrong key or the file was tampered with.", file=sys.stderr)
        return 1
    except (IntegrityError, ShareIntegrityError) as exc:
        print(f"[!] Integrity check failed: {exc}", file=sys.stderr)
        return 1
    except ShareExpiredError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except FileNotFoundError as exc:
        print(f"[!] File not found: {exc.filename}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
