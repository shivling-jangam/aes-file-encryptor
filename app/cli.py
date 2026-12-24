"""Command line: python -m app.cli encrypt|decrypt|verify|info|generate-key ..."""

import argparse
import getpass
import os
import sys

from app.crypto import DecryptionError, FormatError
from app.files import (FileError, check_new_password, decrypt_file, encrypt_file, file_info, generate_key_file,
                       key_file_is_private, read_key_file, verify_file)


def _credentials(args, confirm: bool):
    """Return (password, key). Passwords are never accepted as command-line arguments."""
    if args.key_file:
        if not key_file_is_private(args.key_file):
            print("Warning: key file is readable by other users. Run: chmod 600 " + args.key_file, file=sys.stderr)
        return None, read_key_file(args.key_file)
    if args.password_env:
        password = os.environ.get(args.password_env)
        if not password:
            raise FileError(f"Environment variable {args.password_env} is empty or not set.")
        return password, None
    password = getpass.getpass("Password (hidden): ")
    if confirm:
        check_new_password(password)
        if getpass.getpass("Repeat password: ") != password:
            raise FileError("Passwords do not match.")
    return password, None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aes-file-encryptor", description="AES-256-GCM file encryption (offline).",
                                     allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encrypt", "decrypt", "verify"):
        cmd = sub.add_parser(name, allow_abbrev=False)
        cmd.add_argument("file")
        if name != "verify":
            cmd.add_argument("-o", "--output")
            cmd.add_argument("--force", action="store_true")
        cmd.add_argument("--key-file")
        cmd.add_argument("--password-env", metavar="VAR", help="read the password from this environment variable")
    sub.add_parser("info", allow_abbrev=False).add_argument("file")
    gen = sub.add_parser("generate-key", allow_abbrev=False)
    gen.add_argument("path")
    gen.add_argument("--force", action="store_true")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate-key":
            generate_key_file(args.path, args.force)
            print(f"Key written to {args.path}. Back it up safely: without it, files cannot be decrypted.")
        elif args.command == "info":
            for name, value in file_info(args.file).items():
                print(f"{name}: {value}")
        elif args.command == "encrypt":
            password, key = _credentials(args, confirm=True)
            result = encrypt_file(args.file, args.output, password=password, key=key, force=args.force)
            print(f"Encrypted {result['bytes_in']} bytes -> {result['output']}")
        elif args.command == "decrypt":
            password, key = _credentials(args, confirm=False)
            result = decrypt_file(args.file, args.output, password=password, key=key, force=args.force)
            print(f"Decrypted {result['bytes_out']} bytes -> {result['output']}")
        else:
            password, key = _credentials(args, confirm=False)
            result = verify_file(args.file, password=password, key=key)
            print(f"OK: authentic and intact ({result['bytes_out']} bytes). No plaintext was written.")
    except (DecryptionError, FormatError, FileError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except OSError:
        print("Error: a file could not be read or written.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
