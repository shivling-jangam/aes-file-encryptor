"""File-level operations: safe output handling, atomic writes, owner-only permissions."""

import os
import stat
import tempfile
from pathlib import Path

from app.crypto import (DEFAULT_CHUNK, DEFAULT_N_LOG2, HEADER_SIZE, KDF_SCRYPT, TAG_SIZE, FormatError,
                        decrypt_stream, encrypt_stream, read_header, verify_stream)

SUFFIX = ".aefe"
MIN_PASSWORD_CHARS = 12


class FileError(ValueError):
    """A file or path problem with a message that is safe to show."""


def check_new_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_CHARS:
        raise FileError(f"Use a password of at least {MIN_PASSWORD_CHARS} characters (a passphrase of several words works well).")
    if len(set(password)) < 5:
        raise FileError("Password uses too few different characters.")


def _source(path) -> Path:
    src = Path(path)
    if not src.is_file():
        raise FileError("Input must be an existing regular file.")
    return src


def _destination(src: Path, dst, default_name: str, force: bool) -> Path:
    out = Path(dst) if dst else src.with_name(default_name)
    if not out.parent.is_dir():
        raise FileError("Output folder does not exist.")
    if out.exists() and out.resolve() == src.resolve():
        raise FileError("Output must be a different file from the input.")
    if os.path.lexists(out) and not force:
        raise FileError("Output file already exists. Use --force to replace it.")
    if out.is_dir():
        raise FileError("Output path is a directory.")
    return out


def _write_atomically(out: Path, action, *, force: bool = False) -> None:
    """Write privately, then atomically create or replace the destination."""
    fd, temp = tempfile.mkstemp(dir=out.parent, prefix=".aefe-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            action(handle)

        if force:
            os.replace(temp, out)
        else:
            # Atomic no-clobber creation: fails if any destination already exists.
            try:
                os.link(temp, out)
            except FileExistsError:
                raise FileError("Output file already exists. Use --force to replace it.") from None
            os.unlink(temp)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def encrypt_file(src, dst=None, *, password=None, key=None, force=False, chunk_size=DEFAULT_CHUNK,
                 n_log2=DEFAULT_N_LOG2) -> dict:
    source = _source(src)
    if password is not None:
        check_new_password(password)
    out = _destination(source, dst, source.name + SUFFIX, force)
    stats = {}

    def run(handle):
        with open(source, "rb") as reader:
            stats.update(encrypt_stream(reader, handle, password=password, key=key,
                                        chunk_size=chunk_size, n_log2=n_log2))

    _write_atomically(out, run, force=force)
    return {"output": str(out), **stats}


def decrypt_file(src, dst=None, *, password=None, key=None, force=False) -> dict:
    source = _source(src)
    default = source.name[:-len(SUFFIX)] if source.name.endswith(SUFFIX) and len(source.name) > len(SUFFIX) \
        else source.name + ".dec"
    out = _destination(source, dst, default, force)
    stats = {}

    def run(handle):
        with open(source, "rb") as reader:
            stats.update(decrypt_stream(reader, handle, password=password, key=key))

    _write_atomically(out, run, force=force)
    return {"output": str(out), **stats}


def verify_file(src, *, password=None, key=None) -> dict:
    with open(_source(src), "rb") as reader:
        return verify_stream(reader, password=password, key=key)


def file_info(src) -> dict:
    """Unauthenticated header summary (no password needed). Values are not proof of integrity."""
    source = _source(src)
    with open(source, "rb") as reader:
        h = read_header(reader)
    body = source.stat().st_size - HEADER_SIZE
    chunks = max(1, -(-body // (h["chunk_size"] + TAG_SIZE)))
    return {"format_version": h["version"], "cipher": "AES-256-GCM",
            "key_source": "password (scrypt)" if h["kdf"] == KDF_SCRYPT else "key file (HKDF-SHA256)",
            "scrypt_n": 2 ** h["n_log2"] if h["kdf"] == KDF_SCRYPT else None,
            "chunk_size": h["chunk_size"], "approx_plaintext_bytes": max(0, body - chunks * TAG_SIZE)}


def generate_key_file(path, force: bool = False) -> None:
    target = Path(path)
    if not target.parent.is_dir():
        raise FileError("Output folder does not exist.")
    if os.path.lexists(target) and not force:
        raise FileError("Key file already exists. Use --force to replace it.")

    def write_key(handle):
        handle.write(os.urandom(32))

    # The temporary file is created with owner-only permissions.
    # Atomic replacement replaces a destination symlink itself, not its target.
    _write_atomically(target, write_key, force=force)


def read_key_file(path) -> bytes:
    target = Path(path)
    if not target.is_file():
        raise FileError("Key file not found.")
    data = target.read_bytes()
    if len(data) != 32:
        raise FileError("Key file must contain exactly 32 bytes (create one with generate-key).")
    return data


def key_file_is_private(path) -> bool:
    return not (Path(path).stat().st_mode & 0o077)
