"""AES-256-GCM chunked file encryption.

File format (version 1), all integers big-endian:
  header (37 bytes): magic "AEFE" | version | kdf | scrypt log2(N) | r | p | salt(16) | nonce prefix(8) | chunk size(4)
  body: chunks of AES-GCM ciphertext+tag(16). Chunk i uses nonce = prefix || i(4 bytes).
  Associated data per chunk = header || i(4 bytes) || final flag(1 byte), so header edits, reordering,
  truncation and appended data all fail authentication.
Keys: kdf 1 = scrypt(password, salt); kdf 0 = HKDF-SHA256(raw 32-byte key, salt).
"""

import os
import struct
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"AEFE"
VERSION = 1
KDF_RAW, KDF_SCRYPT = 0, 1
HEADER = struct.Struct(">4sBBBBB16s8sI")
HEADER_SIZE = HEADER.size  # 37
TAG_SIZE = 16
DEFAULT_CHUNK = 1024 * 1024
MIN_CHUNK, MAX_CHUNK = 4096, 64 * 1024 * 1024
DEFAULT_N_LOG2, MIN_N_LOG2, MAX_N_LOG2 = 17, 14, 18  # N=2**17 (128 MiB) per OWASP guidance
SCRYPT_R, SCRYPT_P = 8, 1
MAX_R, MAX_P = 16, 4
MAX_PASSWORD_BYTES = 1024
HKDF_INFO = b"aefe-v1-file-key"
GENERIC_FAILURE = "Decryption failed: wrong password or key, or the file is corrupted or has been tampered with."


class FormatError(ValueError):
    """The data is not a valid encrypted file (or uses unsupported settings)."""


class DecryptionError(ValueError):
    """Authentication failed. Wrong password or key, corruption and tampering look identical on purpose."""


def _password_bytes(password: object) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("A password is required.")
    data = unicodedata.normalize("NFKC", password).encode("utf-8")  # same bytes on macOS, Windows and Linux
    if len(data) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Password is too long (max {MAX_PASSWORD_BYTES} bytes).")
    return data


def _derive(kdf, password, key, salt, n_log2, r, p) -> bytes:
    if kdf == KDF_SCRYPT:
        return Scrypt(salt=salt, length=32, n=2 ** n_log2, r=r, p=p).derive(_password_bytes(password))
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("A raw key must be exactly 32 bytes.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=HKDF_INFO).derive(bytes(key))


def _read_exact(reader, size: int) -> bytes:
    parts, remaining = [], size
    while remaining:
        data = reader.read(remaining)
        if not data:
            break
        parts.append(data)
        remaining -= len(data)
    return b"".join(parts)


def _nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + counter.to_bytes(4, "big")


def _aad(header: bytes, counter: int, final: bool) -> bytes:
    return header + struct.pack(">IB", counter, int(final))


def encrypt_stream(reader, writer, *, password=None, key=None, chunk_size=DEFAULT_CHUNK,
                   n_log2=DEFAULT_N_LOG2) -> dict:
    """Encrypt reader to writer. Give exactly one of password or a 32-byte key."""
    if (password is None) == (key is None):
        raise ValueError("Provide either a password or a key.")
    if not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise ValueError("Invalid chunk size.")
    if not MIN_N_LOG2 <= n_log2 <= MAX_N_LOG2:
        raise ValueError("Invalid scrypt cost.")
    kdf = KDF_SCRYPT if password is not None else KDF_RAW
    salt, prefix = os.urandom(16), os.urandom(8)
    header = HEADER.pack(MAGIC, VERSION, kdf, n_log2 if kdf == KDF_SCRYPT else 0,
                         SCRYPT_R if kdf == KDF_SCRYPT else 0, SCRYPT_P if kdf == KDF_SCRYPT else 0,
                         salt, prefix, chunk_size)
    aes = AESGCM(_derive(kdf, password, key, salt, n_log2, SCRYPT_R, SCRYPT_P))
    writer.write(header)

    counter, total = 0, 0
    current = _read_exact(reader, chunk_size)
    while True:
        following = _read_exact(reader, chunk_size) if len(current) == chunk_size else b""
        final = not following
        if counter >= 2 ** 32:
            raise ValueError("File is too large for this chunk size.")
        writer.write(aes.encrypt(_nonce(prefix, counter), current, _aad(header, counter, final)))
        total += len(current)
        if final:
            return {"bytes_in": total, "chunks": counter + 1}
        current, counter = following, counter + 1


def read_header(reader) -> dict:
    """Parse and validate the header. Does not need a password; the values are not yet authenticated."""
    raw = _read_exact(reader, HEADER_SIZE)
    if len(raw) != HEADER_SIZE:
        raise FormatError("Not a valid encrypted file.")
    magic, version, kdf, n_log2, r, p, salt, prefix, chunk_size = HEADER.unpack(raw)
    if magic != MAGIC:
        raise FormatError("Not a valid encrypted file.")
    if version != VERSION:
        raise FormatError(f"Unsupported file version {version}.")
    if not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise FormatError("Not a valid encrypted file.")
    if kdf == KDF_SCRYPT:
        if not (MIN_N_LOG2 <= n_log2 <= MAX_N_LOG2 and 1 <= r <= MAX_R and 1 <= p <= MAX_P):
            raise FormatError("Unsupported or unsafe key-derivation settings.")
    elif kdf != KDF_RAW:
        raise FormatError("Not a valid encrypted file.")
    return {"raw": raw, "version": version, "kdf": kdf, "n_log2": n_log2, "r": r, "p": p,
            "salt": salt, "prefix": prefix, "chunk_size": chunk_size}


def decrypt_stream(reader, writer, *, password=None, key=None) -> dict:
    """Decrypt reader to writer. Raises DecryptionError on any authentication failure."""
    if (password is None) == (key is None):
        raise ValueError("Provide either a password or a key.")
    h = read_header(reader)
    if (h["kdf"] == KDF_SCRYPT) != (password is not None):
        raise FormatError("This file needs a " + ("password." if h["kdf"] == KDF_SCRYPT else "key file."))
    aes = AESGCM(_derive(h["kdf"], password, key, h["salt"], h["n_log2"], h["r"], h["p"]))
    size = h["chunk_size"] + TAG_SIZE

    current = _read_exact(reader, size)
    if not current:
        raise FormatError("File is truncated.")
    counter, total = 0, 0
    while True:
        following = _read_exact(reader, size) if len(current) == size else b""
        final = not following
        try:
            plain = aes.decrypt(_nonce(h["prefix"], counter), current, _aad(h["raw"], counter, final))
        except InvalidTag:
            raise DecryptionError(GENERIC_FAILURE) from None
        writer.write(plain)
        total += len(plain)
        if final:
            return {"bytes_out": total, "chunks": counter + 1}
        current, counter = following, counter + 1


class _Sink:
    def write(self, data):
        return len(data)


def verify_stream(reader, *, password=None, key=None) -> dict:
    """Authenticate a whole file without keeping or writing any plaintext."""
    return decrypt_stream(reader, _Sink(), password=password, key=key)


def encrypt_bytes(data: bytes, password: str, **kwargs) -> bytes:
    import io
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, password=password, **kwargs)
    return out.getvalue()


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    import io
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), out, password=password)
    return out.getvalue()
