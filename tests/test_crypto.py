import io
import struct

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from app.crypto import (HEADER, HEADER_SIZE, MIN_CHUNK, TAG_SIZE, DecryptionError, FormatError, decrypt_bytes,
                        decrypt_stream, encrypt_bytes, encrypt_stream, read_header, verify_stream)
from tests.conftest import FAST, PW

CHUNK = MIN_CHUNK


def enc(data, password=PW, **kw):
    return encrypt_bytes(data, password, **{**FAST, **kw})


def dec_error(blob, password=PW):
    with pytest.raises((FormatError, DecryptionError)):
        decrypt_bytes(blob, password)


@pytest.mark.parametrize("size", [0, 1, 15, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK, 3 * CHUNK + 17])
def test_roundtrip_boundaries_and_size(size):
    data = bytes(i % 251 for i in range(size))
    blob = enc(data)
    chunks = max(1, -(-size // CHUNK))
    assert len(blob) == HEADER_SIZE + size + chunks * TAG_SIZE
    assert decrypt_bytes(blob, PW) == data


def test_each_encryption_is_unique_and_hides_plaintext():
    data = b"A" * 5000
    first, second = enc(data), enc(data)
    assert first != second and data[:100] not in first


def test_independent_decryption_proves_the_documented_format():
    data = b"format check " * 500
    blob = enc(data)
    magic, version, kdf, n_log2, r, p, salt, prefix, chunk = HEADER.unpack(blob[:HEADER_SIZE])
    key = Scrypt(salt=salt, length=32, n=2 ** n_log2, r=r, p=p).derive(PW.encode())
    plain, body, i = b"", blob[HEADER_SIZE:], 0
    while body:
        piece, body = body[:chunk + TAG_SIZE], body[chunk + TAG_SIZE:]
        aad = blob[:HEADER_SIZE] + struct.pack(">IB", i, int(not body))
        plain += AESGCM(key).decrypt(prefix + i.to_bytes(4, "big"), piece, aad)
        i += 1
    assert (magic, version, kdf) == (b"AEFE", 1, 1) and plain == data


def test_wrong_password_and_empty_password():
    blob = enc(b"secret")
    for wrong in ("wrong-password-123", PW + " ", PW.upper()):
        with pytest.raises(DecryptionError) as caught:
            decrypt_bytes(blob, wrong)
        assert "wrong password" in str(caught.value)
    for bad in ("", None, 5):
        with pytest.raises(ValueError):
            encrypt_bytes(b"x", bad)
    with pytest.raises(ValueError):
        encrypt_bytes(b"x", "p" * 2000)


def test_unicode_passwords_normalised():
    composed, decomposed = "caf\u00e9-password-1", "cafe\u0301-password-1"
    assert decrypt_bytes(enc(b"hi", composed), decomposed) == b"hi"


def test_raw_key_mode_and_mode_mismatch():
    key, out = bytes(range(32)), io.BytesIO()
    encrypt_stream(io.BytesIO(b"data"), out, key=key, chunk_size=CHUNK)
    blob = out.getvalue()
    result = io.BytesIO()
    decrypt_stream(io.BytesIO(blob), result, key=key)
    assert result.getvalue() == b"data"
    with pytest.raises(DecryptionError):
        decrypt_stream(io.BytesIO(blob), io.BytesIO(), key=bytes(32))
    with pytest.raises(FormatError):
        decrypt_stream(io.BytesIO(blob), io.BytesIO(), password=PW)
    with pytest.raises(FormatError):
        decrypt_stream(io.BytesIO(enc(b"x")), io.BytesIO(), key=key)
    for bad_key in (b"short", b"x" * 33):
        with pytest.raises(ValueError):
            encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), key=bad_key)
    with pytest.raises(ValueError):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), key=key, password=PW)
    with pytest.raises(ValueError):
        encrypt_stream(io.BytesIO(b"x"), io.BytesIO())


def test_every_single_byte_flip_is_detected():
    blob = enc(b"x" * (CHUNK + 100))  # two chunks
    for position in list(range(HEADER_SIZE)) + list(range(HEADER_SIZE, len(blob), 97)) + [len(blob) - 1]:
        tampered = bytearray(blob)
        tampered[position] ^= 0x01
        dec_error(bytes(tampered))


def test_truncation_extension_and_reordering_detected():
    data = bytes(range(256)) * 60  # 15,360 bytes -> 4 chunks of 4096
    blob = enc(data)
    body, size = blob[HEADER_SIZE:], CHUNK + TAG_SIZE
    chunks = [body[i:i + size] for i in range(0, len(body), size)]
    assert len(chunks) == 4
    head = blob[:HEADER_SIZE]
    dec_error(blob[:-1])
    dec_error(head + b"".join(chunks[:-1]))                       # last chunk removed
    dec_error(head + b"".join(chunks[:2]))                        # tail cut at a chunk boundary
    dec_error(blob + b"\x00")
    dec_error(blob + chunks[0])                                   # extra chunk appended
    dec_error(head + chunks[1] + chunks[0] + chunks[2] + chunks[3])
    dec_error(head + chunks[0] + chunks[0] + chunks[2] + chunks[3])
    dec_error(head)                                               # header only
    dec_error(b"")


def test_bad_headers_rejected_quickly():
    blob = enc(b"x")
    good = list(HEADER.unpack(blob[:HEADER_SIZE]))

    def with_header(**changes):
        fields = dict(zip(["magic", "version", "kdf", "n", "r", "p", "salt", "prefix", "chunk"], good))
        fields.update(changes)
        return HEADER.pack(*fields.values()) + blob[HEADER_SIZE:]

    for bad in (with_header(magic=b"NOPE"), with_header(version=2), with_header(kdf=9), with_header(n=25),
                with_header(n=3), with_header(r=200), with_header(p=0), with_header(chunk=10),
                with_header(chunk=2 ** 31)):
        with pytest.raises(FormatError):
            decrypt_bytes(bad, PW)
    with pytest.raises(FormatError):
        read_header(io.BytesIO(b"short"))


def test_small_reads_and_verify_stream_do_not_need_whole_file():
    class Trickle:
        def __init__(self, data):
            self.stream = io.BytesIO(data)

        def read(self, size=-1):
            return self.stream.read(min(size, 7) if size > 0 else 7)

    data = b"trickle " * 3000
    out = io.BytesIO()
    encrypt_stream(Trickle(data), out, password=PW, **FAST)
    assert decrypt_bytes(out.getvalue(), PW) == data
    assert verify_stream(Trickle(out.getvalue()), password=PW)["bytes_out"] == len(data)
    with pytest.raises(DecryptionError):
        verify_stream(io.BytesIO(out.getvalue()), password="wrong-password-123")


def test_invalid_parameters():
    for kwargs in ({"chunk_size": 10}, {"chunk_size": 2 ** 30}, {"n_log2": 10}, {"n_log2": 30}):
        with pytest.raises(ValueError):
            encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), password=PW, **{**FAST, **kwargs})
