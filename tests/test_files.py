import os
import stat
from pathlib import Path

import pytest

from app.crypto import DecryptionError, FormatError
from app.files import (FileError, decrypt_file, encrypt_file, file_info, generate_key_file, key_file_is_private,
                       read_key_file, verify_file)
from tests.conftest import FAST, PW

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data"


def make(folder, data=b"hello world", name="note.txt"):
    path = folder / name
    path.write_bytes(data)
    return path


def test_roundtrip_default_names_and_permissions(folder):
    src = make(folder, os.urandom(10_000))
    enc = encrypt_file(src, password=PW, **FAST)
    assert Path(enc["output"]).name == "note.txt.aefe"
    assert stat.S_IMODE(os.stat(enc["output"]).st_mode) == 0o600
    src.unlink()
    dec = decrypt_file(enc["output"], password=PW)
    assert Path(dec["output"]).name == "note.txt" and stat.S_IMODE(os.stat(dec["output"]).st_mode) == 0o600
    assert Path(dec["output"]).stat().st_size == 10_000


def test_large_multichunk_file(folder):
    data = os.urandom(3 * 1024 * 1024 + 5)
    src = make(folder, data)
    enc = encrypt_file(src, folder / "big.aefe", password=PW, n_log2=14)
    assert enc["chunks"] == 4
    out = decrypt_file(folder / "big.aefe", folder / "big.out", password=PW)
    assert (folder / "big.out").read_bytes() == data and out["chunks"] == 4


def test_output_rules(folder):
    src = make(folder)
    encrypt_file(src, password=PW, **FAST)
    with pytest.raises(FileError):
        encrypt_file(src, password=PW, **FAST)  # exists
    encrypt_file(src, password=PW, force=True, **FAST)
    with pytest.raises(FileError):
        encrypt_file(src, src, password=PW, force=True, **FAST)  # same file
    with pytest.raises(FileError):
        encrypt_file(src, folder / "missing-dir" / "x.aefe", password=PW, **FAST)
    (folder / "adir").mkdir()
    with pytest.raises(FileError):
        encrypt_file(src, folder / "adir", password=PW, force=True, **FAST)
    assert src.read_bytes() == b"hello world"



def test_output_created_during_encryption_is_never_overwritten(folder, monkeypatch):
    import app.files as file_ops

    src = make(folder)
    target = folder / "collision.aefe"
    real_encrypt_stream = file_ops.encrypt_stream

    def create_collision(reader, writer, **kwargs):
        target.write_bytes(b"existing important data")
        return real_encrypt_stream(reader, writer, **kwargs)

    monkeypatch.setattr(file_ops, "encrypt_stream", create_collision)

    with pytest.raises(FileError, match="already exists"):
        encrypt_file(src, target, password=PW, **FAST)

    assert target.read_bytes() == b"existing important data"
    assert not list(folder.glob(".aefe-*.tmp"))


def test_input_rules_and_weak_passwords(folder):
    for bad in (folder / "nope.txt", folder, str(folder / "x" / "..")):
        with pytest.raises(FileError):
            encrypt_file(bad, password=PW, **FAST)
    src = make(folder)
    for weak in ("short", "aaaaaaaaaaaaaaaa", ""):
        with pytest.raises(FileError):
            encrypt_file(src, password=weak, **FAST)
    assert not (folder / "note.txt.aefe").exists()


def test_failed_decrypt_leaves_nothing_behind(folder):
    enc = encrypt_file(make(folder), password=PW, **FAST)["output"]
    before = set(os.listdir(folder))
    with pytest.raises(DecryptionError):
        decrypt_file(enc, folder / "out.txt", password="wrong-password-123")
    assert set(os.listdir(folder)) == before
    blob = bytearray(Path(enc).read_bytes())
    blob[-1] ^= 1
    Path(enc).write_bytes(bytes(blob))
    with pytest.raises(DecryptionError):
        decrypt_file(enc, folder / "out.txt", password=PW)
    assert set(os.listdir(folder)) == before


def test_force_replaces_only_after_success(folder):
    enc = encrypt_file(make(folder), password=PW, **FAST)["output"]
    target = make(folder, b"precious", "target.txt")
    with pytest.raises(DecryptionError):
        decrypt_file(enc, target, password="wrong-password-123", force=True)
    assert target.read_bytes() == b"precious"
    decrypt_file(enc, target, password=PW, force=True)
    assert target.read_bytes() == b"hello world"


def test_decrypt_name_without_suffix_and_non_encrypted_input(folder):
    plain = make(folder, b"not encrypted at all, just text" * 5)
    with pytest.raises(FormatError):
        decrypt_file(plain, password=PW)
    enc = Path(encrypt_file(make(folder, name="a.bin"), password=PW, **FAST)["output"])
    renamed = enc.rename(folder / "backup")
    assert Path(decrypt_file(renamed, password=PW)["output"]).name == "backup.dec"


def test_verify_writes_nothing_and_info_needs_no_password(folder):
    enc = encrypt_file(make(folder, b"x" * 9000), password=PW, **FAST)["output"]
    before = set(os.listdir(folder))
    assert verify_file(enc, password=PW)["bytes_out"] == 9000
    assert set(os.listdir(folder)) == before
    with pytest.raises(DecryptionError):
        verify_file(enc, password="wrong-password-123")
    info = file_info(enc)
    assert info["cipher"] == "AES-256-GCM" and info["approx_plaintext_bytes"] == 9000 and info["scrypt_n"] == 2 ** 14
    with pytest.raises(FormatError):
        file_info(make(folder, b"plain text file that is long enough to be read", "p.txt"))


def test_key_files(folder):
    key_path = folder / "k.key"
    generate_key_file(key_path)
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600 and key_file_is_private(key_path)
    with pytest.raises(FileError):
        generate_key_file(key_path)
    key = read_key_file(key_path)
    assert len(key) == 32
    generate_key_file(key_path, force=True)
    assert read_key_file(key_path) != key
    enc = encrypt_file(make(folder), key=read_key_file(key_path), chunk_size=4096)["output"]
    assert decrypt_file(enc, folder / "o.txt", key=read_key_file(key_path))["bytes_out"] == 11
    (folder / "bad.key").write_bytes(b"short")
    with pytest.raises(FileError):
        read_key_file(folder / "bad.key")
    with pytest.raises(FileError):
        read_key_file(folder / "missing.key")
    os.chmod(key_path, 0o644)
    assert not key_file_is_private(key_path)



def test_force_key_generation_replaces_symlink_without_touching_target(folder):
    original = folder / "original.txt"
    original.write_bytes(b"important original data")

    key_path = folder / "linked.key"
    key_path.symlink_to(original)

    generate_key_file(key_path, force=True)

    assert not key_path.is_symlink()
    assert original.read_bytes() == b"important original data"
    assert len(read_key_file(key_path)) == 32
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_bundled_sample_decrypts_with_demo_password(folder):
    out = folder / "hello.txt"
    decrypt_file(SAMPLE / "hello.txt.aefe", out, password="demo-Password-2026!")
    assert out.read_bytes() == (SAMPLE / "hello.txt").read_bytes()
