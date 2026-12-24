import os

import pytest

from app import cli
from app.cli import main
from tests.conftest import PW


def run(capsys, *argv):
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_encrypt_decrypt_verify_with_env_password(folder, capsys, monkeypatch):
    monkeypatch.setenv("AEFE_PW", PW)
    src = folder / "doc.txt"
    src.write_bytes(b"cli data" * 100)
    code, out, err = run(capsys, "encrypt", str(src), "--password-env", "AEFE_PW")
    assert code == 0 and "doc.txt.aefe" in out and PW not in out + err
    assert run(capsys, "verify", str(folder / "doc.txt.aefe"), "--password-env", "AEFE_PW")[0] == 0
    src.unlink()
    assert run(capsys, "decrypt", str(folder / "doc.txt.aefe"), "--password-env", "AEFE_PW")[0] == 0
    assert src.read_bytes() == b"cli data" * 100


def test_wrong_password_is_a_clean_generic_error(folder, capsys, monkeypatch):
    monkeypatch.setenv("AEFE_PW", PW)
    src = folder / "doc.txt"
    src.write_bytes(b"x")
    run(capsys, "encrypt", str(src), "--password-env", "AEFE_PW")
    monkeypatch.setenv("AEFE_PW", "wrong-password-123")
    code, out, err = run(capsys, "decrypt", str(folder / "doc.txt.aefe"), "-o", str(folder / "o"), "--password-env", "AEFE_PW")
    assert code == 1 and "wrong password or key" in err and "Traceback" not in err and not (folder / "o").exists()


def test_prompted_passwords_and_confirmation(folder, capsys, monkeypatch):
    src = folder / "doc.txt"
    src.write_bytes(b"x")
    answers = iter([PW, PW + "x"])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    code, _, err = run(capsys, "encrypt", str(src))
    assert code == 1 and "do not match" in err
    answers = iter([PW, PW])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    assert run(capsys, "encrypt", str(src))[0] == 0
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "short")
    assert run(capsys, "encrypt", str(src), "--force")[0] == 1


def test_key_file_flow_and_warnings(folder, capsys):
    key = str(folder / "k.key")
    assert run(capsys, "generate-key", key)[0] == 0 and run(capsys, "generate-key", key)[0] == 1
    src = folder / "doc.txt"
    src.write_bytes(b"key mode")
    assert run(capsys, "encrypt", str(src), "--key-file", key)[0] == 0
    os.chmod(key, 0o644)
    code, _, err = run(capsys, "decrypt", str(folder / "doc.txt.aefe"), "-o", str(folder / "o"), "--key-file", key)
    assert code == 0 and "readable by other users" in err


def test_info_errors_and_env_problems(folder, capsys, monkeypatch):
    src = folder / "doc.txt"
    src.write_bytes(b"plain text, not encrypted, but long enough for a header read")
    assert run(capsys, "info", str(src))[0] == 1
    assert run(capsys, "info", str(folder / "missing"))[0] == 1
    monkeypatch.delenv("NOPE_PW", raising=False)
    code, _, err = run(capsys, "encrypt", str(src), "--password-env", "NOPE_PW")
    assert code == 1 and "NOPE_PW" in err
    with pytest.raises(SystemExit):
        main(["encrypt", str(src), "--password", "x"])  # passwords are never accepted as arguments
    with pytest.raises(SystemExit):
        main([])
