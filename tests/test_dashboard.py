from pathlib import Path

from streamlit.testing.v1 import AppTest

from app.crypto import decrypt_bytes, encrypt_bytes

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_ui_renders_and_requires_a_file():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception
    at.button(key="enc_button").click().run()
    assert at.error[0].value == "Choose a file first."
    at.button(key="dec_button").click().run()
    assert not at.exception and any("Choose a file first." in e.value for e in at.error)


def test_bytes_helpers_used_by_the_ui():
    blob = encrypt_bytes(b"ui data", "a-long-enough-password", n_log2=14)
    assert decrypt_bytes(blob, "a-long-enough-password") == b"ui data"
