import pytest

from app.crypto import MIN_CHUNK

FAST = {"chunk_size": MIN_CHUNK, "n_log2": 14}  # small chunks and low scrypt cost keep tests quick
PW = "correct-horse-battery-staple"


@pytest.fixture
def folder(tmp_path):
    return tmp_path
