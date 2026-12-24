"""Create sample_data/hello.txt and its encrypted copy (demo password only; never reuse it)."""

import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))

from app.files import encrypt_file  # noqa: E402

DEMO_PASSWORD = "demo-Password-2026!"
sample = root / "sample_data" / "hello.txt"
sample.write_text("Hello from AES File Encryptor.\nThis is a synthetic sample file.\n")
encrypt_file(sample, root / "sample_data" / "hello.txt.aefe", password=DEMO_PASSWORD, force=True)
print("created", sample.name, "and hello.txt.aefe")
