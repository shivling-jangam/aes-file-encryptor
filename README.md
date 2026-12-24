# AES File Encryptor

[![AES File Encryptor CI](https://github.com/shivling-jangam/aes-file-encryptor/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/aes-file-encryptor/actions/workflows/ci.yml)

A security-engineering portfolio project that encrypts and decrypts files with **AES-256-GCM**, using a
password-derived key (scrypt) or a random key file. It streams files in 1 MiB chunks, so large files do not need
much memory. It has a command line tool and a small Streamlit UI. It merges the "File Encryption & Decryption Tool"
and "AES File Encryptor" ideas into one project. It is a learning project, not an audited tool: for real secrets use
a reviewed tool such as [age](https://age-encryption.org) or GPG.

There is deliberately no web API: sending passwords and plaintext files to a server would weaken the design.
Everything runs locally and offline.

## How it works
```text
password --scrypt(N=2^17, r=8, p=1, random 16-byte salt)--> 256-bit key      key file --HKDF-SHA256(salt)--> key
file --> 1 MiB chunks --> AES-GCM per chunk (nonce = random 8-byte prefix + 4-byte counter)
file format: 37-byte header | ciphertext+tag chunks
```
Every chunk is authenticated with the whole header, its position, and a "final chunk" flag as associated data.
So changed settings, flipped bits, reordered or duplicated chunks, truncation and appended data all make decryption
fail, and no plaintext is released for a file that fails the final check (output is written to a temporary file and
only renamed into place after success).

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Use
```bash
python -m app.cli encrypt report.pdf                 # asks for a password twice; writes report.pdf.aefe
python -m app.cli decrypt report.pdf.aefe            # restores report.pdf
python -m app.cli verify report.pdf.aefe             # checks integrity and password; writes nothing
python -m app.cli info report.pdf.aefe               # header summary, no password needed

python -m app.cli generate-key my.key                # random 32-byte key, mode 600
python -m app.cli encrypt report.pdf --key-file my.key
export PW='your long passphrase'; python -m app.cli decrypt report.pdf.aefe --password-env PW

python -m streamlit run dashboard/app.py             # files (up to 200 MB per file), processed locally
```
Passwords are never accepted as command-line arguments, because they would end up in shell history and process lists.
Existing files are never overwritten without `--force`. Outputs are created with owner-only permissions (600).

Try the bundled sample: `python -m app.cli decrypt sample_data/hello.txt.aefe -o /tmp/hello.txt`
with the demo password `demo-Password-2026!` (a public demo password; never reuse it).

## Security notes
- Wrong password, wrong key, corruption and tampering give the same generic error, by design.
- The header (settings, salt) is not secret. The file's existence, approximate size and chunk count are visible; the file name is not stored.
- The decrypt side rejects unsafe header values (for example huge scrypt costs) before spending any memory.
- Passwords are Unicode-normalised (NFKC), so one password works across macOS, Windows and Linux.
- Encrypt requires a 12+ character password. Strength still depends on you: use a long random passphrase.

## Limitations
- Custom file format: only this tool can read it. Not interoperable with OpenSSL, GPG or age.
- No secure deletion of the original file (SSDs and journaling file systems make this unreliable). Delete originals yourself.
- Keys and plaintext live in Python memory, which cannot be reliably wiped, and may reach swap.
- Lost password or key file means unrecoverable data. There is no recovery mechanism or key rotation.
- No public-key mode, no folder encryption (archive first with `tar`), no compression.
- Not independently audited. Automated CI runs on Linux with Python 3.12. Local tests and CLI smoke tests have also been run on macOS.

## Future improvements
Folder support via tar, public-key encryption (X25519), a passphrase generator, progress bars, and a reviewed interoperable format.

## Dashboard Screenshots

The Streamlit dashboard provides separate Encrypt and Decrypt workflows.

![AES File Encryptor dashboard](docs/images/dashboard-overview.png)

The dashboard accepts files up to **200 MB per file**.

## Testing and Verification

- **37 automated tests passed** using `pytest`.
- GitHub Actions CI runs the test suite on Linux with Python 3.12.
- CLI smoke tests verified key generation, encryption, authenticated verification, and decryption.
- A byte-for-byte comparison confirmed that the decrypted test file matched the original.
- Generated key files use owner-only permissions (`600`).

## Live Demo

Try the hosted AES File Encryptor dashboard:

[Open Live Demo](https://aes-file-encryptor-eoamfqovrxpcowjvefw6ib.streamlit.app)

The hosted dashboard processes files on the hosting server. Do not upload confidential, sensitive, or personal files. Use the local CLI for private files.

To run the dashboard locally:

    python -m streamlit run dashboard/app.py

    ## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst | Cybersecurity Enthusiast

- **GitHub:** [shivling-jangam](https://github.com/shivling-jangam)
- **LinkedIn:** [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)

This project was developed as part of my cybersecurity learning journey, focusing on secure file encryption, authenticated encryption, and practical security engineering.
