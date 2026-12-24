"""Streamlit UI: python -m streamlit run dashboard/app.py
Files are processed in memory by the machine running the app. For private files, use the local CLI."""

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st  # noqa: E402

from app.crypto import DecryptionError, FormatError, decrypt_bytes, encrypt_bytes, read_header  # noqa: E402
from app.files import FileError, SUFFIX, check_new_password  # noqa: E402

MAX_BYTES = 200 * 1024 * 1024

st.set_page_config(page_title="AES File Encryptor", layout="centered")
st.title("AES File Encryptor")
st.caption(
    "AES-256-GCM with a scrypt-derived key. Files are processed in memory "
    "by the machine running this application. When hosted, that means the "
    "hosting server, not your personal computer."
)
st.warning(
    "Security notice: Do not upload confidential, sensitive, or personal "
    "files to this public demo. Use the local CLI for private files."
)

encrypt_tab, decrypt_tab = st.tabs(["Encrypt", "Decrypt"])

with encrypt_tab:
    upload = st.file_uploader("File to encrypt", key="enc_file")
    password = st.text_input("Password (12+ characters)", type="password", key="enc_pass")
    repeat = st.text_input("Repeat password", type="password", key="enc_repeat")
    if st.button("Encrypt", key="enc_button"):
        try:
            if upload is None:
                raise FileError("Choose a file first.")
            if upload.size > MAX_BYTES:
                raise FileError("File is over 200 MB. Use the command line tool for large files.")
            check_new_password(password)
            if password != repeat:
                raise FileError("Passwords do not match.")
            with st.spinner("Encrypting..."):
                st.session_state["enc_result"] = (upload.name + SUFFIX, encrypt_bytes(upload.getvalue(), password))
        except (FileError, ValueError) as error:
            st.session_state.pop("enc_result", None)
            st.error(str(error))
    if "enc_result" in st.session_state:
        name, blob = st.session_state["enc_result"]
        st.success(f"Encrypted: {len(blob):,} bytes. The file name and approximate size are not hidden.")
        st.download_button("Download encrypted file", blob, file_name=name, key="enc_download")

with decrypt_tab:
    blob_upload = st.file_uploader("Encrypted file (.aefe)", key="dec_file")
    dec_password = st.text_input("Password", type="password", key="dec_pass")
    if st.button("Decrypt", key="dec_button"):
        try:
            if blob_upload is None:
                raise FileError("Choose a file first.")
            if blob_upload.size > MAX_BYTES:
                raise FileError("File is over 200 MB. Use the command line tool for large files.")
            read_header(io.BytesIO(blob_upload.getvalue()[:64]))
            with st.spinner("Decrypting..."):
                plain = decrypt_bytes(blob_upload.getvalue(), dec_password)
            name = blob_upload.name[:-len(SUFFIX)] if blob_upload.name.endswith(SUFFIX) else blob_upload.name + ".dec"
            st.session_state["dec_result"] = (name, plain)
        except (DecryptionError, FormatError, FileError, ValueError) as error:
            st.session_state.pop("dec_result", None)
            st.error(str(error))
    if "dec_result" in st.session_state:
        name, plain = st.session_state["dec_result"]
        st.success(f"Decrypted and verified: {len(plain):,} bytes.")
        st.download_button("Download decrypted file", plain, file_name=name, key="dec_download")
