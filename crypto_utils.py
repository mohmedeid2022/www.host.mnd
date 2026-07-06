# ============================================
# crypto_utils.py
# Handles encryption for MND HOSTING:
#   - users.json (server/account data) at rest
# ============================================

import os
from cryptography.fernet import Fernet

KEY_FILE = 'secret.key'          # master key, generated once, never leaves this machine


def get_or_create_master_key() -> bytes:
    """Load the master encryption key, generating it on first run.
    This file must stay on the server only — never commit it, never send it anywhere."""
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, 'rb') as f:
            return f.read().strip()

    key = Fernet.generate_key()
    with open(KEY_FILE, 'wb') as f:
        f.write(key)
    try:
        os.chmod(KEY_FILE, 0o600)
    except Exception:
        pass
    return key


MASTER_KEY = get_or_create_master_key()
_FERNET = Fernet(MASTER_KEY)


# ---------- Generic data-at-rest encryption (used for users.json) ----------

def encrypt_bytes(raw: bytes) -> bytes:
    return _FERNET.encrypt(raw)


def decrypt_bytes(token: bytes) -> bytes:
    return _FERNET.decrypt(token)
