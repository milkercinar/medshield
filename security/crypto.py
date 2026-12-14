"""Field-level encryption and password hashing.

Direct identifiers and all clinical columns (see ENCRYPTED in db.py) are encrypted with Fernet (AES-128 in CBC mode + HMAC-SHA256) before they are
written to SQLite, so a copy of the database file alone does not reveal them.
Passwords are never stored; only bcrypt hashes are kept.
"""
import hashlib
import hmac
import os

import bcrypt
from cryptography.fernet import Fernet, InvalidToken


MIN_PASSWORD_LENGTH = 10


def load_or_create_key(key_file):
    """Read a key file; create it with a random key on first use."""
    if not os.path.exists(key_file):
        os.makedirs(os.path.dirname(key_file), exist_ok=True)
        with open(key_file, "wb") as f:
            f.write(Fernet.generate_key())
        os.chmod(key_file, 0o600)
    with open(key_file, "rb") as f:
        return f.read().strip()


class FieldCipher:
    def __init__(self, key_file):
        self.key = load_or_create_key(key_file)
        self._fernet = Fernet(self.key)

    def encrypt(self, value):
        if value is None or value == "":
            return value
        return self._fernet.encrypt(str(value).encode()).decode()

    def decrypt(self, token):
        if token is None or token == "":
            return token
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken:
            return "[decryption failed]"

    def derive_key(self, purpose):
        """Separate key for another purpose, so that one key is not used for everything."""
        return hmac.new(self.key, f"derive:{purpose}".encode(), hashlib.sha256).digest()

    def blind_index(self, value):
        """Keyed hash that finds equal values without decrypting them (e.g. a duplicate national ID)."""
        return hmac.new(self.derive_key("blind-index"), value.encode(), hashlib.sha256).hexdigest()

    def pseudonym(self, patient_id):
        """Stable pseudonym for research exports (keyed HMAC, not reversible without the key)."""
        digest = hmac.new(self.key, f"patient:{patient_id}".encode(), hashlib.sha256).hexdigest()
        return "P-" + digest[:8].upper()


def password_problem(password):
    """Return an error message if the password is too weak, otherwise None."""
    if len(password) < MIN_PASSWORD_LENGTH or password.isalpha() or password.isdigit():
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters and contain letters and numbers/symbols."
    if len(password.encode()) > 72:   # bcrypt limit
        return "Password is too long."
    return None


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_password(password, hashed):
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:
        return False
