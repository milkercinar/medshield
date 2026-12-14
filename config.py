"""Application configuration for MedShield."""
import os
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


class Config:
    # Signs the session cookie. If it is not set, a random key is created next to the data key.
    SECRET_KEY = os.environ.get("MEDSHIELD_SECRET")
    DATABASE = os.environ.get("MEDSHIELD_DB", os.path.join(INSTANCE_DIR, "medshield.db"))
    # Key used to encrypt sensitive columns (kept outside the database on purpose)
    DATA_KEY_FILE = os.environ.get("MEDSHIELD_KEY_FILE", os.path.join(INSTANCE_DIR, "data.key"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)   # automatic logoff
    SESSION_MAX_AGE = timedelta(hours=12)                # log in again at least once per shift
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_FAILED_LOGINS = 5                                # wrong passwords and wrong MFA codes together
    LOCKOUT_MINUTES = 15
    K_ANONYMITY = 3
    K_CHOICES = (2, 3, 5)                                # k=1 would switch the protection off
