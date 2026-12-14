"""Demo helper: prints the current 6-digit MFA code of a demo user
(replaces an authenticator app such as Google Authenticator during the demo).

    python totp.py dr.yilmaz
"""
import sys

import pyotp

from config import Config
from db import connect
from security.crypto import FieldCipher

if len(sys.argv) != 2:
    sys.exit("usage: python totp.py <username>")
row = connect(Config.DATABASE).execute("SELECT totp_secret_enc FROM users WHERE username=?", (sys.argv[1],)).fetchone()
if not row or not row["totp_secret_enc"]:
    sys.exit("this user has no MFA secret")
print(pyotp.TOTP(FieldCipher(Config.DATA_KEY_FILE).decrypt(row["totp_secret_enc"])).now())
