"""Create a fresh demo database with SYNTHETIC patients and demo users.

All patient data here is invented. National ID numbers start with 999 so they
can never be confused with real Turkish ID numbers.

    python seed.py            demo users and 150 synthetic patients
    python seed.py --empty    no patients, only an admin account (start from zero)
    python seed.py --reset    also works if a database exists; the old file is renamed, not deleted
"""
import argparse
import os
import random
import sys
from datetime import datetime

from config import Config
from db import connect, init_schema
from security.audit import AuditLog
from security.crypto import FieldCipher, hash_password
from security.rbac import MFA_ROLES

DEMO_PASSWORD = "Demo#2026"

USERS = [
    # username, full name, role, TOTP secret (None = no MFA)
    ("dr.yilmaz", "Dr. Elif Yılmaz", "doctor", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
    ("dr.kaya", "Dr. Murat Kaya", "doctor", "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK"),
    ("nurse.demir", "Ayşe Demir", "nurse", None),
    ("recep.sahin", "Can Şahin", "receptionist", None),
    ("res.arslan", "Zeynep Arslan", "researcher", None),
    ("admin", "System Administrator", "admin", "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU"),
]

FIRST_F = ["Ayşe", "Fatma", "Zeynep", "Elif", "Merve", "Selin", "Deniz", "Ebru", "Gül", "Hande", "İrem", "Sevgi"]
FIRST_M = ["Mehmet", "Ahmet", "Mustafa", "Emre", "Burak", "Kerem", "Onur", "Serkan", "Hakan", "Oğuz", "Tolga", "Yusuf"]
LAST = ["Yıldız", "Aydın", "Öztürk", "Çelik", "Arslan", "Doğan", "Kılıç", "Aslan", "Çetin", "Kara", "Koç", "Kurt", "Özdemir", "Polat"]
CITIES = [("İstanbul", "34"), ("Ankara", "06"), ("İzmir", "35")]
DIAGNOSES = ["Type 2 diabetes mellitus", "Essential hypertension", "Asthma", "Hypothyroidism",
             "Iron deficiency anaemia", "Migraine", "Chronic kidney disease, stage 2", "Hyperlipidaemia"]
MEDS = {"Type 2 diabetes mellitus": "Metformin 1000 mg", "Essential hypertension": "Amlodipine 5 mg",
        "Asthma": "Salbutamol inhaler", "Hypothyroidism": "Levothyroxine 50 mcg",
        "Iron deficiency anaemia": "Ferrous sulfate 80 mg", "Migraine": "Sumatriptan 50 mg",
        "Chronic kidney disease, stage 2": "Ramipril 5 mg", "Hyperlipidaemia": "Atorvastatin 20 mg"}
ALLERGIES = ["None known", "None known", "None known", "Penicillin", "Pollen", "Latex", "Aspirin"]
BLOOD = ["A Rh+", "A Rh+", "0 Rh+", "0 Rh+", "B Rh+", "AB Rh+", "A Rh-", "0 Rh-"]


def build(db_path=None, key_file=None, n_patients=150, seed=42, empty=False):
    db_path = db_path or Config.DATABASE
    key_file = key_file or Config.DATA_KEY_FILE
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    if os.path.exists(db_path):
        raise FileExistsError(db_path)
    rnd = random.Random(seed)
    cipher = FieldCipher(key_file)
    conn = connect(db_path)
    init_schema(conn)

    audit_log = AuditLog.for_database(db_path, cipher)

    if empty:   # the admin chooses a new password and sets up MFA at the first login
        conn.execute("INSERT INTO users (username, full_name, role, password_hash, must_change_password, mfa_required) "
                     "VALUES ('admin', 'System Administrator', 'admin', ?, 1, 1)", (hash_password(DEMO_PASSWORD),))
        conn.commit()
        audit_log.log(conn, "system", "DB_INIT", "", "empty database created")
        conn.close()
        return db_path

    for username, full, role, secret in USERS:
        conn.execute("INSERT INTO users (username, full_name, role, password_hash, mfa_required, mfa_enabled, "
                     "totp_secret_enc) VALUES (?,?,?,?,?,?,?)",
                     (username, full, role, hash_password(DEMO_PASSWORD), int(role in MFA_ROLES), int(secret is not None),
                      cipher.encrypt(secret)))

    for i in range(n_patients):
        gender = rnd.choice(["F", "M"])
        first = rnd.choice(FIRST_F if gender == "F" else FIRST_M)
        name = f"{first} {rnd.choice(LAST)}"
        birth = f"{rnd.choice([1948, 1955, 1962, 1968, 1974, 1979, 1985, 1991, 1996, 2001])}-{rnd.randint(1, 12):02d}-{rnd.randint(1, 28):02d}"
        city, prefix = rnd.choice(CITIES)
        postal = prefix + f"{rnd.randint(0, 999):03d}"
        diag = rnd.choice(DIAGNOSES)
        national_id = "999" + "".join(str(rnd.randint(0, 9)) for _ in range(8))
        conn.execute(
            """INSERT INTO patients (name_enc, birth_date, gender, national_id_enc, national_id_index, phone_enc, address_enc, postal_code,
               blood_type_enc, allergies_enc, medications_enc, diagnosis_enc, notes_enc, vitals_enc, research_consent)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (cipher.encrypt(name), birth, gender,
             cipher.encrypt(national_id), cipher.blind_index(national_id),
             cipher.encrypt(f"+90 5{rnd.randint(30, 59)} {rnd.randint(100, 999)} {rnd.randint(10, 99)} {rnd.randint(10, 99)}"),
             cipher.encrypt(f"Example Street No:{rnd.randint(1, 120)}, {city}"),
             postal, cipher.encrypt(rnd.choice(BLOOD)), cipher.encrypt(rnd.choice(ALLERGIES)), cipher.encrypt(MEDS[diag]),
             cipher.encrypt(diag),
             cipher.encrypt("Follow-up in 3 months. Patient informed about lifestyle changes."),
             cipher.encrypt(f"BP {rnd.randint(110, 150)}/{rnd.randint(70, 95)}, HR {rnd.randint(62, 96)}"),
             1 if rnd.random() < 0.8 else 0))

    # care teams: dr.yilmaz + nurse.demir -> patients 1-20, dr.kaya -> 21-40
    ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
    for pid in range(1, min(n_patients, 20) + 1):
        conn.execute("INSERT INTO care_team VALUES (?,?)", (ids["dr.yilmaz"], pid))
        conn.execute("INSERT INTO care_team VALUES (?,?)", (ids["nurse.demir"], pid))
    for pid in range(21, min(n_patients, 40) + 1):
        conn.execute("INSERT INTO care_team VALUES (?,?)", (ids["dr.kaya"], pid))
    conn.commit()
    audit_log.log(conn, "system", "DB_INIT", "", f"{n_patients} synthetic patients created")
    conn.close()
    return db_path


def set_aside(db_path):
    """Rename an existing database (and its anchor file) so that nothing is lost."""
    suffix = datetime.now().strftime(".old-%Y%m%d-%H%M%S")
    for path in (db_path, os.path.splitext(db_path)[0] + ".anchor"):
        if os.path.exists(path):
            os.rename(path, path + suffix)
            print(f"Old file kept as {path + suffix}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create the MedShield database")
    parser.add_argument("--empty", action="store_true", help="no demo data, only an admin account")
    parser.add_argument("--reset", action="store_true", help="replace an existing database (the old file is renamed)")
    args = parser.parse_args()
    if os.path.exists(Config.DATABASE):
        if not args.reset:
            sys.exit("A database already exists. Use --reset to start again (registered users and patients "
                     "will not be in the new database).")
        try:
            set_aside(Config.DATABASE)
        except PermissionError:
            sys.exit("The database is in use. Stop app.py first (Ctrl+C).")
    path = build(empty=args.empty)
    print(f"Database created at {path}")
    if args.empty:
        print(f"Log in as 'admin' with the one-time password {DEMO_PASSWORD}")
    else:
        print(f"Demo password for every user: {DEMO_PASSWORD}")
        print("Users with MFA: dr.yilmaz, dr.kaya, admin  (run: python totp.py <username> to see the current code)")
