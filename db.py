"""SQLite schema and connection helpers."""
import sqlite3

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    mfa_required INTEGER NOT NULL DEFAULT 0,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    totp_secret_enc TEXT,
    failed_logins INTEGER DEFAULT 0,
    locked_until TEXT,
    active INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name_enc TEXT NOT NULL,
    birth_date TEXT NOT NULL,
    gender TEXT NOT NULL,
    national_id_enc TEXT,
    national_id_index TEXT UNIQUE,
    phone_enc TEXT,
    address_enc TEXT,
    postal_code TEXT,
    blood_type_enc TEXT,
    allergies_enc TEXT,
    medications_enc TEXT,
    diagnosis_enc TEXT,
    notes_enc TEXT,
    vitals_enc TEXT,
    research_consent INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS care_team (
    user_id INTEGER NOT NULL REFERENCES users(id),
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    PRIMARY KEY (user_id, patient_id)
);
CREATE TABLE IF NOT EXISTS break_glass (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    patient_id INTEGER NOT NULL REFERENCES patients(id),
    reason_enc TEXT NOT NULL,
    ts TEXT NOT NULL,
    verdict TEXT,
    reviewed_by TEXT,
    reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    success INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"""

# Every field that identifies the patient directly or says something about their health
ENCRYPTED = {f: f + "_enc" for f in ("name", "national_id", "phone", "address", "blood_type", "allergies",
                                     "medications", "diagnosis", "notes", "vitals")}


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_schema(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def schema_is_current(path):
    """False if the file was created by an older version of MedShield."""
    conn = connect(path)
    try:
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(patients)")}
        return {"national_id_index", *ENCRYPTED.values()} <= columns
    finally:
        conn.close()


def decrypt_patient(row, cipher):
    """Turn a patients row into a plain dict with decrypted fields."""
    p = dict(row)
    for field, col in ENCRYPTED.items():
        p[field] = cipher.decrypt(p.pop(col))
    return p
