# MedShield – Healthcare Data Privacy Framework

Term project for **Introduction to Medical Informatics**, MEF University
Group: Baran Azabağaoğlu, Mustafa İlker Çınar

MedShield is a small web-based patient record system that shows how patient data can be kept
secure while still being available to the people who need it. It puts the rules from HIPAA,
the GDPR and the Turkish KVKK / Regulation on Personal Health Data into working code.

**All patient data in this project is synthetic.** National ID numbers start with `999`.

## Features

| Area | What it does |
|---|---|
| Authentication | bcrypt password hashing, lockout after 5 wrong passwords or codes (15 min), two-step verification (TOTP) required for doctors and admins, 15-minute inactivity logoff, sessions end on the server at logout |
| Access control | Role-based access control (doctor, nurse, receptionist, researcher, admin) with **field-level** permissions; hidden fields are masked |
| Care-team rule | Doctors and nurses open only the records of their own care team; the receptionist assigns the team |
| Registration | Admin creates staff accounts with a one-time password; the receptionist registers patients (validated, no duplicate national ID) |
| Break-the-glass | A doctor can open another patient's record in an emergency after giving a reason; the access lasts 8 hours and is reviewed by the admin ("Emergency reviews"); an unjustified access is ended |
| Encryption at rest | Name, national ID, phone, address and all clinical fields (blood type, allergies, medications, diagnosis, notes, vital signs) are encrypted with Fernet (AES-128-CBC + HMAC-SHA256) before they reach the database |
| Audit log | Every login, view, edit, export and denied access is logged; entries are linked with keyed hashes (HMAC-SHA256) and the last hash is kept in a signed file outside the database, so editing or deleting rows is detected ("Verify integrity") |
| De-identification | Research export removes direct identifiers, uses keyed pseudonyms, generalises birth date and postal code, and enforces k-anonymity (k = 2, 3 or 5) |
| Consent | Only patients who gave research consent are included in exports |
| Web security | CSRF tokens on every form, security headers (CSP, X-Frame-Options, no-store cache), generic login error messages |

## How to run

Requires Python 3.10 or newer.

```bash
pip install -r requirements.txt
python seed.py          # creates instance/medshield.db with 150 synthetic patients
python app.py           # open http://127.0.0.1:5000
```

`seed.py` stops if a database already exists, so registered users and patients are not lost.

| Command | Result |
|---|---|
| `python seed.py --reset` | new demo database; the old file is renamed, not deleted |
| `python seed.py --empty` | no demo data, only an `admin` account (add `--reset` if a database exists) |

### Registering new users and patients

There is no public sign-up page on purpose: in a hospital, every account must belong to a known employee.

1. **Staff:** log in as `admin` → *Users* → *Add user* with a one-time password. At the first login the new user
   must choose a new password and, if required, connect an authenticator app. *Reset login* helps
   when somebody forgets the password or loses the phone.
2. **Patients:** log in as `recep.sahin` → *Register patient* and choose the responsible doctor. The care team can
   be changed later on the patient page. The doctor then adds the clinical data.

Run the tests (39 security tests):

```bash
python -m unittest discover -s tests -v
```

## Demo accounts

Password for every account: `Demo#2026`

| Username | Role | MFA |
|---|---|---|
| dr.yilmaz | doctor (care team: patients 1–20) | yes |
| dr.kaya | doctor (care team: patients 21–40) | yes |
| nurse.demir | nurse (care team: patients 1–20) | no |
| recep.sahin | receptionist | no |
| res.arslan | researcher | no |
| admin | administrator | yes |

For accounts with MFA, get the current 6-digit code with `python totp.py dr.yilmaz`
(in real use this code would come from an authenticator app).

### Suggested demo flow

1. Log in as `dr.yilmaz` (with MFA) and open patient 3: every field is visible.
2. Log in as `nurse.demir` and `recep.sahin` and open patient 3: different fields are masked.
3. Log in as `dr.kaya` (with MFA) and open patient 3: access is blocked; use "break the glass" with a reason.
4. Log in as `res.arslan`: see the de-identified export and change k (2, 3, 5).
5. Log in as `admin`: check the audit log, review the emergency access and click "Verify integrity".
6. Change or delete a row in the `audit_log` table with any SQLite tool and verify again: the change is detected.

## Project structure

```
MedShield/
├── app.py               Flask application and routes
├── config.py            settings (session timeout, lockout, k value)
├── db.py                SQLite schema and helpers
├── seed.py              demo database with synthetic data
├── totp.py              prints the current MFA code of a demo user
├── security/
│   ├── crypto.py        field encryption, pseudonyms, password hashing
│   ├── rbac.py          roles, permissions, field-level access
│   ├── audit.py         hash-chained audit log
│   └── deid.py          de-identification and k-anonymity
├── templates/           HTML pages
├── static/style.css
└── tests/test_security.py
```

## Limitations

This is a teaching prototype. A real deployment would need HTTPS, a key management service
instead of a key file, a production database and a proper security assessment. Somebody who controls the whole
server (database, key file and anchor file) could still rewrite the audit log; a copy on a separate server would prevent this.

**Never share the `instance/` folder:** it contains the encryption key together with the database. `seed.py` creates
both again.
