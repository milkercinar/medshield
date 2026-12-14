"""Security tests for MedShield.  Run:  python -m unittest discover -s tests -v"""
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone

import pyotp
from flask.sessions import SecureCookieSessionInterface

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import seed  # noqa: E402
from app import create_app  # noqa: E402
from security.crypto import FieldCipher  # noqa: E402
from security.deid import age_band, k_anonymise  # noqa: E402

NEW_PASSWORD = "Changed#2026"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "t.db")
        self.key = os.path.join(self.tmp.name, "t.key")
        seed.build(self.db, self.key, n_patients=40)
        self.app = create_app({"DATABASE": self.db, "DATA_KEY_FILE": self.key, "SECRET_KEY": None})
        self.c = self.app.test_client()

    # every helper closes its connection, otherwise Windows cannot delete the temporary file
    def query(self, sql, args=()):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, args).fetchall()
            conn.commit()
            return rows

    def verify(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.row_factory = sqlite3.Row
            return self.app.audit_log.verify(conn)

    def csrf(self, path="/login"):
        html = self.c.get(path, follow_redirects=True).get_data(as_text=True)
        return re.search(r'name="csrf-token" content="([0-9a-f]+)"', html).group(1)

    def post(self, path, **data):
        return self.c.post(path, data={**data, "csrf_token": self.csrf()}, follow_redirects=False)

    def login(self, user, pw=seed.DEMO_PASSWORD):
        self.c.get("/logout")
        r = self.post("/login", username=user, password=pw)
        if r.headers.get("Location", "").endswith("/mfa"):
            secret = dict((u[0], u[3]) for u in seed.USERS)[user]
            r = self.post("/mfa", code=pyotp.TOTP(secret).now())
        return r

    def get_with_cookie(self, path, cookie):
        return self.app.test_client(use_cookies=False).get(path, headers={"Cookie": f"session={cookie}"})


class EncryptionTests(Base):
    def test_sensitive_columns_are_encrypted_at_rest(self):
        row = self.query("SELECT * FROM patients LIMIT 1")[0]
        for field in ("name", "national_id", "phone", "address", "blood_type", "allergies", "medications",
                      "diagnosis", "notes", "vitals"):
            self.assertTrue(row[field + "_enc"].startswith("gAAAA"), f"{field} should be a Fernet token")
        self.assertTrue(FieldCipher(self.key).decrypt(row["national_id_enc"]).startswith("999"))

    def test_no_health_data_in_the_database_file(self):
        with open(self.db, "rb") as f:
            raw = f.read()
        for text in [*seed.DIAGNOSES, *seed.MEDS.values(), "Penicillin", "Example Street", seed.USERS[0][3]]:
            self.assertNotIn(text.encode(), raw)

    def test_wrong_key_cannot_decrypt(self):
        raw = self.query("SELECT diagnosis_enc FROM patients LIMIT 1")[0][0]
        other = FieldCipher(os.path.join(self.tmp.name, "other.key"))
        self.assertEqual(other.decrypt(raw), "[decryption failed]")

    def test_passwords_are_hashed(self):
        h = self.query("SELECT password_hash FROM users LIMIT 1")[0][0]
        self.assertTrue(h.startswith("$2b$"))
        self.assertNotIn(seed.DEMO_PASSWORD, h)


class AuthenticationTests(Base):
    def test_wrong_password_rejected(self):
        self.assertIn(b"Wrong username or password", self.login("nurse.demir", "wrong").data)
        self.assertEqual(self.c.get("/patients").status_code, 302)

    def test_lockout_after_five_failures(self):
        for _ in range(5):
            self.login("nurse.demir", "wrong")
        self.login("nurse.demir")                  # correct password, but locked
        self.assertEqual(self.c.get("/patients").status_code, 302)

    def test_locked_and_unknown_users_get_the_same_answer(self):
        def messages(user):
            for _ in range(6):
                r = self.login(user, "wrong")
            return re.findall(r'class="flash[^>]*>([^<]+)', r.get_data(as_text=True))
        self.assertEqual(messages("nurse.demir"), messages("nobody"))

    def test_mfa_required(self):
        r = self.post("/login", username="dr.yilmaz", password=seed.DEMO_PASSWORD)
        self.assertTrue(r.headers["Location"].endswith("/mfa"))
        self.assertIn(b"Invalid verification code", self.post("/mfa", code="abc").data)
        self.assertEqual(self.c.get("/patients").status_code, 302)  # still not logged in

    def test_mfa_codes_cannot_be_guessed(self):
        self.post("/login", username="dr.yilmaz", password=seed.DEMO_PASSWORD)
        for _ in range(5):
            self.post("/mfa", code="abc")
        self.post("/mfa", code=pyotp.TOTP(seed.USERS[0][3]).now())   # correct code, but locked
        self.assertEqual(self.c.get("/patients").status_code, 302)

    def test_every_doctor_and_admin_has_mfa(self):
        rows = self.query("SELECT * FROM users WHERE role IN ('doctor','admin')")
        self.assertTrue(rows and all(r["mfa_required"] and r["mfa_enabled"] for r in rows))

    def test_csrf_token_required(self):
        r = self.c.post("/login", data={"username": "nurse.demir", "password": seed.DEMO_PASSWORD})
        self.assertEqual(r.status_code, 400)

    def test_old_cookie_is_useless_after_logout(self):
        self.login("nurse.demir")
        cookie = self.c.get_cookie("session").value
        self.assertEqual(self.get_with_cookie("/patients", cookie).status_code, 200)
        self.c.get("/logout")
        self.assertEqual(self.get_with_cookie("/patients", cookie).status_code, 302)

    def test_automatic_logoff_after_15_minutes(self):
        for minutes, expected in ((14, 200), (16, 302)):
            self.login("nurse.demir")
            with self.c.session_transaction() as s:
                s["last_seen"] = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
            self.assertEqual(self.c.get("/patients").status_code, expected)

    def test_session_cookie_cannot_be_forged_with_the_old_default_key(self):
        self.login("admin")
        real = self.c.get_cookie("session").value
        self.assertEqual(self.get_with_cookie("/admin/audit", real).status_code, 200)
        with self.c.session_transaction() as s:
            content = dict(s, last_seen=datetime.now(timezone.utc).isoformat())
        fake_app = create_app({"DATABASE": self.db, "DATA_KEY_FILE": self.key, "SECRET_KEY": "dev-only-change-me"})
        forged = SecureCookieSessionInterface().get_signing_serializer(fake_app).dumps(content)
        self.assertEqual(self.get_with_cookie("/admin/audit", forged).status_code, 302)


class RegistrationTests(Base):
    PATIENT = {"name": "Test Hasta", "birth_date": "1990-05-01", "gender": "F", "national_id": "99900000001",
               "phone": "", "address": "", "postal_code": "34000"}

    def user_id(self, username):
        return self.query("SELECT id FROM users WHERE username=?", (username,))[0][0]

    def create_doctor(self):
        self.login("admin")
        self.post("/admin/users", action="create", username="dr.new", full_name="Dr. New", role="doctor",
                  password="OneTime#2026")

    def test_new_doctor_must_set_password_and_mfa(self):
        self.create_doctor()
        self.login("dr.new", "OneTime#2026")
        self.assertTrue(self.c.get("/patients").headers["Location"].endswith("/account"))
        self.post("/account", current_password="OneTime#2026", new_password=NEW_PASSWORD, repeat_password=NEW_PASSWORD)
        self.assertTrue(self.c.get("/patients").headers["Location"].endswith("/account/mfa"))
        html = self.c.get("/account/mfa").get_data(as_text=True)
        secret = re.search(r'class="mono secret">([^<]+)', html).group(1).replace(" ", "")
        self.post("/account/mfa", code=pyotp.TOTP(secret).now())
        self.assertEqual(self.c.get("/patients").status_code, 200)
        self.c.get("/logout")
        r = self.post("/login", username="dr.new", password=NEW_PASSWORD)
        self.assertTrue(r.headers["Location"].endswith("/mfa"))      # MFA is asked from now on

    def test_duplicate_username_is_rejected(self):
        self.create_doctor()
        self.create_doctor()
        self.assertIn(b"already exists", self.c.get("/admin/users").data)
        self.assertEqual(len(self.query("SELECT 1 FROM users WHERE username='dr.new'")), 1)

    def test_reset_login_ends_old_access(self):
        self.login("nurse.demir")
        cookie = self.c.get_cookie("session").value
        self.login("admin")
        self.post("/admin/users", action="reset", user_id=self.user_id("nurse.demir"))
        html = self.c.get("/admin/users").get_data(as_text=True)
        temporary = re.search(r"One-time password for nurse.demir: (\S+)", html).group(1)
        self.assertEqual(self.get_with_cookie("/patients", cookie).status_code, 302)
        self.login("nurse.demir")
        self.assertTrue(self.c.get("/patients").headers["Location"].endswith("/login"))   # old password fails
        self.login("nurse.demir", temporary)
        self.assertTrue(self.c.get("/patients").headers["Location"].endswith("/account"))

    def test_new_patient_reaches_the_chosen_doctor_only(self):
        self.login("recep.sahin")
        r = self.post("/patients/new", **self.PATIENT, doctor_id=self.user_id("dr.yilmaz"))
        url = r.headers["Location"]
        self.login("dr.yilmaz")
        self.assertEqual(self.c.get(url).status_code, 200)
        self.assertNotIn("restricted", self.c.get(url).get_data(as_text=True))   # empty is not "restricted"
        self.login("dr.kaya")
        self.assertEqual(self.c.get(url).status_code, 403)

    def test_invalid_or_duplicate_patient_is_rejected(self):
        self.login("recep.sahin")
        doctor = self.user_id("dr.yilmaz")
        for wrong in ({"birth_date": "banana"}, {"birth_date": "2999-01-01"}, {"national_id": "1"}, {"gender": "Z"},
                      {"postal_code": "abc"}, {"doctor_id": ""}):
            r = self.post("/patients/new", **{**self.PATIENT, "doctor_id": doctor, **wrong})
            self.assertEqual(r.status_code, 400, wrong)
        self.assertEqual(self.post("/patients/new", **self.PATIENT, doctor_id=doctor).status_code, 302)
        self.assertEqual(self.post("/patients/new", **self.PATIENT, doctor_id=doctor).status_code, 400)
        self.assertEqual(self.query("SELECT COUNT(*) FROM patients")[0][0], 41)

    def test_receptionist_manages_the_care_team(self):
        nurse = self.user_id("nurse.demir")
        for action, expected in (("add", 200), ("remove", 403)):
            self.login("recep.sahin")
            self.post("/patients/30/care-team", action=action, user_id=nurse)
            self.login("nurse.demir")
            self.assertEqual(self.c.get("/patients/30").status_code, expected)
            self.assertEqual(self.post("/patients/30/care-team", action="add", user_id=nurse).status_code, 403)


class AccessControlTests(Base):
    def test_receptionist_cannot_see_clinical_data(self):
        self.login("recep.sahin")
        html = self.c.get("/patients/1").get_data(as_text=True)
        self.assertIn("restricted", html)
        self.assertNotIn("Follow-up in 3 months", html)
        self.assertNotRegex(self.c.get("/patients").get_data(as_text=True), r"Rh(\+|-|&)")   # blood types

    def test_nurse_cannot_see_national_id(self):
        self.login("nurse.demir")
        html = self.c.get("/patients/1").get_data(as_text=True)
        self.assertIn("Patient #1", html)
        self.assertNotRegex(html, r"999\d{8}")

    def test_nurse_cannot_list_patients_of_other_teams(self):
        self.login("nurse.demir")
        self.assertEqual(self.c.get("/patients?all=1").get_data(as_text=True).count(">Open<"), 20)

    def test_doctor_outside_care_team_needs_break_glass(self):
        self.login("dr.kaya")                      # care team = patients 21-40
        self.assertEqual(self.c.get("/patients/1").status_code, 403)
        self.post("/patients/1/break-glass", reason="Emergency admission, patient unconscious")
        self.assertEqual(self.c.get("/patients/1").status_code, 200)
        self.assertEqual(self.post("/patients/9999/break-glass", reason="Emergency admission").status_code, 404)

    def test_emergency_access_ends_after_8_hours(self):
        self.login("dr.kaya")
        self.post("/patients/1/break-glass", reason="Emergency admission, patient unconscious")
        for hours, expected in ((7, 200), (9, 403)):
            ts = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
            self.query("UPDATE break_glass SET ts=?", (ts,))
            self.assertEqual(self.c.get("/patients/1").status_code, expected)

    def test_unjustified_emergency_access_is_ended(self):
        self.login("dr.kaya")
        self.post("/patients/1/break-glass", reason="Emergency admission, patient unconscious")
        self.login("admin")
        self.assertIn(b"patient unconscious", self.c.get("/admin/emergency").data)
        self.post("/admin/emergency", id=1, verdict="unjustified")
        self.login("dr.kaya")
        self.assertEqual(self.c.get("/patients/1").status_code, 403)

    def test_researcher_cannot_open_records(self):
        self.login("res.arslan")
        self.assertEqual(self.c.get("/patients/1").status_code, 403)

    def test_admin_cannot_open_records(self):
        self.login("admin")
        self.assertEqual(self.c.get("/patients").status_code, 403)

    def test_nurse_cannot_edit_diagnosis(self):
        self.login("nurse.demir")
        self.post("/patients/1/edit", diagnosis="changed", vitals="BP 120/80")
        self.login("dr.yilmaz")
        html = self.c.get("/patients/1").get_data(as_text=True)
        self.assertNotIn(">changed<", html)
        self.assertIn("BP 120/80", html)
        self.assertTrue(self.query("SELECT 1 FROM audit_log WHERE success=0 AND detail LIKE 'fields not allowed: diagnosis%'"))

    def test_denied_edit_is_logged(self):
        self.login("dr.kaya")
        self.assertEqual(self.post("/patients/1/edit", diagnosis="changed").status_code, 403)
        self.assertTrue(self.query("SELECT 1 FROM audit_log WHERE action='PATIENT_EDIT' AND success=0"))


class AuditTests(Base):
    def setUp(self):
        super().setUp()
        self.login("dr.yilmaz")
        self.c.get("/patients/1")
        self.c.get("/patients?q=Zeynep")

    def test_actions_are_logged_and_chain_is_valid(self):
        self.assertTrue(self.query("SELECT 1 FROM audit_log WHERE action='PATIENT_VIEW'"))
        self.assertEqual(self.verify()[0], True)

    def test_changed_entry_is_detected(self):
        self.query("UPDATE audit_log SET username='someone_else' WHERE action='PATIENT_VIEW'")
        self.assertFalse(self.verify()[0])

    def test_deleted_entries_are_detected(self):
        self.query("DELETE FROM audit_log WHERE id=(SELECT MAX(id) FROM audit_log)")
        self.assertFalse(self.verify()[0])
        self.query("DELETE FROM audit_log")
        self.assertFalse(self.verify()[0])

    def test_recalculating_hashes_without_the_key_is_detected(self):
        attacker = type(self.app.audit_log)(b"guessed key", self.app.audit_log.anchor_file)
        self.query("UPDATE audit_log SET username='someone_else' WHERE action='PATIENT_VIEW'")
        prev = "0" * 64
        for r in self.query("SELECT * FROM audit_log ORDER BY id"):
            h = attacker._entry_hash(prev, *(r[c] for c in ("ts", "username", "action", "target", "detail", "success")))
            self.query("UPDATE audit_log SET prev_hash=?, hash=? WHERE id=?", (prev, h, r["id"]))
            prev = h
        self.assertFalse(self.verify()[0])

    def test_log_contains_no_patient_names(self):
        self.assertFalse(self.query("SELECT 1 FROM audit_log WHERE lower(detail) LIKE '%zeynep%'"))


class DeidentificationTests(Base):
    def test_export_has_no_identifiers_and_respects_k(self):
        self.login("res.arslan")
        csv = self.c.get("/research/export.csv?k=3").get_data(as_text=True)
        self.assertTrue(csv.splitlines()[0].startswith("pseudonym,age_band"))
        self.assertNotRegex(csv, r"999\d{8}")
        self.assertNotIn("Example Street", csv)

    def test_k_cannot_be_switched_off(self):
        self.login("res.arslan")
        for k in ("1", "0", "-5"):
            self.assertEqual(self.c.get(f"/research/export.csv?k={k}").status_code, 400)

    def test_k_anonymity_suppression(self):
        rows = [{"age_band": "20-29", "gender": "F", "region": "34xxx"}] * 3 + [{"age_band": "70-79", "gender": "M", "region": "06xxx"}]
        kept, suppressed, achieved = k_anonymise(rows, 3)
        self.assertEqual((len(kept), suppressed, achieved), (3, 1, 3))

    def test_very_old_ages_are_grouped(self):
        self.assertEqual(age_band("1920-01-01"), "90+")


if __name__ == "__main__":
    unittest.main()
