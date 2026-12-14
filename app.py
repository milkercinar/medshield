"""MedShield - a healthcare data privacy framework (course term project).

Run:
    pip install -r requirements.txt
    python seed.py        # creates a demo database with synthetic patients
    python app.py         # http://127.0.0.1:5000
"""
import csv
import hashlib
import io
import os
import re
import secrets
import sqlite3
import sys
from datetime import date, datetime, timedelta, timezone
from functools import wraps

import pyotp
from flask import (Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for)

from config import Config
from db import ENCRYPTED, close_db, decrypt_patient, get_db, schema_is_current
from security import rbac
from security.audit import AuditLog
from security.crypto import FieldCipher, check_password, hash_password, load_or_create_key, password_problem
from security.deid import generalise, k_anonymise

BLOOD_TYPES = [f"{group} Rh{sign}" for group in ("0", "A", "B", "AB") for sign in "+-"]
DUMMY_HASH = hash_password(secrets.token_hex(16))   # makes unknown usernames as slow as known ones


def valid_postal_code(value):
    return value == "" or re.fullmatch(r"[0-9]{5}", value) is not None


def validate_patient(f):
    """Return a list of problems in the registration form."""
    problems = []
    if not f["name"]:
        problems.append("Name is required.")
    try:
        if not date(1900, 1, 1) <= datetime.strptime(f["birth_date"], "%Y-%m-%d").date() <= date.today():
            problems.append("Birth date must be between 1900 and today.")
    except ValueError:
        problems.append("Birth date is not a valid date.")
    if f["gender"] not in ("F", "M"):
        problems.append("Please choose a gender.")
    if not re.fullmatch(r"[0-9]{11}", f["national_id"]):
        problems.append("National ID must have 11 digits.")
    if not valid_postal_code(f["postal_code"]):
        problems.append("Postal code must have 5 digits.")
    return problems


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config:
        app.config.update(config)
    app.cipher = FieldCipher(app.config["DATA_KEY_FILE"])
    if not app.config["SECRET_KEY"]:
        key_dir = os.path.dirname(app.config["DATA_KEY_FILE"])
        app.config["SECRET_KEY"] = load_or_create_key(os.path.join(key_dir, "secret.key"))
    app.audit_log = AuditLog.for_database(app.config["DATABASE"], app.cipher)
    app.teardown_appcontext(close_db)

    # ------------------------------------------------------------------ helpers
    def now_utc():
        return datetime.now(timezone.utc)

    def ip():
        return request.remote_addr or ""

    def audit(action, target="", detail="", success=True):
        user = g.get("user")
        app.audit_log.log(get_db(), user["username"] if user else session.get("pending_user", "anonymous"),
                          action, target, detail, success, ip())

    def in_care_team(user_id, patient_id):
        return get_db().execute("SELECT 1 FROM care_team WHERE user_id=? AND patient_id=?",
                                (user_id, patient_id)).fetchone() is not None

    def has_break_glass(user_id, patient_id):
        since = (now_utc() - timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")
        return get_db().execute("SELECT 1 FROM break_glass WHERE user_id=? AND patient_id=? AND ts>=? "
                                "AND (verdict IS NULL OR verdict != 'unjustified')",
                                (user_id, patient_id, since)).fetchone() is not None

    def needs_care_relation(role):
        return role in ("doctor", "nurse")

    def get_patient_or_404(pid):
        return get_db().execute("SELECT * FROM patients WHERE id=?", (pid,)).fetchone() or abort(404)

    def care_staff():
        return get_db().execute("SELECT id, full_name, role FROM users WHERE role IN ('doctor','nurse') AND active=1 "
                                "ORDER BY role, full_name").fetchall()

    def is_locked(user):
        return bool(user["locked_until"]) and datetime.fromisoformat(user["locked_until"]) > now_utc()

    def count_failure(user):
        """Count a wrong password or MFA code; lock the account after too many."""
        fails, locked = user["failed_logins"] + 1, None
        if fails >= app.config["MAX_FAILED_LOGINS"]:
            fails, locked = 0, (now_utc() + timedelta(minutes=app.config["LOCKOUT_MINUTES"])).isoformat()
        db = get_db()
        db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (fails, locked, user["id"]))
        db.commit()

    # Sessions are also stored on the server, so logging out really ends them.
    def token_hash(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def oldest_session():
        return (now_utc() - app.config["SESSION_MAX_AGE"]).isoformat()

    def start_session(user):
        db, token = get_db(), secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE created<?", (oldest_session(),))
        db.execute("INSERT INTO sessions VALUES (?,?,?)", (token_hash(token), user["id"], now_utc().isoformat()))
        db.commit()
        session.clear()
        session.permanent = True
        session.update(token=token, last_seen=now_utc().isoformat(), csrf_token=secrets.token_hex(16))

    def end_this_session():
        get_db().execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(session["token"]),))
        get_db().commit()
        session.clear()

    def end_all_sessions(user_id):
        get_db().execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        get_db().commit()

    # ------------------------------------------------------------ request hooks
    @app.before_request
    def load_user():
        g.db = get_db()
        g.user = None
        if request.endpoint == "static":
            return None
        # CSRF protection for every form submission
        if request.method == "POST":
            token = session.get("csrf_token")
            if not token or token != request.form.get("csrf_token"):
                abort(400, "Invalid CSRF token")
        if session.get("token"):
            if now_utc() - datetime.fromisoformat(session["last_seen"]) > app.config["PERMANENT_SESSION_LIFETIME"]:
                end_this_session()
                flash("Your session expired after 15 minutes of inactivity. Please log in again.", "info")
                return redirect(url_for("login"))
            g.user = g.db.execute(
                "SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id "
                "WHERE s.token_hash=? AND s.created>=? AND u.active=1",
                (token_hash(session["token"]), oldest_session())).fetchone()
            if g.user is None:
                session.clear()
            else:
                session["last_seen"] = now_utc().isoformat()
        # New accounts must finish their setup before they can do anything else
        if g.user and request.endpoint not in ("account", "mfa_setup", "logout"):
            if g.user["must_change_password"]:
                return redirect(url_for("account"))
            if g.user["mfa_required"] and not g.user["mfa_enabled"]:
                return redirect(url_for("mfa_setup"))
        return None

    @app.context_processor
    def inject():
        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(16)
        return {"csrf_token": session["csrf_token"], "current_user": g.get("user"), "can": rbac.can}

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
        resp.headers["Cache-Control"] = "no-store"   # no patient data in browser cache
        return resp

    def login_required(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapped

    # -------------------------------------------------------------- authentication
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            password_ok = check_password(password, user["password_hash"] if user else DUMMY_HASH)
            locked = user is not None and is_locked(user)
            if not user or locked or not user["active"] or not password_ok:
                if user and not locked:
                    count_failure(user)
                # the real cause is only written to the audit log: no user enumeration
                app.audit_log.log(db, username or "?", "LOGIN", "",
                                  "account locked" if locked else "wrong username or password", False, ip())
                flash("Wrong username or password, or the account is temporarily locked.", "error")
                return render_template("login.html")
            session.clear()
            if user["mfa_enabled"]:
                session["pending_user"] = user["username"]
                session["pending_id"] = user["id"]
                session["pending_since"] = now_utc().isoformat()
                return redirect(url_for("mfa"))
            return finish_login(user)
        return render_template("login.html")

    def finish_login(user):
        db = get_db()
        db.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (user["id"],))
        db.commit()
        start_session(user)
        app.audit_log.log(db, user["username"], "LOGIN", "", "success" + (" (MFA)" if user["mfa_enabled"] else ""),
                          True, ip())
        return redirect(url_for("home"))

    def check_totp(user, code):
        secret = app.cipher.decrypt(user["totp_secret_enc"])
        return pyotp.TOTP(secret).verify(code.replace(" ", ""), valid_window=1)

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        uid = session.get("pending_id")
        if not uid:
            return redirect(url_for("login"))
        user = get_db().execute("SELECT * FROM users WHERE id=? AND active=1 AND mfa_enabled=1", (uid,)).fetchone()
        waited = now_utc() - datetime.fromisoformat(session["pending_since"])
        if not user or is_locked(user) or waited > timedelta(minutes=5):
            session.clear()
            return redirect(url_for("login"))
        if request.method == "POST":
            if check_totp(user, request.form.get("code", "")):
                return finish_login(user)
            count_failure(user)
            audit("MFA", "", "invalid code", False)
            flash("Invalid verification code.", "error")
        return render_template("mfa.html", username=user["username"])

    @app.route("/logout")
    def logout():
        if g.user:
            audit("LOGOUT")
            end_this_session()
        session.clear()
        return redirect(url_for("login"))

    # ------------------------------------------------------------------- account
    @app.route("/account", methods=["GET", "POST"])
    @login_required
    def account():
        """Change the own password (forced at the first login of a new user)."""
        if request.method == "POST":
            new = request.form.get("new_password", "")
            if not check_password(request.form.get("current_password", ""), g.user["password_hash"]):
                audit("PASSWORD_CHANGE", "", "wrong current password", False)
                problem = "The current password is wrong."
            elif new != request.form.get("repeat_password"):
                problem = "The new passwords do not match."
            elif check_password(new, g.user["password_hash"]):
                problem = "The new password must be different from the current one."
            else:
                problem = password_problem(new)
            if problem:
                flash(problem, "error")
                return render_template("account.html")
            g.db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                         (hash_password(new), g.user["id"]))
            g.db.commit()
            end_all_sessions(g.user["id"])     # log out everywhere else
            start_session(g.user)
            audit("PASSWORD_CHANGE")
            flash("Password changed.", "success")
            return redirect(url_for("home"))
        return render_template("account.html")

    @app.route("/account/mfa", methods=["GET", "POST"])
    @login_required
    def mfa_setup():
        """The user connects an authenticator app; the admin never sees the secret."""
        if g.user["must_change_password"]:
            return redirect(url_for("account"))
        if g.user["mfa_enabled"]:
            return redirect(url_for("home"))
        if not g.user["totp_secret_enc"]:
            g.db.execute("UPDATE users SET totp_secret_enc=? WHERE id=?",
                         (app.cipher.encrypt(pyotp.random_base32()), g.user["id"]))
            g.db.commit()
            g.user = g.db.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
        if request.method == "POST":
            if check_totp(g.user, request.form.get("code", "")):
                g.db.execute("UPDATE users SET mfa_enabled=1 WHERE id=?", (g.user["id"],))
                g.db.commit()
                audit("MFA_SETUP")
                flash("Two-step verification is active.", "success")
                return redirect(url_for("home"))
            audit("MFA_SETUP", "", "invalid code", False)
            flash("Invalid verification code.", "error")
        secret = app.cipher.decrypt(g.user["totp_secret_enc"])
        return render_template("mfa_setup.html", secret=" ".join(re.findall(".{1,4}", secret)))

    @app.route("/")
    @login_required
    def home():
        role = g.user["role"]
        if role == "admin":
            return redirect(url_for("audit_view"))
        if role == "researcher":
            return redirect(url_for("research"))
        return redirect(url_for("patients"))

    # ------------------------------------------------------------------ patients
    @app.route("/patients")
    @login_required
    @rbac.require("patient:list")
    def patients():
        db = get_db()
        q = request.args.get("q", "").strip().lower()
        rows = [decrypt_patient(r, app.cipher) for r in db.execute("SELECT * FROM patients ORDER BY id")]
        role = g.user["role"]
        # Only doctors may open the full list, to find a patient for emergency access
        show_all = bool(request.args.get("all")) and rbac.can(role, "patient:break_glass")
        if needs_care_relation(role):
            mine = {r["patient_id"] for r in db.execute("SELECT patient_id FROM care_team WHERE user_id=?",
                                                        (g.user["id"],))}
            for r in rows:
                r["in_team"] = r["id"] in mine
            if not show_all:
                rows = [r for r in rows if r["in_team"]]
        if q:
            rows = [r for r in rows if q in r["name"].lower() or q == str(r["id"])]
        # the search text can be a patient name, so it is not written to the log
        audit("PATIENT_LIST", "", f"{len(rows)} records listed" + (", with search" if q else ""))
        return render_template("patients.html", patients=rows, q=q, show_all=show_all,
                               show_blood="blood_type" in rbac.visible_fields(role))

    @app.route("/patients/<int:pid>")
    @login_required
    @rbac.require("patient:view")
    def patient_view(pid):
        row = get_patient_or_404(pid)
        role = g.user["role"]
        emergency = False
        if needs_care_relation(role) and not in_care_team(g.user["id"], pid):
            if role == "doctor" and has_break_glass(g.user["id"], pid):
                emergency = True
            else:
                audit("PATIENT_VIEW", pid, "not in care team", False)
                return render_template("break_glass.html", pid=pid, allowed=rbac.can(role, "patient:break_glass")), 403
        p = decrypt_patient(row, app.cipher)
        visible = rbac.visible_fields(role)
        fields = [(f, f in visible, p[f] if f in visible else None) for f in rbac.ALL_FIELDS]
        team = get_db().execute("SELECT u.id, u.full_name, u.role FROM care_team c JOIN users u ON u.id=c.user_id "
                                "WHERE c.patient_id=? ORDER BY u.role, u.full_name", (pid,)).fetchall()
        team_ids = {t["id"] for t in team}
        audit("PATIENT_VIEW", pid, ("EMERGENCY ACCESS; " if emergency else "") + f"fields={len(visible)}")
        return render_template("patient.html", p=p, fields=fields, visible=visible, emergency=emergency, team=team,
                               staff=[s for s in care_staff() if s["id"] not in team_ids], blood_types=BLOOD_TYPES)

    @app.route("/patients/<int:pid>/care-team", methods=["POST"])
    @login_required
    @rbac.require("patient:assign")
    def care_team(pid):
        get_patient_or_404(pid)
        db = get_db()
        uid = request.form.get("user_id", type=int)
        if request.form.get("action") == "remove":
            db.execute("DELETE FROM care_team WHERE user_id=? AND patient_id=?", (uid, pid))
            action = "CARE_TEAM_REMOVE"
        elif uid in {s["id"] for s in care_staff()}:
            db.execute("INSERT OR IGNORE INTO care_team VALUES (?,?)", (uid, pid))
            action = "CARE_TEAM_ADD"
        else:
            abort(400)
        db.commit()
        audit(action, pid, f"user={uid}")
        flash("Care team updated.", "success")
        return redirect(url_for("patient_view", pid=pid))

    @app.route("/patients/<int:pid>/break-glass", methods=["POST"])
    @login_required
    @rbac.require("patient:break_glass")
    def break_glass(pid):
        get_patient_or_404(pid)
        reason = request.form.get("reason", "").strip()
        if in_care_team(g.user["id"], pid):
            return redirect(url_for("patient_view", pid=pid))
        if len(reason) < 10:
            flash("Please give a clear reason (at least 10 characters).", "error")
            return redirect(url_for("patient_view", pid=pid))
        db = get_db()
        # the reason often contains health information, so it is encrypted and not copied to the log
        cur = db.execute("INSERT INTO break_glass (user_id, patient_id, reason_enc, ts) VALUES (?,?,?,?)",
                         (g.user["id"], pid, app.cipher.encrypt(reason), now_utc().strftime("%Y-%m-%d %H:%M:%S")))
        db.commit()
        audit("BREAK_GLASS", pid, f"emergency request #{cur.lastrowid}")
        flash("Emergency access granted for 8 hours. This access is logged and will be reviewed.", "warning")
        return redirect(url_for("patient_view", pid=pid))

    EDITABLE = {
        "patient:edit_clinical": ["diagnosis", "notes", "medications", "allergies", "blood_type", "vitals"],
        "patient:edit_vitals": ["vitals"],
        "patient:edit_contact": ["phone", "address", "postal_code", "research_consent"],
    }

    @app.route("/patients/<int:pid>/edit", methods=["POST"])
    @login_required
    def patient_edit(pid):
        role = g.user["role"]
        allowed = [f for perm, fs in EDITABLE.items() if rbac.can(role, perm) for f in fs]
        if not allowed:
            audit("PATIENT_EDIT", pid, "no edit permission", False)
            abort(403)
        get_patient_or_404(pid)
        emergency = False
        if needs_care_relation(role) and not in_care_team(g.user["id"], pid):
            emergency = has_break_glass(g.user["id"], pid)
            if not emergency:
                audit("PATIENT_EDIT", pid, "not in care team", False)
                abort(403)
        form = {k: v.strip() for k, v in request.form.items()}
        forbidden = sorted({f for fs in EDITABLE.values() for f in fs if f in form} - set(allowed))
        if forbidden:
            audit("PATIENT_EDIT", pid, "fields not allowed: " + ", ".join(forbidden), False)
        if not valid_postal_code(form.get("postal_code", "")) or form.get("blood_type", "") not in ["", *BLOOD_TYPES]:
            flash("Postal code or blood type is not valid. Nothing was saved.", "error")
            return redirect(url_for("patient_view", pid=pid))
        values = {f: form[f] for f in allowed if f in form and f != "research_consent"}
        if "research_consent" in allowed and "consent_form" in form:
            values["research_consent"] = int(form.get("research_consent") == "on")
        db = get_db()
        for f, val in values.items():      # field names come from EDITABLE, never from the user
            db.execute(f"UPDATE patients SET {ENCRYPTED.get(f, f)}=? WHERE id=?",
                       (app.cipher.encrypt(val) if f in ENCRYPTED else val, pid))
        db.commit()
        if values:
            audit("PATIENT_EDIT", pid, ("EMERGENCY ACCESS; " if emergency else "") + "changed: " + ", ".join(values))
            flash("Record updated.", "success")
        return redirect(url_for("patient_view", pid=pid))

    @app.route("/patients/new", methods=["GET", "POST"])
    @login_required
    @rbac.require("patient:create")
    def patient_new():
        staff = care_staff()
        if request.method == "GET":
            return render_template("patient_new.html", staff=staff, f={})
        f = {k: request.form.get(k, "").strip() for k in
             ("name", "birth_date", "gender", "national_id", "phone", "address", "postal_code")}
        doctor = request.form.get("doctor_id", type=int)
        nurse = request.form.get("nurse_id", type=int)
        problems = validate_patient(f)
        if doctor not in {s["id"] for s in staff if s["role"] == "doctor"}:
            problems.append("Please choose the responsible doctor.")
        if nurse and nurse not in {s["id"] for s in staff if s["role"] == "nurse"}:
            problems.append("Unknown nurse.")
        if not problems:
            db, enc = get_db(), app.cipher.encrypt
            try:
                pid = db.execute(
                    """INSERT INTO patients (name_enc, birth_date, gender, national_id_enc, national_id_index,
                       phone_enc, address_enc, postal_code, research_consent) VALUES (?,?,?,?,?,?,?,?,?)""",
                    (enc(f["name"]), f["birth_date"], f["gender"], enc(f["national_id"]),
                     app.cipher.blind_index(f["national_id"]), enc(f["phone"]), enc(f["address"]), f["postal_code"],
                     int(request.form.get("research_consent") == "on"))).lastrowid
            except sqlite3.IntegrityError:
                db.rollback()
                problems.append("A patient with this national ID is already registered.")
            else:
                members = [u for u in (doctor, nurse) if u]
                db.executemany("INSERT INTO care_team VALUES (?,?)", [(u, pid) for u in members])
                db.commit()
                audit("PATIENT_CREATE", pid, "care team: " + ", ".join(f"user={u}" for u in members))
                flash("Patient registered.", "success")
                return redirect(url_for("patient_view", pid=pid))
        for problem in problems:
            flash(problem, "error")
        return render_template("patient_new.html", staff=staff, f=request.form), 400

    # ------------------------------------------------------------------ research
    def build_export():
        k = request.args.get("k", app.config["K_ANONYMITY"], type=int)
        if k not in app.config["K_CHOICES"]:
            audit("RESEARCH_EXPORT", "", "k value not allowed", False)
            abort(400)
        rows = get_db().execute("SELECT * FROM patients WHERE research_consent=1 ORDER BY id").fetchall()
        no_consent = get_db().execute("SELECT COUNT(*) c FROM patients WHERE research_consent=0").fetchone()["c"]
        gen = [generalise(decrypt_patient(r, app.cipher), app.cipher.pseudonym(r["id"])) for r in rows]
        kept, suppressed, achieved = k_anonymise(gen, k)
        return kept, {"consented": len(rows), "no_consent": no_consent, "suppressed": suppressed,
                      "exported": len(kept), "k": k, "achieved": achieved}

    @app.route("/research")
    @login_required
    @rbac.require("research:export")
    def research():
        kept, stats = build_export()
        audit("RESEARCH_PREVIEW", "", f"k={stats['k']}, rows={stats['exported']}")
        return render_template("research.html", rows=kept[:15], stats=stats, choices=app.config["K_CHOICES"])

    @app.route("/research/export.csv")
    @login_required
    @rbac.require("research:export")
    def research_csv():
        kept, stats = build_export()
        out = io.StringIO()
        w = csv.DictWriter(out, fieldnames=["pseudonym", "age_band", "gender", "region", "blood_type", "diagnosis"])
        w.writeheader()
        w.writerows(kept)
        audit("RESEARCH_EXPORT", "", f"k={stats['k']}, rows={stats['exported']}, suppressed={stats['suppressed']}")
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=deidentified_export.csv"})

    # --------------------------------------------------------------------- admin
    @app.route("/admin/audit")
    @login_required
    @rbac.require("admin:audit")
    def audit_view():
        db = get_db()
        f = request.args.get("filter", "")
        sql = "SELECT * FROM audit_log"
        if f == "failed":
            sql += " WHERE success=0"
        elif f == "emergency":
            sql += " WHERE action LIKE 'BREAK_GLASS%' OR detail LIKE 'EMERGENCY%'"
        rows = db.execute(sql + " ORDER BY id DESC LIMIT 200").fetchall()
        chain = app.audit_log.verify(db) if request.args.get("verify") else None
        return render_template("audit.html", rows=rows, chain=chain, f=f)

    @app.route("/admin/emergency", methods=["GET", "POST"])
    @login_required
    @rbac.require("admin:audit")
    def emergency_review():
        """The privacy officer decides whether each emergency access was justified."""
        db = get_db()
        if request.method == "POST":
            rid, verdict = request.form.get("id", type=int), request.form.get("verdict")
            if verdict not in ("justified", "unjustified"):
                abort(400)
            cur = db.execute("UPDATE break_glass SET verdict=?, reviewed_by=?, reviewed_at=? "
                             "WHERE id=? AND verdict IS NULL",
                             (verdict, g.user["username"], now_utc().strftime("%Y-%m-%d %H:%M:%S"), rid))
            db.commit()
            if cur.rowcount:
                audit("BREAK_GLASS_REVIEW", "", f"emergency request #{rid}: {verdict}")
                flash("Review saved." + (" The emergency access was ended." if verdict == "unjustified" else ""),
                      "success")
            return redirect(url_for("emergency_review"))
        rows = [dict(r, reason=app.cipher.decrypt(r["reason_enc"])) for r in db.execute(
            "SELECT b.*, u.full_name FROM break_glass b JOIN users u ON u.id=b.user_id "
            "ORDER BY b.verdict IS NOT NULL, b.id DESC")]
        return render_template("emergency.html", rows=rows)

    def create_user(form):
        """Return an error message, or None if the user was created."""
        username, full_name = form.get("username", "").strip().lower(), form.get("full_name", "").strip()
        role, pw = form.get("role"), form.get("password", "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,31}", username):
            return "Username must have 3-32 characters: a-z, 0-9, dot, dash or underscore."
        if not full_name:
            return "Full name is required."
        if role not in rbac.ROLES:
            return "Unknown role."
        if password_problem(pw):
            return password_problem(pw)
        mfa_required = int(role in rbac.MFA_ROLES or form.get("mfa") == "on")
        db = get_db()
        try:
            db.execute("INSERT INTO users (username, full_name, role, password_hash, must_change_password, mfa_required) "
                       "VALUES (?,?,?,?,1,?)", (username, full_name, role, hash_password(pw), mfa_required))
        except sqlite3.IntegrityError:
            db.rollback()
            return "This username already exists."
        db.commit()
        audit("USER_CREATE", username, f"role={role}")
        return None

    @app.route("/admin/users", methods=["GET", "POST"])
    @login_required
    @rbac.require("admin:users")
    def users():
        db = get_db()
        if request.method == "GET":
            rows = db.execute("SELECT * FROM users ORDER BY id").fetchall()
            return render_template("users.html", users=rows, roles=rbac.ROLES, now=now_utc().isoformat())
        action, uid = request.form.get("action"), request.form.get("user_id", type=int)
        if action == "create":
            problem = create_user(request.form)
            if problem:
                flash(problem, "error")
            else:
                flash("User created. At the first login the user must choose a new password.", "success")
            return redirect(url_for("users"))
        target = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() or abort(404)
        if uid == g.user["id"] and action in ("deactivate", "reset"):
            flash("You cannot do this with your own account.", "error")
            return redirect(url_for("users"))
        if action == "unlock":
            db.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (uid,))
        elif action in ("activate", "deactivate"):
            db.execute("UPDATE users SET active=? WHERE id=?", (int(action == "activate"), uid))
        elif action == "reset":        # forgotten password or lost phone
            temporary = secrets.token_urlsafe(9) + "-1a"
            db.execute("UPDATE users SET password_hash=?, must_change_password=1, mfa_enabled=0, totp_secret_enc=NULL, "
                       "failed_logins=0, locked_until=NULL WHERE id=?", (hash_password(temporary), uid))
            flash(f"One-time password for {target['username']}: {temporary} (shown only once)", "warning")
        else:
            abort(400)
        db.commit()
        if action in ("deactivate", "reset"):
            end_all_sessions(uid)
        audit("USER_" + action.upper(), target["username"])
        return redirect(url_for("users"))

    @app.errorhandler(400)
    def bad_request(_e):
        return render_template("error.html", code=400, msg="The request is not valid. Please go back and try again."), 400

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, msg="You do not have permission to access this page."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, msg="Page not found."), 404

    return app


if __name__ == "__main__":
    if not os.path.exists(Config.DATABASE):
        sys.exit("No database found. Create it first:  python seed.py")
    if not schema_is_current(Config.DATABASE):
        sys.exit("The database was created by an older version. Create a new one:  python seed.py --reset")
    create_app().run(debug=False)
