"""Tamper-evident audit log.

Every entry stores an HMAC-SHA256 of its own content together with the hash of
the previous entry (a keyed hash chain). Because the key is not in the database,
somebody who can only write to the database cannot recalculate the hashes.

A chain alone does not show that the newest entries were cut off, so the last
hash is also kept in a small signed "anchor" file outside the database.
"""
import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone

GENESIS = "0" * 64
_lock = threading.Lock()


class AuditLog:
    def __init__(self, key, anchor_file):
        self._key = key
        self.anchor_file = anchor_file

    @classmethod
    def for_database(cls, db_path, cipher):
        return cls(cipher.derive_key("audit-log"), os.path.splitext(db_path)[0] + ".anchor")

    def _mac(self, fields):
        payload = json.dumps(fields, ensure_ascii=False)
        return hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()

    def _entry_hash(self, prev_hash, ts, username, action, target, detail, success):
        return self._mac([prev_hash, ts, username, action, target, detail, int(success)])

    # ---------------------------------------------------------------- anchor file
    def _write_anchor(self, entry_id, entry_hash):
        tmp = self.anchor_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"id": entry_id, "hash": entry_hash, "mac": self._mac(["anchor", entry_id, entry_hash])}, f)
        os.replace(tmp, self.anchor_file)

    def _read_anchor(self):
        """Return (id, hash), or None if the file is missing or was changed."""
        try:
            with open(self.anchor_file, encoding="utf-8") as f:
                a = json.load(f)
            if hmac.compare_digest(a["mac"], self._mac(["anchor", a["id"], a["hash"]])):
                return a["id"], a["hash"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None

    # ------------------------------------------------------------------ interface
    def log(self, db, username, action, target="", detail="", success=True, ip=""):
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        target = "" if target is None else str(target)
        detail = (detail + (f" ip={ip}" if ip else "")).strip()
        with _lock:
            if not db.in_transaction:
                db.execute("BEGIN IMMEDIATE")   # two requests must not extend the same entry
            row = db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row else GENESIS
            h = self._entry_hash(prev_hash, ts, username, action, target, detail, success)
            cur = db.execute(
                "INSERT INTO audit_log (ts, username, action, target, detail, success, prev_hash, hash) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (ts, username, action, target, detail, int(success), prev_hash, h))
            db.commit()
            self._write_anchor(cur.lastrowid, h)

    def verify(self, db):
        """Return (ok, number_of_entries, problem). problem is None if the log is intact."""
        with _lock:
            rows = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
            anchor = self._read_anchor()
        prev = GENESIS
        for r in rows:
            expected = self._entry_hash(prev, r["ts"], r["username"], r["action"], r["target"], r["detail"], r["success"])
            if r["prev_hash"] != prev or not hmac.compare_digest(r["hash"], expected):
                return False, len(rows), f"entry #{r['id']} was changed, or an entry before it was deleted"
            prev = r["hash"]
        if anchor is None:
            return False, len(rows), "the anchor file is missing or was changed"
        # Newer entries than the anchor are fine (only the key holder can write them); a missing one is not.
        if anchor not in {(r["id"], r["hash"]) for r in rows}:
            return False, len(rows), f"entries were deleted from the end (entry #{anchor[0]} is missing)"
        return True, len(rows), None
