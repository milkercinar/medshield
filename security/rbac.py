"""Role-based access control (RBAC) with field-level permissions.

Each role gets only the fields it needs for its job (principle of least
privilege). Fields that a role may not see are masked in the interface.
"""
from functools import wraps

from flask import abort, current_app, g, request

ROLES = ("doctor", "nurse", "receptionist", "researcher", "admin")

# Roles that must always use two-step verification
MFA_ROLES = ("doctor", "admin")

# Which patient fields each role may read
FIELD_ACCESS = {
    "doctor":       {"name", "birth_date", "gender", "national_id", "phone", "address", "postal_code",
                     "blood_type", "allergies", "medications", "diagnosis", "notes", "vitals"},
    "nurse":        {"name", "birth_date", "gender", "blood_type", "allergies", "medications", "vitals"},
    "receptionist": {"name", "birth_date", "gender", "national_id", "phone", "address", "postal_code"},
    "researcher":   set(),   # works only with de-identified exports
    "admin":        set(),   # manages users and audit logs, no clinical data
}

# Actions each role may perform
PERMISSIONS = {
    "doctor":       {"patient:list", "patient:view", "patient:edit_clinical", "patient:break_glass"},
    "nurse":        {"patient:list", "patient:view", "patient:edit_vitals"},
    "receptionist": {"patient:list", "patient:view", "patient:create", "patient:edit_contact",
                     "patient:assign"},
    "researcher":   {"research:export"},
    "admin":        {"admin:users", "admin:audit"},
}

ALL_FIELDS = ["name", "birth_date", "gender", "national_id", "phone", "address", "postal_code",
              "blood_type", "allergies", "medications", "diagnosis", "notes", "vitals"]


def can(role, permission):
    return permission in PERMISSIONS.get(role, set())


def visible_fields(role):
    return FIELD_ACCESS.get(role, set())


def require(permission):
    """Decorator: the logged-in user must hold the given permission."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = g.get("user")
            if user is None:
                abort(401)
            if not can(user["role"], permission):
                current_app.audit_log.log(g.db, user["username"], "ACCESS_DENIED", permission, request.path,
                                          False, request.remote_addr or "")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
