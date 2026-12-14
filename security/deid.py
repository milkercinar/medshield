"""De-identification for research exports.

Steps (following the idea of the HIPAA Safe Harbor method and the Turkish
"kimliksizleştirme" / masking concept):
  1. direct identifiers (name, national ID, phone, address, notes) are removed
  2. the patient ID is replaced by a keyed pseudonym
  3. quasi-identifiers are generalised: birth date -> 10-year age band,
     5-digit postal code -> first 2 digits (province)
  4. k-anonymity check: records whose quasi-identifier combination appears
     fewer than k times are suppressed
  5. only patients who gave research consent are included
"""
from collections import Counter
from datetime import date

QUASI_IDENTIFIERS = ("age_band", "gender", "region")


def age_band(birth_date, today=None):
    today = today or date.today()
    y, m, d = (int(x) for x in birth_date.split("-"))
    age = today.year - y - ((today.month, today.day) < (m, d))
    if age >= 90:              # Safe Harbor: very old ages are rare and must be grouped
        return "90+"
    low = (age // 10) * 10
    return f"{low}-{low + 9}"


def generalise(record, pseudonym):
    return {
        "pseudonym": pseudonym,
        "age_band": age_band(record["birth_date"]),
        "gender": record["gender"],
        "region": (record["postal_code"] or "")[:2] + "xxx",
        "blood_type": record["blood_type"] or "not recorded",
        "diagnosis": record["diagnosis"] or "not recorded",
    }


def k_anonymise(rows, k):
    """Suppress rows whose quasi-identifier group is smaller than k."""
    key = lambda r: tuple(r[q] for q in QUASI_IDENTIFIERS)
    counts = Counter(key(r) for r in rows)
    kept = [r for r in rows if counts[key(r)] >= k]
    suppressed = len(rows) - len(kept)
    achieved = min((counts[key(r)] for r in kept), default=0)
    return kept, suppressed, achieved
