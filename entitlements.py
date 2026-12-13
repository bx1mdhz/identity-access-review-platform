#!/usr/bin/env python3
"""Entitlements/grants: who has which role on which system."""
from datetime import date

import db as dbmod
import identities as ident

PRIVILEGES = ("standard", "privileged", "admin")
PRIVILEGED = ("privileged", "admin")

_SELECT = (
    "SELECT e.*, s.name AS system_name, s.criticality AS system_criticality,"
    " i.username AS username, i.full_name AS full_name,"
    " i.department AS department, i.status AS identity_status,"
    " i.mfa_enabled AS mfa_enabled, i.last_login AS last_login"
    " FROM entitlements e JOIN systems s ON s.id=e.system_id"
    " LEFT JOIN identities i ON i.id=e.identity_id")


def _check_date(value, field, required=False):
    if value in (None, ""):
        if required:
            raise ValueError(f"{field} is required (YYYY-MM-DD)")
        return None
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError:
        raise ValueError(f"{field} must be a date YYYY-MM-DD")


def grant(conn, system_id, role, identity_id=None, account_name="",
          privilege="standard", granted_date=None, expiry_date=None,
          granted_by=""):
    """Create a grant. identity_id=None creates an orphan account grant
    (a real-world case: a local/service account with no known owner)."""
    role = (role or "").strip()
    if not role:
        raise ValueError("role is required")
    if privilege not in PRIVILEGES:
        raise ValueError(f"privilege must be one of {PRIVILEGES}")
    if not ident.get_system(conn, system_id):
        raise ValueError(f"system not found: {system_id}")
    if identity_id is not None and not ident.get_identity(conn, identity_id):
        raise ValueError(f"identity not found: {identity_id}")
    if identity_id is None and not (account_name or "").strip():
        raise ValueError("orphan grant needs an account_name")
    granted_date = _check_date(granted_date, "granted_date") \
        or date.today().isoformat()
    expiry_date = _check_date(expiry_date, "expiry_date")
    if expiry_date and expiry_date < granted_date:
        raise ValueError("expiry_date cannot be before granted_date")
    dup = conn.execute(
        "SELECT id FROM entitlements WHERE system_id=? AND role=?"
        " AND status='active' AND identity_id IS ? AND account_name=?",
        (system_id, role, identity_id, (account_name or "").strip())).fetchone()
    if dup:
        raise ValueError("an active grant with this role already exists")
    cur = conn.execute(
        "INSERT INTO entitlements (identity_id, account_name, system_id,"
        " role, privilege, granted_date, expiry_date, granted_by)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (identity_id, (account_name or "").strip(), system_id, role,
         privilege, granted_date, expiry_date, granted_by.strip()))
    conn.commit()
    dbmod.audit(conn, "grant_created",
                f"{role} on system {system_id}", granted_by)
    return cur.lastrowid


def get_grant(conn, entitlement_id):
    return conn.execute(_SELECT + " WHERE e.id=?",
                        (entitlement_id,)).fetchone()


def list_grants(conn, status=None, privilege=None, system_id=None,
                identity_id=None, department=None):
    sql = _SELECT + " WHERE 1=1"
    args = []
    if status:
        if status not in ("active", "revoked"):
            raise ValueError("status must be active or revoked")
        sql += " AND e.status=?"
        args.append(status)
    if privilege:
        if privilege not in PRIVILEGES:
            raise ValueError(f"privilege must be one of {PRIVILEGES}")
        sql += " AND e.privilege=?"
        args.append(privilege)
    if system_id:
        sql += " AND e.system_id=?"
        args.append(system_id)
    if identity_id:
        sql += " AND e.identity_id=?"
        args.append(identity_id)
    if department:
        sql += " AND i.department=?"
        args.append(department)
    sql += " ORDER BY s.name, i.full_name, e.account_name, e.role"
    return conn.execute(sql, args).fetchall()


def revoke(conn, entitlement_id, actor=""):
    row = get_grant(conn, entitlement_id)
    if not row:
        raise ValueError(f"grant not found: {entitlement_id}")
    if row["status"] == "revoked":
        raise ValueError("grant is already revoked")
    conn.execute("UPDATE entitlements SET status='revoked' WHERE id=?",
                 (entitlement_id,))
    conn.commit()
    dbmod.audit(conn, "grant_revoked", f"grant {entitlement_id}", actor)


def is_expired(row, today=None):
    today = today or date.today().isoformat()
    return bool(row["expiry_date"]) and row["expiry_date"] < today


def active_grants(conn):
    return list_grants(conn, status="active")
