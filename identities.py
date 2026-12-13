#!/usr/bin/env python3
"""Identities (users) and systems/applications."""
import re
from datetime import date

import db as dbmod

STATUSES = ("active", "disabled")
CRITICALITIES = ("low", "medium", "high", "critical")
_USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def _check_date(value, field):
    if value in (None, ""):
        return None
    try:
        return date.fromisoformat(str(value)).isoformat()
    except ValueError:
        raise ValueError(f"{field} must be a date YYYY-MM-DD")


def add_identity(conn, username, full_name, email="", department="",
                 manager="", status="active", mfa_enabled=False,
                 last_login=None):
    username = (username or "").strip()
    full_name = (full_name or "").strip()
    if not _USERNAME_RE.match(username):
        raise ValueError("username must be 2-64 chars: letters, digits, . _ -")
    if not full_name:
        raise ValueError("full_name is required")
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    if email and "@" not in email:
        raise ValueError("email must contain @")
    last_login = _check_date(last_login, "last_login")
    if get_identity_by_username(conn, username):
        raise ValueError(f"username already exists: {username}")
    cur = conn.execute(
        "INSERT INTO identities (username, full_name, email, department,"
        " manager, status, mfa_enabled, last_login) VALUES (?,?,?,?,?,?,?,?)",
        (username, full_name, email.strip(), department.strip(),
         manager.strip(), status, 1 if mfa_enabled else 0, last_login))
    conn.commit()
    dbmod.audit(conn, "identity_added", username)
    return cur.lastrowid


def get_identity(conn, identity_id):
    return conn.execute("SELECT * FROM identities WHERE id=?",
                        (identity_id,)).fetchone()


def get_identity_by_username(conn, username):
    return conn.execute("SELECT * FROM identities WHERE username=?",
                        ((username or "").strip(),)).fetchone()


def list_identities(conn, status=None, department=None, search=None):
    sql = "SELECT * FROM identities WHERE 1=1"
    args = []
    if status:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        sql += " AND status=?"
        args.append(status)
    if department:
        sql += " AND department=?"
        args.append(department)
    if search:
        sql += " AND (username LIKE ? OR full_name LIKE ? OR email LIKE ?)"
        like = f"%{search}%"
        args += [like, like, like]
    sql += " ORDER BY department, full_name"
    return conn.execute(sql, args).fetchall()


def departments(conn):
    rows = conn.execute(
        "SELECT DISTINCT department FROM identities"
        " WHERE department<>'' ORDER BY department").fetchall()
    return [r["department"] for r in rows]


def set_identity_status(conn, identity_id, status, actor=""):
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    if not get_identity(conn, identity_id):
        raise ValueError(f"identity not found: {identity_id}")
    conn.execute("UPDATE identities SET status=? WHERE id=?",
                 (status, identity_id))
    conn.commit()
    dbmod.audit(conn, "identity_status", f"{identity_id} -> {status}", actor)


def set_mfa(conn, identity_id, enabled, actor=""):
    if not get_identity(conn, identity_id):
        raise ValueError(f"identity not found: {identity_id}")
    conn.execute("UPDATE identities SET mfa_enabled=? WHERE id=?",
                 (1 if enabled else 0, identity_id))
    conn.commit()
    dbmod.audit(conn, "identity_mfa",
                f"{identity_id} -> {'on' if enabled else 'off'}", actor)


def record_login(conn, identity_id, when=None):
    if not get_identity(conn, identity_id):
        raise ValueError(f"identity not found: {identity_id}")
    when = _check_date(when, "last_login") or date.today().isoformat()
    conn.execute("UPDATE identities SET last_login=? WHERE id=?",
                 (when, identity_id))
    conn.commit()
    return when


def identity_grants(conn, identity_id):
    return conn.execute(
        "SELECT e.*, s.name AS system_name FROM entitlements e"
        " JOIN systems s ON s.id=e.system_id WHERE e.identity_id=?"
        " ORDER BY e.status, s.name, e.role", (identity_id,)).fetchall()


# ---------------------------------------------------------------------------
# Systems / applications
# ---------------------------------------------------------------------------

def add_system(conn, name, owner="", criticality="medium", description=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("system name is required")
    if criticality not in CRITICALITIES:
        raise ValueError(f"criticality must be one of {CRITICALITIES}")
    if get_system_by_name(conn, name):
        raise ValueError(f"system already exists: {name}")
    cur = conn.execute(
        "INSERT INTO systems (name, owner, criticality, description)"
        " VALUES (?,?,?,?)",
        (name, owner.strip(), criticality, description.strip()))
    conn.commit()
    dbmod.audit(conn, "system_added", name)
    return cur.lastrowid


def get_system(conn, system_id):
    return conn.execute("SELECT * FROM systems WHERE id=?",
                        (system_id,)).fetchone()


def get_system_by_name(conn, name):
    return conn.execute("SELECT * FROM systems WHERE name=?",
                        ((name or "").strip(),)).fetchone()


def list_systems(conn):
    return conn.execute(
        "SELECT s.*, COUNT(e.id) AS grant_count,"
        " SUM(CASE WHEN e.status='active' THEN 1 ELSE 0 END) AS active_grants"
        " FROM systems s LEFT JOIN entitlements e ON e.system_id=s.id"
        " GROUP BY s.id ORDER BY s.name").fetchall()
