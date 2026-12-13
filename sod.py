#!/usr/bin/env python3
"""Segregation-of-duties (SoD) conflict rules and detection.

A rule says one person must never hold both roles at the same time,
for example create-vendor + approve-payment (fraud risk).
"""
import db as dbmod

SEVERITIES = ("low", "medium", "high", "critical")


def add_rule(conn, name, role_a, role_b, severity="high", description=""):
    name = (name or "").strip()
    role_a = (role_a or "").strip()
    role_b = (role_b or "").strip()
    if not name or not role_a or not role_b:
        raise ValueError("name, role_a and role_b are required")
    if role_a == role_b:
        raise ValueError("role_a and role_b must be different")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    if conn.execute("SELECT 1 FROM sod_rules WHERE name=?",
                    (name,)).fetchone():
        raise ValueError(f"rule already exists: {name}")
    cur = conn.execute(
        "INSERT INTO sod_rules (name, role_a, role_b, severity, description)"
        " VALUES (?,?,?,?,?)",
        (name, role_a, role_b, severity, description.strip()))
    conn.commit()
    dbmod.audit(conn, "sod_rule_added", name)
    return cur.lastrowid


def list_rules(conn):
    return conn.execute(
        "SELECT * FROM sod_rules ORDER BY severity, name").fetchall()


def delete_rule(conn, rule_id):
    if not conn.execute("SELECT 1 FROM sod_rules WHERE id=?",
                        (rule_id,)).fetchone():
        raise ValueError(f"rule not found: {rule_id}")
    conn.execute("DELETE FROM sod_rules WHERE id=?", (rule_id,))
    conn.commit()
    dbmod.audit(conn, "sod_rule_deleted", str(rule_id))


def find_conflicts(conn):
    """Every identity holding both roles of a rule via active grants."""
    conflicts = []
    for rule in list_rules(conn):
        rows = conn.execute(
            "SELECT i.id AS identity_id, i.username, i.full_name,"
            " i.department, i.status AS identity_status"
            " FROM identities i"
            " WHERE EXISTS (SELECT 1 FROM entitlements e"
            "   WHERE e.identity_id=i.id AND e.role=? AND e.status='active')"
            " AND EXISTS (SELECT 1 FROM entitlements e"
            "   WHERE e.identity_id=i.id AND e.role=? AND e.status='active')"
            " ORDER BY i.full_name", (rule["role_a"], rule["role_b"])).fetchall()
        for r in rows:
            conflicts.append({
                "rule_id": rule["id"], "rule": rule["name"],
                "role_a": rule["role_a"], "role_b": rule["role_b"],
                "severity": rule["severity"],
                "description": rule["description"],
                "identity_id": r["identity_id"], "username": r["username"],
                "full_name": r["full_name"], "department": r["department"],
                "identity_status": r["identity_status"],
            })
    order = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    conflicts.sort(key=lambda c: (order[c["severity"]], c["full_name"]))
    return conflicts


def conflicts_for_identity(conn, identity_id):
    return [c for c in find_conflicts(conn)
            if c["identity_id"] == identity_id]
