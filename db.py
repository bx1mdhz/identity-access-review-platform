#!/usr/bin/env python3
"""SQLite store for the Identity & Access Review Platform.

Tables: identities, systems, entitlements, campaigns, review_items,
sod_rules, audit_log. Defensive governance only: this tool records and
reviews access you already manage in your own organisation; it never
connects to, probes, or changes any external system.
"""
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "iarp.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    manager TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    last_login TEXT,
    created_at TEXT NOT NULL DEFAULT (date('now'))
);
CREATE TABLE IF NOT EXISTS systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL DEFAULT 'medium'
        CHECK (criticality IN ('low','medium','high','critical')),
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS entitlements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identity_id INTEGER REFERENCES identities(id),
    account_name TEXT NOT NULL DEFAULT '',
    system_id INTEGER NOT NULL REFERENCES systems(id),
    role TEXT NOT NULL,
    privilege TEXT NOT NULL DEFAULT 'standard'
        CHECK (privilege IN ('standard','privileged','admin')),
    granted_date TEXT NOT NULL,
    expiry_date TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
    granted_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'all',
    due_date TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('draft','active','completed')),
    created_at TEXT NOT NULL DEFAULT (date('now'))
);
CREATE TABLE IF NOT EXISTS review_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id),
    entitlement_id INTEGER NOT NULL REFERENCES entitlements(id),
    reviewer TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL DEFAULT 'pending'
        CHECK (decision IN ('pending','approved','revoked')),
    comment TEXT NOT NULL DEFAULT '',
    decided_at TEXT,
    UNIQUE (campaign_id, entitlement_id)
);
CREATE TABLE IF NOT EXISTS sod_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    role_a TEXT NOT NULL,
    role_b TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'high'
        CHECK (severity IN ('low','medium','high','critical')),
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""

TABLES = ("identities", "systems", "entitlements", "campaigns",
          "review_items", "sod_rules", "audit_log")


def db_path(path=None):
    return path or os.environ.get("IARP_DB") or DEFAULT_DB


def get_db(path=None):
    conn = sqlite3.connect(db_path(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    init_db(conn)
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def clear_all(conn):
    for table in ("review_items", "campaigns", "entitlements", "sod_rules",
                  "identities", "systems", "audit_log"):
        conn.execute(f"DELETE FROM {table}")
    conn.commit()


def audit(conn, action, detail="", actor=""):
    conn.execute(
        "INSERT INTO audit_log (action, detail, actor) VALUES (?,?,?)",
        (action, detail, actor))
    conn.commit()


def recent_audit(conn, limit=20):
    return conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
        (limit,)).fetchall()
