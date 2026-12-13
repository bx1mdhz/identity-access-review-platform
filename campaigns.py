#!/usr/bin/env python3
"""Access review campaigns and approve/revoke decisions.

Scope syntax:
  all                  every active grant
  privileged           active privileged/admin grants only
  department:<name>    active grants of identities in that department
  system:<name>        active grants on that system
"""
from datetime import date

import db as dbmod
import entitlements as ent

STATUSES = ("draft", "active", "completed")
DECISIONS = ("pending", "approved", "revoked")


def _scoped_grants(conn, scope):
    scope = (scope or "all").strip()
    if scope == "all":
        return ent.list_grants(conn, status="active")
    if scope == "privileged":
        return [g for g in ent.list_grants(conn, status="active")
                if g["privilege"] in ent.PRIVILEGED]
    if scope.startswith("department:"):
        dept = scope.split(":", 1)[1].strip()
        if not dept:
            raise ValueError("department scope needs a name: department:IT")
        return ent.list_grants(conn, status="active", department=dept)
    if scope.startswith("system:"):
        name = scope.split(":", 1)[1].strip()
        rows = [g for g in ent.list_grants(conn, status="active")
                if g["system_name"] == name]
        if not rows and not conn.execute(
                "SELECT 1 FROM systems WHERE name=?", (name,)).fetchone():
            raise ValueError(f"system not found: {name}")
        return rows
    raise ValueError(
        "scope must be all, privileged, department:<name> or system:<name>")


def create_campaign(conn, name, scope="all", due_date=None, reviewer=""):
    name = (name or "").strip()
    if not name:
        raise ValueError("campaign name is required")
    if not due_date:
        raise ValueError("due_date is required (YYYY-MM-DD)")
    try:
        due_date = date.fromisoformat(str(due_date)).isoformat()
    except ValueError:
        raise ValueError("due_date must be a date YYYY-MM-DD")
    grants = _scoped_grants(conn, scope)
    cur = conn.execute(
        "INSERT INTO campaigns (name, scope, due_date) VALUES (?,?,?)",
        (name, (scope or "all").strip(), due_date))
    campaign_id = cur.lastrowid
    for g in grants:
        # Default reviewer: the identity's manager when known.
        item_reviewer = reviewer.strip()
        if not item_reviewer and g["identity_id"]:
            row = conn.execute(
                "SELECT manager FROM identities WHERE id=?",
                (g["identity_id"],)).fetchone()
            item_reviewer = row["manager"] if row else ""
        conn.execute(
            "INSERT INTO review_items (campaign_id, entitlement_id, reviewer)"
            " VALUES (?,?,?)", (campaign_id, g["id"], item_reviewer))
    conn.commit()
    dbmod.audit(conn, "campaign_created",
                f"{name} ({len(grants)} items)", reviewer)
    return campaign_id


def get_campaign(conn, campaign_id):
    return conn.execute("SELECT * FROM campaigns WHERE id=?",
                        (campaign_id,)).fetchone()


def list_campaigns(conn, status=None):
    sql = ("SELECT c.*, COUNT(r.id) AS item_count,"
           " SUM(CASE WHEN r.decision<>'pending' THEN 1 ELSE 0 END)"
           " AS decided_count FROM campaigns c"
           " LEFT JOIN review_items r ON r.campaign_id=c.id")
    args = []
    if status:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        sql += " WHERE c.status=?"
        args.append(status)
    sql += " GROUP BY c.id ORDER BY c.due_date, c.id"
    return conn.execute(sql, args).fetchall()


def campaign_items(conn, campaign_id, decision=None):
    sql = ("SELECT r.*, e.role, e.privilege, e.granted_date, e.expiry_date,"
           " e.status AS grant_status, e.account_name, s.name AS system_name,"
           " i.username, i.full_name, i.department, i.status AS identity_status"
           " FROM review_items r"
           " JOIN entitlements e ON e.id=r.entitlement_id"
           " JOIN systems s ON s.id=e.system_id"
           " LEFT JOIN identities i ON i.id=e.identity_id"
           " WHERE r.campaign_id=?")
    args = [campaign_id]
    if decision:
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {DECISIONS}")
        sql += " AND r.decision=?"
        args.append(decision)
    sql += " ORDER BY r.decision, s.name, i.full_name, e.role"
    return conn.execute(sql, args).fetchall()


def progress(conn, campaign_id):
    row = conn.execute(
        "SELECT COUNT(*) AS total,"
        " SUM(CASE WHEN decision='approved' THEN 1 ELSE 0 END) AS approved,"
        " SUM(CASE WHEN decision='revoked' THEN 1 ELSE 0 END) AS revoked,"
        " SUM(CASE WHEN decision='pending' THEN 1 ELSE 0 END) AS pending"
        " FROM review_items WHERE campaign_id=?", (campaign_id,)).fetchone()
    total = row["total"] or 0
    approved = row["approved"] or 0
    revoked = row["revoked"] or 0
    pending = row["pending"] or 0
    pct = round(100 * (approved + revoked) / total) if total else 100
    return {"total": total, "approved": approved, "revoked": revoked,
            "pending": pending, "pct": pct}


def decide(conn, item_id, decision, reviewer="", comment="", today=None):
    """Approve keeps the grant; revoke also revokes the entitlement."""
    if decision not in ("approved", "revoked"):
        raise ValueError("decision must be approved or revoked")
    item = conn.execute("SELECT * FROM review_items WHERE id=?",
                        (item_id,)).fetchone()
    if not item:
        raise ValueError(f"review item not found: {item_id}")
    if item["decision"] != "pending":
        raise ValueError(f"item already decided: {item['decision']}")
    campaign = get_campaign(conn, item["campaign_id"])
    if campaign["status"] == "completed":
        raise ValueError("campaign is completed")
    today = today or date.today().isoformat()
    conn.execute(
        "UPDATE review_items SET decision=?, reviewer=?, comment=?,"
        " decided_at=? WHERE id=?",
        (decision, reviewer.strip() or item["reviewer"], comment.strip(),
         today, item_id))
    conn.commit()
    if decision == "revoked":
        grant = ent.get_grant(conn, item["entitlement_id"])
        if grant and grant["status"] == "active":
            ent.revoke(conn, item["entitlement_id"], actor=reviewer)
    dbmod.audit(conn, "review_decision",
                f"item {item_id} -> {decision}", reviewer)
    return item_id


def complete_campaign(conn, campaign_id, actor="", force=False):
    campaign = get_campaign(conn, campaign_id)
    if not campaign:
        raise ValueError(f"campaign not found: {campaign_id}")
    if campaign["status"] == "completed":
        raise ValueError("campaign already completed")
    p = progress(conn, campaign_id)
    if p["pending"] and not force:
        raise ValueError(
            f"{p['pending']} items still pending (use force to complete)")
    conn.execute("UPDATE campaigns SET status='completed' WHERE id=?",
                 (campaign_id,))
    conn.commit()
    dbmod.audit(conn, "campaign_completed", campaign["name"], actor)


def overdue_campaigns(conn, today=None):
    today = today or date.today().isoformat()
    return conn.execute(
        "SELECT * FROM campaigns WHERE status='active' AND due_date<?"
        " ORDER BY due_date", (today,)).fetchall()
