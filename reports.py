#!/usr/bin/env python3
"""Dashboard metrics and Markdown/CSV reports."""
import csv
import io
from datetime import date

import campaigns as camp
import entitlements as ent
import risk as riskmod
import sod


def _count(conn, sql, args=()):
    return conn.execute(sql, args).fetchone()[0]


def dashboard_stats(conn, today=None):
    today = today or date.today().isoformat()
    risks = riskmod.find_risks(conn, today)
    counts = riskmod.risk_counts(risks)
    active_ids = _count(
        conn, "SELECT COUNT(*) FROM identities WHERE status='active'")
    mfa_ids = _count(
        conn, "SELECT COUNT(*) FROM identities"
        " WHERE status='active' AND mfa_enabled=1")
    campaign_rows = []
    for c in camp.list_campaigns(conn):
        p = camp.progress(conn, c["id"])
        campaign_rows.append({**dict(c), **p,
                              "overdue": c["status"] == "active"
                              and c["due_date"] < today})
    return {
        "identities": _count(conn, "SELECT COUNT(*) FROM identities"),
        "active_identities": active_ids,
        "disabled_identities": _count(
            conn, "SELECT COUNT(*) FROM identities WHERE status='disabled'"),
        "systems": _count(conn, "SELECT COUNT(*) FROM systems"),
        "active_grants": _count(
            conn, "SELECT COUNT(*) FROM entitlements WHERE status='active'"),
        "revoked_grants": _count(
            conn, "SELECT COUNT(*) FROM entitlements WHERE status='revoked'"),
        "privileged_grants": _count(
            conn, "SELECT COUNT(*) FROM entitlements WHERE status='active'"
            " AND privilege IN ('privileged','admin')"),
        "orphan_grants": _count(
            conn, "SELECT COUNT(*) FROM entitlements WHERE status='active'"
            " AND identity_id IS NULL"),
        "mfa_coverage_pct": round(100 * mfa_ids / active_ids)
        if active_ids else 0,
        "campaigns": campaign_rows,
        "active_campaigns": sum(1 for c in campaign_rows
                                if c["status"] == "active"),
        "overdue_campaigns": sum(1 for c in campaign_rows if c["overdue"]),
        "pending_reviews": sum(c["pending"] for c in campaign_rows
                               if c["status"] == "active"),
        "sod_rules": _count(conn, "SELECT COUNT(*) FROM sod_rules"),
        "sod_conflicts": len(sod.find_conflicts(conn)),
        "risks": risks,
        "risk_counts": counts,
    }


def grants_csv(conn):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["grant_id", "username", "full_name", "department",
                     "account_name", "system", "role", "privilege",
                     "granted_date", "expiry_date", "status", "granted_by"])
    for g in ent.list_grants(conn):
        writer.writerow([g["id"], g["username"] or "", g["full_name"] or "",
                         g["department"] or "", g["account_name"],
                         g["system_name"], g["role"], g["privilege"],
                         g["granted_date"], g["expiry_date"] or "",
                         g["status"], g["granted_by"]])
    return out.getvalue()


def risks_csv(conn, today=None):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["type", "severity", "identity", "system", "detail"])
    for r in riskmod.find_risks(conn, today):
        writer.writerow([r["type"], r["severity"], r["identity"],
                         r["system"], r["detail"]])
    return out.getvalue()


def markdown_report(conn, today=None):
    today = today or date.today().isoformat()
    s = dashboard_stats(conn, today)
    lines = [
        "# Identity & Access Review Report",
        "",
        f"Generated: {today} · Defensive governance report for your own"
        " organisation. Demo data is invented (DEMO).",
        "",
        "## Summary",
        "",
        f"- Identities: {s['identities']} ({s['active_identities']} active,"
        f" {s['disabled_identities']} disabled)",
        f"- Systems: {s['systems']}",
        f"- Active grants: {s['active_grants']}"
        f" ({s['privileged_grants']} privileged/admin,"
        f" {s['orphan_grants']} orphan)",
        f"- MFA coverage (active users): {s['mfa_coverage_pct']}%",
        f"- SoD rules: {s['sod_rules']} · conflicts: {s['sod_conflicts']}",
        f"- Risk flags: {s['risk_counts']['total']}"
        f" (critical {s['risk_counts']['by_severity']['critical']},"
        f" high {s['risk_counts']['by_severity']['high']},"
        f" medium {s['risk_counts']['by_severity']['medium']})",
        f"- Active campaigns: {s['active_campaigns']}"
        f" ({s['overdue_campaigns']} overdue,"
        f" {s['pending_reviews']} pending reviews)",
        "",
        "## Risk flags",
        "",
    ]
    if s["risks"]:
        lines += ["| Severity | Type | Identity | Detail |",
                  "|---|---|---|---|"]
        for r in s["risks"]:
            lines.append(f"| {r['severity']} | {r['type']} | {r['identity']}"
                         f" | {r['detail']} |")
    else:
        lines.append("No risk flags. 🎉")
    lines += ["", "## Segregation-of-duties conflicts", ""]
    conflicts = sod.find_conflicts(conn)
    if conflicts:
        lines += ["| Severity | Rule | User | Roles |", "|---|---|---|---|"]
        for c in conflicts:
            lines.append(f"| {c['severity']} | {c['rule']} | {c['username']}"
                         f" | {c['role_a']} + {c['role_b']} |")
    else:
        lines.append("No SoD conflicts.")
    lines += ["", "## Review campaigns", ""]
    if s["campaigns"]:
        lines += ["| Campaign | Scope | Due | Status | Progress |",
                  "|---|---|---|---|---|"]
        for c in s["campaigns"]:
            lines.append(
                f"| {c['name']} | {c['scope']} | {c['due_date']}"
                f" | {c['status']} | {c['approved'] + c['revoked']}"
                f"/{c['total']} ({c['pct']}%) |")
    else:
        lines.append("No campaigns yet.")
    lines += ["", "---", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
