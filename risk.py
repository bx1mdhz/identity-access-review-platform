#!/usr/bin/env python3
"""Risk flags over identities and grants (defensive governance checks).

Flag types:
  dormant_account        active identity, no login for 90+ days (or never),
                         still holding active grants
  privileged_without_mfa privileged/admin grant, MFA off
  expired_grant_active   expiry date passed but grant still active
  disabled_with_grants   disabled identity still holding active grants
  orphan_grant           active grant with no linked identity/owner
  sod_conflict           identity holds both roles of an SoD rule
"""
from datetime import date, timedelta

import entitlements as ent
import sod

DORMANT_DAYS = 90
FLAG_TYPES = ("dormant_account", "privileged_without_mfa",
              "expired_grant_active", "disabled_with_grants",
              "orphan_grant", "sod_conflict")


def _flag(kind, severity, identity, detail, grant_id=None, system=""):
    return {"type": kind, "severity": severity, "identity": identity,
            "detail": detail, "grant_id": grant_id, "system": system}


def _who(g):
    return g["username"] or g["account_name"] or "(orphan)"


def find_risks(conn, today=None, dormant_days=DORMANT_DAYS):
    today = today or date.today().isoformat()
    cutoff = (date.fromisoformat(today)
              - timedelta(days=dormant_days)).isoformat()
    risks = []
    grants = ent.list_grants(conn, status="active")

    # Dormant: one flag per identity (not per grant).
    dormant = {}
    for g in grants:
        if g["identity_id"] and g["identity_status"] == "active":
            if not g["last_login"] or g["last_login"] < cutoff:
                dormant.setdefault(g["identity_id"], g)
    for g in dormant.values():
        last = g["last_login"] or "never"
        risks.append(_flag(
            "dormant_account", "medium", _who(g),
            f"{g['full_name']} last login {last} (>{dormant_days} days)"
            " but still has active grants"))

    for g in grants:
        if g["privilege"] in ent.PRIVILEGED and g["identity_id"] \
                and not g["mfa_enabled"]:
            risks.append(_flag(
                "privileged_without_mfa", "high", _who(g),
                f"{g['privilege']} role '{g['role']}' on {g['system_name']}"
                " without MFA", g["id"], g["system_name"]))
        if ent.is_expired(g, today):
            risks.append(_flag(
                "expired_grant_active", "high", _who(g),
                f"role '{g['role']}' on {g['system_name']} expired"
                f" {g['expiry_date']} but is still active",
                g["id"], g["system_name"]))
        if g["identity_id"] and g["identity_status"] == "disabled":
            risks.append(_flag(
                "disabled_with_grants", "critical", _who(g),
                f"disabled user still has '{g['role']}'"
                f" on {g['system_name']}", g["id"], g["system_name"]))
        if not g["identity_id"]:
            risks.append(_flag(
                "orphan_grant", "high", _who(g),
                f"account '{g['account_name']}' has '{g['role']}'"
                f" on {g['system_name']} with no known owner",
                g["id"], g["system_name"]))

    for c in sod.find_conflicts(conn):
        risks.append(_flag(
            "sod_conflict", c["severity"], c["username"],
            f"{c['full_name']} holds both '{c['role_a']}' and"
            f" '{c['role_b']}' ({c['rule']})"))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    risks.sort(key=lambda r: (order[r["severity"]], r["type"], r["identity"]))
    return risks


def risk_counts(risks):
    by_type = {t: 0 for t in FLAG_TYPES}
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in risks:
        by_type[r["type"]] = by_type.get(r["type"], 0) + 1
        by_severity[r["severity"]] += 1
    return {"by_type": by_type, "by_severity": by_severity,
            "total": len(risks)}
