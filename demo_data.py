#!/usr/bin/env python3
"""Rich DEMO data — fictional Atlas IT Services, Agadir.

All people, systems and grants are invented. Dates are relative to
today so dormant/expired examples always show. The demo deliberately
contains problems to find: SoD conflicts, a dormant contractor, a
disabled leaver with grants, expired-but-active grants, orphan
accounts and privileged users without MFA.
"""
from datetime import date, timedelta

import campaigns as camp
import db as dbmod
import entitlements as ent
import identities as ident
import sod


def _d(days_ago):
    return (date.today() - timedelta(days=days_ago)).isoformat()


def _in(days):
    return (date.today() + timedelta(days=days)).isoformat()


# username, name, dept, manager, status, mfa, last_login_days_ago (None=never)
PEOPLE = [
    ("sara.bennani", "Sara Bennani", "Finance", "Karim El Fassi",
     "active", True, 1),
    ("omar.idrissi", "Omar Idrissi", "Finance", "Karim El Fassi",
     "active", False, 2),
    ("karim.elfassi", "Karim El Fassi", "Finance", "Director",
     "active", True, 0),
    ("youssef.amrani", "Youssef Amrani", "IT", "Lina Haddad",
     "active", False, 1),
    ("lina.haddad", "Lina Haddad", "IT", "Director", "active", True, 0),
    ("mehdi.tazi", "Mehdi Tazi", "IT", "Lina Haddad", "active", True, 3),
    ("nour.alaoui", "Nour Alaoui", "HR", "Director", "active", True, 1),
    ("hamza.bouzid", "Hamza Bouzid", "Sales", "Director",
     "active", False, 5),
    ("salma.raji", "Salma Raji", "Sales", "Director", "active", True, 2),
    ("contractor.rayan", "Rayan (contractor)", "IT", "Lina Haddad",
     "active", False, 214),
    ("ex.employee", "Former Employee (DEMO)", "Finance", "Karim El Fassi",
     "disabled", False, 160),
    ("intern.aya", "Aya Intern (DEMO)", "IT", "Mehdi Tazi",
     "active", False, None),
]

SYSTEMS = [
    ("ERP Finance", "Karim El Fassi", "critical", "Accounting and payments"),
    ("HR Portal", "Nour Alaoui", "high", "Payroll and employee records"),
    ("CRM", "Salma Raji", "medium", "Customer database"),
    ("Production Servers", "Lina Haddad", "critical", "Live infrastructure"),
    ("VPN Gateway", "Lina Haddad", "high", "Remote access"),
    ("Email & Drive", "Mehdi Tazi", "medium", "Mail and shared files"),
]

# username|None, account_name, system, role, privilege, granted_ago, expiry_in|None
GRANTS = [
    # Finance — Sara holds a classic SoD conflict.
    ("sara.bennani", "", "ERP Finance", "create-vendor", "privileged", 300, None),
    ("sara.bennani", "", "ERP Finance", "approve-payment", "privileged", 120, None),
    ("sara.bennani", "", "ERP Finance", "invoice-view", "standard", 300, None),
    ("omar.idrissi", "", "ERP Finance", "create-payment", "privileged", 200, None),
    ("omar.idrissi", "", "ERP Finance", "approve-payment", "privileged", 90, None),
    ("karim.elfassi", "", "ERP Finance", "finance-admin", "admin", 400, None),
    ("karim.elfassi", "", "ERP Finance", "approve-payment", "privileged", 400, None),
    ("ex.employee", "", "ERP Finance", "create-payment", "privileged", 500, None),
    ("ex.employee", "", "Email & Drive", "mailbox", "standard", 500, None),
    ("ex.employee", "", "VPN Gateway", "vpn-user", "standard", 500, None),
    # IT — Youssef can deploy and approve his own changes; no MFA.
    ("youssef.amrani", "", "Production Servers", "code-deploy", "privileged", 180, None),
    ("youssef.amrani", "", "Production Servers", "change-approve", "privileged", 60, None),
    ("youssef.amrani", "", "Production Servers", "server-admin", "admin", 180, None),
    ("lina.haddad", "", "Production Servers", "server-admin", "admin", 600, None),
    ("lina.haddad", "", "VPN Gateway", "vpn-admin", "admin", 600, None),
    ("mehdi.tazi", "", "VPN Gateway", "vpn-admin", "privileged", 250, None),
    ("mehdi.tazi", "", "Email & Drive", "drive-admin", "privileged", 250, None),
    ("contractor.rayan", "", "Production Servers", "server-admin", "admin", 240, -30),
    ("contractor.rayan", "", "VPN Gateway", "vpn-user", "standard", 240, -30),
    ("intern.aya", "", "Email & Drive", "mailbox", "standard", 20, 40),
    ("intern.aya", "", "Production Servers", "log-view", "standard", 20, -5),
    # HR / Sales
    ("nour.alaoui", "", "HR Portal", "hr-admin", "admin", 350, None),
    ("nour.alaoui", "", "HR Portal", "payroll-approve", "privileged", 350, None),
    ("sara.bennani", "", "HR Portal", "payroll-prepare", "privileged", 100, None),
    ("hamza.bouzid", "", "CRM", "crm-export", "privileged", 150, None),
    ("hamza.bouzid", "", "CRM", "crm-user", "standard", 150, None),
    ("salma.raji", "", "CRM", "crm-admin", "admin", 320, None),
    ("salma.raji", "", "Email & Drive", "mailbox", "standard", 320, None),
    ("hamza.bouzid", "", "Email & Drive", "mailbox", "standard", 150, None),
    # Orphan accounts — no owner identity.
    (None, "svc-backup", "Production Servers", "server-admin", "admin", 700, None),
    (None, "old-test-account", "CRM", "crm-admin", "admin", 800, -90),
]

RULES = [
    ("Vendor + payment fraud", "create-vendor", "approve-payment",
     "critical", "One person must not create a vendor and approve payments."),
    ("Payment maker-checker", "create-payment", "approve-payment",
     "high", "The person who creates a payment must not approve it."),
    ("Deploy + self-approve", "code-deploy", "change-approve",
     "high", "Developers must not approve their own production changes."),
    ("Payroll maker-checker", "payroll-prepare", "payroll-approve",
     "critical", "Payroll preparation and approval must be separated."),
]


def load_demo(conn):
    dbmod.clear_all(conn)
    ids = {}
    for username, name, dept, manager, status, mfa, last in PEOPLE:
        ids[username] = ident.add_identity(
            conn, username, name, f"{username}@atlas-demo.example", dept,
            manager, status, mfa, _d(last) if last is not None else None)
    systems = {name: ident.add_system(conn, name, owner, crit, desc)
               for name, owner, crit, desc in SYSTEMS}
    for username, account, system, role, priv, granted, expiry in GRANTS:
        ent.grant(conn, systems[system], role,
                  identity_id=ids[username] if username else None,
                  account_name=account, privilege=priv,
                  granted_date=_d(granted),
                  expiry_date=_in(expiry) if expiry is not None else None,
                  granted_by="DEMO seed")
    for name, a, b, sev, desc in RULES:
        sod.add_rule(conn, name, a, b, sev, desc)

    # Campaign 1: privileged access review, in progress.
    c1 = camp.create_campaign(conn, "Quarterly privileged access review",
                              "privileged", _in(14))
    items = camp.campaign_items(conn, c1)
    approved = 0
    for item in items:
        if approved < 4 and item["username"] in (
                "karim.elfassi", "lina.haddad", "nour.alaoui", "salma.raji"):
            camp.decide(conn, item["id"], "approved",
                        reviewer="Lina Haddad", comment="Still needed (DEMO)")
            approved += 1
    # Campaign 2: Finance review, finished (one revoke: invoice-view dup).
    c2 = camp.create_campaign(conn, "Finance access review (DEMO)",
                              "department:Finance", _d(7))
    for item in camp.campaign_items(conn, c2):
        if item["role"] == "invoice-view":
            camp.decide(conn, item["id"], "revoked",
                        reviewer="Karim El Fassi",
                        comment="Covered by other role (DEMO)")
        else:
            camp.decide(conn, item["id"], "approved",
                        reviewer="Karim El Fassi", comment="Checked (DEMO)")
    camp.complete_campaign(conn, c2, actor="Karim El Fassi")
    dbmod.audit(conn, "demo_loaded", "Atlas IT Services (DEMO)")
    return {"identities": len(PEOPLE), "systems": len(SYSTEMS),
            "grants": len(GRANTS), "rules": len(RULES), "campaigns": 2}
