#!/usr/bin/env python3
"""Tests for the Identity & Access Review Platform."""
import os
import sys
from datetime import date, timedelta

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import campaigns as camp
import cli
import db as dbmod
import demo_data
import entitlements as ent
import identities as ident
import reports as rep
import risk as riskmod
import sod

TODAY = date.today().isoformat()


def days_ago(n):
    return (date.today() - timedelta(days=n)).isoformat()


def in_days(n):
    return (date.today() + timedelta(days=n)).isoformat()


@pytest.fixture()
def conn(tmp_path):
    c = dbmod.get_db(str(tmp_path / "test.db"))
    yield c
    c.close()


@pytest.fixture()
def demo(conn):
    demo_data.load_demo(conn)
    return conn


@pytest.fixture()
def basic(conn):
    """One system, two users (one MFA, one not), a few grants."""
    erp = ident.add_system(conn, "ERP", "Boss", "critical")
    sara = ident.add_identity(conn, "sara", "Sara Test", "sara@x.example",
                              "Finance", "Boss", "active", True, TODAY)
    omar = ident.add_identity(conn, "omar", "Omar Test", "omar@x.example",
                              "Finance", "Boss", "active", False, TODAY)
    return conn, erp, sara, omar


# ---------------------------------------------------------------------------
# Identities & systems
# ---------------------------------------------------------------------------

def test_add_and_get_identity(basic):
    conn, erp, sara, omar = basic
    row = ident.get_identity(conn, sara)
    assert row["username"] == "sara" and row["mfa_enabled"] == 1
    assert ident.get_identity_by_username(conn, "omar")["id"] == omar


def test_duplicate_username_rejected(basic):
    conn, *_ = basic
    with pytest.raises(ValueError):
        ident.add_identity(conn, "sara", "Other Sara")


def test_bad_username_rejected(conn):
    with pytest.raises(ValueError):
        ident.add_identity(conn, "bad name!", "Bad")


def test_bad_status_and_email_rejected(conn):
    with pytest.raises(ValueError):
        ident.add_identity(conn, "ok.user", "Ok", status="gone")
    with pytest.raises(ValueError):
        ident.add_identity(conn, "ok.user", "Ok", email="no-at-sign")


def test_bad_last_login_rejected(conn):
    with pytest.raises(ValueError):
        ident.add_identity(conn, "ok.user", "Ok", last_login="yesterday")


def test_list_identities_filters(demo):
    assert len(ident.list_identities(demo)) == 12
    assert len(ident.list_identities(demo, status="disabled")) == 1
    assert len(ident.list_identities(demo, department="Finance")) == 4
    assert len(ident.list_identities(demo, search="sara")) == 1
    assert "Finance" in ident.departments(demo)


def test_disable_and_mfa_toggle(basic):
    conn, erp, sara, omar = basic
    ident.set_identity_status(conn, omar, "disabled")
    assert ident.get_identity(conn, omar)["status"] == "disabled"
    ident.set_mfa(conn, omar, True)
    assert ident.get_identity(conn, omar)["mfa_enabled"] == 1
    with pytest.raises(ValueError):
        ident.set_identity_status(conn, 9999, "active")
    with pytest.raises(ValueError):
        ident.set_mfa(conn, 9999, True)


def test_record_login(basic):
    conn, erp, sara, omar = basic
    ident.record_login(conn, omar, days_ago(1))
    assert ident.get_identity(conn, omar)["last_login"] == days_ago(1)


def test_systems_crud_and_counts(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    systems = ident.list_systems(conn)
    assert systems[0]["name"] == "ERP"
    assert systems[0]["active_grants"] == 1
    with pytest.raises(ValueError):
        ident.add_system(conn, "ERP")
    with pytest.raises(ValueError):
        ident.add_system(conn, "New", criticality="extreme")


# ---------------------------------------------------------------------------
# Entitlements
# ---------------------------------------------------------------------------

def test_grant_and_list(basic):
    conn, erp, sara, omar = basic
    gid = ent.grant(conn, erp, "approve-payment", identity_id=sara,
                    privilege="privileged", granted_date=days_ago(10),
                    expiry_date=in_days(30), granted_by="Boss")
    row = ent.get_grant(conn, gid)
    assert row["username"] == "sara" and row["system_name"] == "ERP"
    assert len(ent.list_grants(conn, privilege="privileged")) == 1
    assert len(ent.list_grants(conn, department="Finance")) == 1


def test_duplicate_active_grant_rejected(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "invoice-view", identity_id=sara)


def test_grant_validation(basic):
    conn, erp, sara, omar = basic
    with pytest.raises(ValueError):
        ent.grant(conn, 9999, "role", identity_id=sara)
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "role", identity_id=9999)
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "", identity_id=sara)
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "role", identity_id=sara, privilege="god")
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "role", identity_id=sara,
                  granted_date=TODAY, expiry_date=days_ago(1))


def test_orphan_grant_needs_account_name(basic):
    conn, erp, sara, omar = basic
    with pytest.raises(ValueError):
        ent.grant(conn, erp, "server-admin", privilege="admin")
    gid = ent.grant(conn, erp, "server-admin", account_name="svc-x",
                    privilege="admin")
    assert ent.get_grant(conn, gid)["identity_id"] is None


def test_revoke_grant(basic):
    conn, erp, sara, omar = basic
    gid = ent.grant(conn, erp, "invoice-view", identity_id=sara)
    ent.revoke(conn, gid, actor="Boss")
    assert ent.get_grant(conn, gid)["status"] == "revoked"
    with pytest.raises(ValueError):
        ent.revoke(conn, gid)
    with pytest.raises(ValueError):
        ent.revoke(conn, 9999)


def test_is_expired(basic):
    conn, erp, sara, omar = basic
    gid = ent.grant(conn, erp, "temp", identity_id=sara,
                    granted_date=days_ago(40), expiry_date=days_ago(1))
    assert ent.is_expired(ent.get_grant(conn, gid), TODAY)
    gid2 = ent.grant(conn, erp, "perm", identity_id=sara)
    assert not ent.is_expired(ent.get_grant(conn, gid2), TODAY)


# ---------------------------------------------------------------------------
# SoD rules & conflicts
# ---------------------------------------------------------------------------

def test_sod_conflict_detected(basic):
    conn, erp, sara, omar = basic
    sod.add_rule(conn, "Vendor fraud", "create-vendor", "approve-payment",
                 "critical")
    ent.grant(conn, erp, "create-vendor", identity_id=sara,
              privilege="privileged")
    assert sod.find_conflicts(conn) == []
    ent.grant(conn, erp, "approve-payment", identity_id=sara,
              privilege="privileged")
    conflicts = sod.find_conflicts(conn)
    assert len(conflicts) == 1
    assert conflicts[0]["username"] == "sara"
    assert conflicts[0]["severity"] == "critical"
    assert len(sod.conflicts_for_identity(conn, sara)) == 1
    assert sod.conflicts_for_identity(conn, omar) == []


def test_sod_conflict_gone_after_revoke(basic):
    conn, erp, sara, omar = basic
    sod.add_rule(conn, "R", "a-role", "b-role")
    ent.grant(conn, erp, "a-role", identity_id=sara)
    gid = ent.grant(conn, erp, "b-role", identity_id=sara)
    assert len(sod.find_conflicts(conn)) == 1
    ent.revoke(conn, gid)
    assert sod.find_conflicts(conn) == []


def test_sod_rule_validation(conn):
    with pytest.raises(ValueError):
        sod.add_rule(conn, "R", "same", "same")
    with pytest.raises(ValueError):
        sod.add_rule(conn, "R", "a", "b", severity="extreme")
    sod.add_rule(conn, "R", "a", "b")
    with pytest.raises(ValueError):
        sod.add_rule(conn, "R", "c", "d")
    with pytest.raises(ValueError):
        sod.delete_rule(conn, 9999)


def test_demo_conflicts(demo):
    conflicts = sod.find_conflicts(demo)
    users = {c["username"] for c in conflicts}
    # Sara: create-vendor+approve-payment; Omar: create+approve payment;
    # Youssef: code-deploy+change-approve.
    assert users == {"sara.bennani", "omar.idrissi", "youssef.amrani"}
    assert len(conflicts) == 3


# ---------------------------------------------------------------------------
# Risk flags
# ---------------------------------------------------------------------------

def test_risk_privileged_without_mfa(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "admin-role", identity_id=omar, privilege="admin")
    ent.grant(conn, erp, "admin-role-2", identity_id=sara, privilege="admin")
    risks = [r for r in riskmod.find_risks(conn, TODAY)
             if r["type"] == "privileged_without_mfa"]
    assert len(risks) == 1 and risks[0]["identity"] == "omar"


def test_risk_dormant_account(basic):
    conn, erp, sara, omar = basic
    ident.record_login(conn, omar, days_ago(120))
    ent.grant(conn, erp, "invoice-view", identity_id=omar)
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    risks = [r for r in riskmod.find_risks(conn, TODAY)
             if r["type"] == "dormant_account"]
    assert len(risks) == 1 and risks[0]["identity"] == "omar"


def test_risk_never_logged_in_is_dormant(conn):
    sys_id = ident.add_system(conn, "App")
    uid = ident.add_identity(conn, "new.user", "New User")
    ent.grant(conn, sys_id, "user", identity_id=uid)
    types = {r["type"] for r in riskmod.find_risks(conn, TODAY)}
    assert "dormant_account" in types


def test_risk_expired_disabled_orphan(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "temp", identity_id=sara,
              granted_date=days_ago(60), expiry_date=days_ago(2))
    ent.grant(conn, erp, "invoice-view", identity_id=omar)
    ident.set_identity_status(conn, omar, "disabled")
    ent.grant(conn, erp, "server-admin", account_name="svc-old",
              privilege="admin")
    by_type = riskmod.risk_counts(riskmod.find_risks(conn, TODAY))["by_type"]
    assert by_type["expired_grant_active"] == 1
    assert by_type["disabled_with_grants"] == 1
    assert by_type["orphan_grant"] == 1


def test_demo_risks_cover_all_types(demo):
    counts = riskmod.risk_counts(riskmod.find_risks(demo, TODAY))
    for kind in riskmod.FLAG_TYPES:
        assert counts["by_type"][kind] >= 1, kind
    assert counts["by_severity"]["critical"] >= 1
    assert counts["total"] == sum(counts["by_type"].values())


def test_clean_setup_has_no_risks(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    assert riskmod.find_risks(conn, TODAY) == []


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

def test_campaign_scope_all_and_privileged(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    ent.grant(conn, erp, "approve-payment", identity_id=sara,
              privilege="privileged")
    ent.grant(conn, erp, "crm-user", identity_id=omar)
    c_all = camp.create_campaign(conn, "All", "all", in_days(7))
    assert camp.progress(conn, c_all)["total"] == 3
    c_priv = camp.create_campaign(conn, "Priv", "privileged", in_days(7))
    assert camp.progress(conn, c_priv)["total"] == 1


def test_campaign_scope_department_and_system(basic):
    conn, erp, sara, omar = basic
    crm = ident.add_system(conn, "CRM")
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    ent.grant(conn, crm, "crm-user", identity_id=omar)
    c_dept = camp.create_campaign(conn, "Fin", "department:Finance",
                                  in_days(7))
    assert camp.progress(conn, c_dept)["total"] == 2
    c_sys = camp.create_campaign(conn, "ERP only", "system:ERP", in_days(7))
    assert camp.progress(conn, c_sys)["total"] == 1
    with pytest.raises(ValueError):
        camp.create_campaign(conn, "Bad", "system:Nope", in_days(7))
    with pytest.raises(ValueError):
        camp.create_campaign(conn, "Bad", "everything", in_days(7))


def test_campaign_default_reviewer_is_manager(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    cid = camp.create_campaign(conn, "Q", "all", in_days(7))
    assert camp.campaign_items(conn, cid)[0]["reviewer"] == "Boss"


def test_campaign_decide_approve_and_revoke(basic):
    conn, erp, sara, omar = basic
    g1 = ent.grant(conn, erp, "invoice-view", identity_id=sara)
    g2 = ent.grant(conn, erp, "approve-payment", identity_id=omar,
                   privilege="privileged")
    cid = camp.create_campaign(conn, "Q", "all", in_days(7))
    items = {i["entitlement_id"]: i for i in camp.campaign_items(conn, cid)}
    camp.decide(conn, items[g1]["id"], "approved", reviewer="Boss")
    camp.decide(conn, items[g2]["id"], "revoked", reviewer="Boss",
                comment="No longer needed")
    assert ent.get_grant(conn, g1)["status"] == "active"
    assert ent.get_grant(conn, g2)["status"] == "revoked"
    p = camp.progress(conn, cid)
    assert p == {"total": 2, "approved": 1, "revoked": 1,
                 "pending": 0, "pct": 100}


def test_campaign_decide_validation(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    cid = camp.create_campaign(conn, "Q", "all", in_days(7))
    item = camp.campaign_items(conn, cid)[0]
    with pytest.raises(ValueError):
        camp.decide(conn, item["id"], "maybe")
    with pytest.raises(ValueError):
        camp.decide(conn, 9999, "approved")
    camp.decide(conn, item["id"], "approved")
    with pytest.raises(ValueError):
        camp.decide(conn, item["id"], "approved")


def test_campaign_complete_rules(basic):
    conn, erp, sara, omar = basic
    ent.grant(conn, erp, "invoice-view", identity_id=sara)
    cid = camp.create_campaign(conn, "Q", "all", in_days(7))
    with pytest.raises(ValueError):
        camp.complete_campaign(conn, cid)
    camp.complete_campaign(conn, cid, force=True)
    assert camp.get_campaign(conn, cid)["status"] == "completed"
    with pytest.raises(ValueError):
        camp.complete_campaign(conn, cid)


def test_campaign_overdue(basic):
    conn, erp, sara, omar = basic
    camp.create_campaign(conn, "Late", "all", days_ago(1))
    camp.create_campaign(conn, "On time", "all", in_days(5))
    overdue = camp.overdue_campaigns(conn, TODAY)
    assert [c["name"] for c in overdue] == ["Late"]


def test_demo_campaigns(demo):
    campaigns = camp.list_campaigns(demo)
    assert len(campaigns) == 2
    by_name = {c["name"]: c for c in campaigns}
    priv = by_name["Quarterly privileged access review"]
    p = camp.progress(demo, priv["id"])
    assert p["approved"] == 4 and p["pending"] > 0
    fin = by_name["Finance access review (DEMO)"]
    assert fin["status"] == "completed"
    assert camp.progress(demo, fin["id"])["pending"] == 0
    assert camp.progress(demo, fin["id"])["revoked"] == 1


# ---------------------------------------------------------------------------
# Reports & dashboard
# ---------------------------------------------------------------------------

def test_dashboard_stats_demo(demo):
    s = rep.dashboard_stats(demo, TODAY)
    assert s["identities"] == 12 and s["systems"] == 6
    assert s["disabled_identities"] == 1
    assert s["orphan_grants"] == 2
    assert s["sod_conflicts"] == 3
    assert 0 < s["mfa_coverage_pct"] < 100
    assert s["active_campaigns"] == 1
    assert s["pending_reviews"] > 0


def test_markdown_report(demo):
    text = rep.markdown_report(demo, TODAY)
    assert "# Identity & Access Review Report" in text
    assert "sara.bennani" in text
    assert "create-vendor" in text
    assert "Quarterly privileged access review" in text
    assert "BY: KADIM Mohamed" in text


def test_csv_reports(demo):
    grants = rep.grants_csv(demo)
    lines = grants.strip().splitlines()
    assert lines[0].startswith("grant_id,username")
    assert len(lines) == 1 + 31  # header + all demo grants
    risks = rep.risks_csv(demo, TODAY)
    assert risks.splitlines()[0] == "type,severity,identity,system,detail"
    assert "orphan_grant" in risks


def test_demo_load_is_idempotent(demo):
    info = demo_data.load_demo(demo)
    assert info["identities"] == 12
    assert len(ident.list_identities(demo)) == 12


def test_audit_log_written(basic):
    conn, erp, sara, omar = basic
    actions = {a["action"] for a in dbmod.recent_audit(conn)}
    assert "identity_added" in actions and "system_added" in actions


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_demo_stats_conflicts(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "init", "--demo"]) == 0
    assert "DEMO loaded" in capsys.readouterr().out
    assert cli.main(["--db", db, "stats"]) == 0
    assert "Identities: 12" in capsys.readouterr().out
    assert cli.main(["--db", db, "conflicts"]) == 0
    assert "sara.bennani" in capsys.readouterr().out
    assert cli.main(["--db", db, "risks"]) == 0
    assert "orphan_grant" in capsys.readouterr().out


def test_cli_report_file(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    out = tmp_path / "report.md"
    cli.main(["--db", db, "init", "--demo"])
    assert cli.main(["--db", db, "report", "--output", str(out)]) == 0
    assert "Access Review Report" in out.read_text()
    assert cli.main(["--db", db, "report", "--csv"]) == 0
    assert "grant_id,username" in capsys.readouterr().out


def test_cli_add_and_grant_flow(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "add-system", "ERP",
                     "--criticality", "high"]) == 0
    assert cli.main(["--db", db, "add-identity", "sara", "Sara Test",
                     "--department", "Finance", "--mfa"]) == 0
    assert cli.main(["--db", db, "grant", "ERP", "approve-payment",
                     "--user", "sara", "--privilege", "privileged"]) == 0
    assert cli.main(["--db", db, "list-grants"]) == 0
    assert "approve-payment" in capsys.readouterr().out
    assert cli.main(["--db", db, "create-campaign", "Q1",
                     "--scope", "privileged", "--due", in_days(7)]) == 0
    assert "1 review items" in capsys.readouterr().out


def test_cli_error_returns_1(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "grant", "Nope", "role",
                     "--user", "ghost"]) == 1
    assert "Error" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Flask UI
# ---------------------------------------------------------------------------

@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("IARP_DB", str(tmp_path / "web.db"))
    import app as webapp
    webapp.app.config["TESTING"] = True
    with webapp.app.test_client() as c:
        c.post("/demo")
        yield c


def test_flask_dashboard(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Identity" in r.data and b"KADIM Mohamed" in r.data
    assert b"Quarterly privileged" in r.data


@pytest.mark.parametrize("path", ["/identities", "/systems",
                                  "/entitlements", "/campaigns",
                                  "/conflicts", "/risks", "/reports"])
def test_flask_pages_ok(client, path):
    assert client.get(path).status_code == 200


def test_flask_identity_detail_and_404(client):
    r = client.get("/identities/1")
    assert r.status_code == 200 and b"Sara Bennani" in r.data
    assert client.get("/identities/9999").status_code == 404


def test_flask_campaign_detail(client):
    r = client.get("/campaigns/1")
    assert r.status_code == 200 and b"Approve" in r.data
    assert client.get("/campaigns/9999").status_code == 404


def test_flask_add_identity_and_grant(client):
    r = client.post("/identities", data={
        "username": "new.user", "full_name": "New User",
        "department": "IT", "status": "active"})
    assert r.status_code == 302
    assert b"New User" in client.get("/identities?q=new.user").data
    r = client.post("/entitlements", data={
        "identity_id": "", "account_name": "svc-new", "system_id": "1",
        "role": "report-view", "privilege": "standard"})
    assert r.status_code == 302
    assert b"svc-new" in client.get("/entitlements").data


def test_flask_decide_flow(client):
    page = client.get("/campaigns/1").data.decode()
    assert "pending" in page
    # Item ids in campaign 1 start after none; find a pending one via DB.
    conn = dbmod.get_db()
    item = camp.campaign_items(conn, 1, decision="pending")[0]
    conn.close()
    r = client.post(f"/campaigns/1/decide/{item['id']}", data={
        "decision": "approved", "reviewer": "Tester", "comment": "ok"})
    assert r.status_code == 302


def test_flask_report_downloads(client):
    md = client.get("/reports/markdown")
    assert md.status_code == 200 and b"Access Review Report" in md.data
    csv_r = client.get("/reports/grants.csv")
    assert csv_r.status_code == 200 and b"grant_id" in csv_r.data
    risks = client.get("/reports/risks.csv")
    assert risks.status_code == 200 and b"orphan_grant" in risks.data


def test_flask_conflicts_page_shows_demo_conflict(client):
    data = client.get("/conflicts").data
    assert b"create-vendor" in data and b"Sara Bennani" in data
