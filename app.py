#!/usr/bin/env python3
"""Flask web UI for the Identity & Access Review Platform — port 3131.

Pages: Dashboard · Identities · Systems · Entitlements · Campaigns ·
SoD Conflicts · Risk Flags · Reports.
"""
from datetime import date

from flask import (Flask, Response, abort, redirect, render_template,
                   request, url_for)

import campaigns as camp
import db as dbmod
import demo_data
import entitlements as ent
import identities as ident
import reports as rep
import risk as riskmod
import sod

app = Flask(__name__)


def conn():
    return dbmod.get_db()


def today():
    return date.today().isoformat()


@app.route("/")
def dashboard():
    with conn() as c:
        stats = rep.dashboard_stats(c, today())
        audit = dbmod.recent_audit(c, 10)
    return render_template("dashboard.html", stats=stats, audit=audit,
                           today=today())


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c)
    return redirect(url_for("dashboard"))


# ---------------------------------------------------------------------------
# Identities
# ---------------------------------------------------------------------------

@app.route("/identities", methods=["GET", "POST"])
def identity_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                ident.add_identity(
                    c, request.form.get("username", ""),
                    request.form.get("full_name", ""),
                    request.form.get("email", ""),
                    request.form.get("department", ""),
                    request.form.get("manager", ""),
                    request.form.get("status", "active"),
                    request.form.get("mfa_enabled") == "on",
                    request.form.get("last_login") or None)
                return redirect(url_for("identity_list"))
            except ValueError as exc:
                error = str(exc)
        status = request.args.get("status") or None
        department = request.args.get("department") or None
        search = request.args.get("q") or None
        try:
            people = ident.list_identities(c, status, department, search)
        except ValueError as exc:
            people, error = [], str(exc)
        departments = ident.departments(c)
        grant_counts = {r["identity_id"]: r["n"] for r in c.execute(
            "SELECT identity_id, COUNT(*) AS n FROM entitlements"
            " WHERE status='active' AND identity_id IS NOT NULL"
            " GROUP BY identity_id")}
    return render_template("identities.html", people=people, error=error,
                           status=status, department=department, q=search,
                           departments=departments,
                           grant_counts=grant_counts)


@app.route("/identities/<int:identity_id>")
def identity_detail(identity_id):
    with conn() as c:
        person = ident.get_identity(c, identity_id)
        if not person:
            abort(404)
        grants = ident.identity_grants(c, identity_id)
        conflicts = sod.conflicts_for_identity(c, identity_id)
        risks = [r for r in riskmod.find_risks(c, today())
                 if r["identity"] == person["username"]]
    return render_template("identity_detail.html", person=person,
                           grants=grants, conflicts=conflicts, risks=risks,
                           today=today())


@app.route("/identities/<int:identity_id>/status", methods=["POST"])
def identity_status(identity_id):
    with conn() as c:
        try:
            ident.set_identity_status(
                c, identity_id, request.form.get("status", "active"))
        except ValueError:
            abort(400)
    return redirect(url_for("identity_detail", identity_id=identity_id))


@app.route("/identities/<int:identity_id>/mfa", methods=["POST"])
def identity_mfa(identity_id):
    with conn() as c:
        person = ident.get_identity(c, identity_id)
        if not person:
            abort(404)
        ident.set_mfa(c, identity_id, not person["mfa_enabled"])
    return redirect(url_for("identity_detail", identity_id=identity_id))


# ---------------------------------------------------------------------------
# Systems & entitlements
# ---------------------------------------------------------------------------

@app.route("/systems", methods=["GET", "POST"])
def system_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                ident.add_system(c, request.form.get("name", ""),
                                 request.form.get("owner", ""),
                                 request.form.get("criticality", "medium"),
                                 request.form.get("description", ""))
                return redirect(url_for("system_list"))
            except ValueError as exc:
                error = str(exc)
        systems = ident.list_systems(c)
    return render_template("systems.html", systems=systems, error=error,
                           criticalities=ident.CRITICALITIES)


@app.route("/entitlements", methods=["GET", "POST"])
def entitlement_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                identity_id = request.form.get("identity_id") or None
                ent.grant(
                    c, int(request.form["system_id"]),
                    request.form.get("role", ""),
                    identity_id=int(identity_id) if identity_id else None,
                    account_name=request.form.get("account_name", ""),
                    privilege=request.form.get("privilege", "standard"),
                    granted_date=request.form.get("granted_date") or None,
                    expiry_date=request.form.get("expiry_date") or None,
                    granted_by=request.form.get("granted_by", ""))
                return redirect(url_for("entitlement_list"))
            except (ValueError, KeyError) as exc:
                error = str(exc)
        status = request.args.get("status") or None
        privilege = request.args.get("privilege") or None
        try:
            grants = ent.list_grants(c, status=status, privilege=privilege)
        except ValueError as exc:
            grants, error = [], str(exc)
        people = ident.list_identities(c)
        systems = ident.list_systems(c)
    return render_template("entitlements.html", grants=grants, error=error,
                           people=people, systems=systems, status=status,
                           privilege=privilege, privileges=ent.PRIVILEGES,
                           today=today())


@app.route("/entitlements/<int:grant_id>/revoke", methods=["POST"])
def entitlement_revoke(grant_id):
    with conn() as c:
        try:
            ent.revoke(c, grant_id, actor=request.form.get("actor", ""))
        except ValueError:
            abort(400)
    return redirect(request.referrer or url_for("entitlement_list"))


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

@app.route("/campaigns", methods=["GET", "POST"])
def campaign_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                cid = camp.create_campaign(
                    c, request.form.get("name", ""),
                    request.form.get("scope", "all"),
                    request.form.get("due_date") or None,
                    request.form.get("reviewer", ""))
                return redirect(url_for("campaign_detail", campaign_id=cid))
            except ValueError as exc:
                error = str(exc)
        campaigns = []
        for row in camp.list_campaigns(c):
            campaigns.append({**dict(row), **camp.progress(c, row["id"]),
                              "overdue": row["status"] == "active"
                              and row["due_date"] < today()})
    return render_template("campaigns.html", campaigns=campaigns,
                           error=error, today=today())


@app.route("/campaigns/<int:campaign_id>")
def campaign_detail(campaign_id):
    with conn() as c:
        campaign = camp.get_campaign(c, campaign_id)
        if not campaign:
            abort(404)
        items = camp.campaign_items(c, campaign_id)
        progress = camp.progress(c, campaign_id)
    return render_template("campaign_detail.html", campaign=campaign,
                           items=items, progress=progress, today=today())


@app.route("/campaigns/<int:campaign_id>/decide/<int:item_id>",
           methods=["POST"])
def campaign_decide(campaign_id, item_id):
    with conn() as c:
        try:
            camp.decide(c, item_id, request.form.get("decision", ""),
                        request.form.get("reviewer", ""),
                        request.form.get("comment", ""))
        except ValueError:
            abort(400)
    return redirect(url_for("campaign_detail", campaign_id=campaign_id))


@app.route("/campaigns/<int:campaign_id>/complete", methods=["POST"])
def campaign_complete(campaign_id):
    with conn() as c:
        try:
            camp.complete_campaign(
                c, campaign_id, force=request.form.get("force") == "on")
        except ValueError:
            abort(400)
    return redirect(url_for("campaign_detail", campaign_id=campaign_id))


# ---------------------------------------------------------------------------
# Conflicts, risks, reports
# ---------------------------------------------------------------------------

@app.route("/conflicts", methods=["GET", "POST"])
def conflict_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            try:
                sod.add_rule(c, request.form.get("name", ""),
                             request.form.get("role_a", ""),
                             request.form.get("role_b", ""),
                             request.form.get("severity", "high"),
                             request.form.get("description", ""))
                return redirect(url_for("conflict_list"))
            except ValueError as exc:
                error = str(exc)
        rules = sod.list_rules(c)
        conflicts = sod.find_conflicts(c)
    return render_template("conflicts.html", rules=rules,
                           conflicts=conflicts, error=error,
                           severities=sod.SEVERITIES)


@app.route("/conflicts/<int:rule_id>/delete", methods=["POST"])
def conflict_delete(rule_id):
    with conn() as c:
        try:
            sod.delete_rule(c, rule_id)
        except ValueError:
            abort(404)
    return redirect(url_for("conflict_list"))


@app.route("/risks")
def risk_list():
    with conn() as c:
        risks = riskmod.find_risks(c, today())
        counts = riskmod.risk_counts(risks)
    return render_template("risks.html", risks=risks, counts=counts)


@app.route("/reports")
def reports_page():
    with conn() as c:
        stats = rep.dashboard_stats(c, today())
    return render_template("reports.html", stats=stats)


@app.route("/reports/markdown")
def report_markdown():
    with conn() as c:
        text = rep.markdown_report(c, today())
    return Response(text, mimetype="text/markdown", headers={
        "Content-Disposition":
        "attachment; filename=access-review-report.md"})


@app.route("/reports/grants.csv")
def report_grants_csv():
    with conn() as c:
        text = rep.grants_csv(c)
    return Response(text, mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=grants.csv"})


@app.route("/reports/risks.csv")
def report_risks_csv():
    with conn() as c:
        text = rep.risks_csv(c, today())
    return Response(text, mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=risks.csv"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131)
