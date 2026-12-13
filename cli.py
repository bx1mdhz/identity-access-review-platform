#!/usr/bin/env python3
"""Command-line interface for the Identity & Access Review Platform.

Examples:
  python cli.py init --demo
  python cli.py stats
  python cli.py conflicts
  python cli.py risks
  python cli.py report --output access-review.md
"""
import argparse
import sys

import campaigns as camp
import db as dbmod
import demo_data
import entitlements as ent
import identities as ident
import reports as rep
import risk as riskmod
import sod


def build_parser():
    p = argparse.ArgumentParser(
        description="Identity & Access Review Platform (defensive "
                    "governance for your own organisation)")
    p.add_argument("--db", default=None, help="SQLite file (default iarp.db)")
    sub = p.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create the database")
    init.add_argument("--demo", action="store_true", help="load DEMO data")

    sub.add_parser("stats", help="dashboard numbers")
    sub.add_parser("conflicts", help="segregation-of-duties conflicts")
    sub.add_parser("risks", help="risk flags")

    report = sub.add_parser("report", help="Markdown report")
    report.add_argument("--output", default=None)
    report.add_argument("--csv", action="store_true",
                        help="grants CSV instead of Markdown")

    li = sub.add_parser("list-identities")
    li.add_argument("--status", default=None)
    li.add_argument("--department", default=None)

    ai = sub.add_parser("add-identity")
    ai.add_argument("username")
    ai.add_argument("full_name")
    ai.add_argument("--email", default="")
    ai.add_argument("--department", default="")
    ai.add_argument("--manager", default="")
    ai.add_argument("--status", default="active")
    ai.add_argument("--mfa", action="store_true")
    ai.add_argument("--last-login", default=None)

    asys = sub.add_parser("add-system")
    asys.add_argument("name")
    asys.add_argument("--owner", default="")
    asys.add_argument("--criticality", default="medium")
    asys.add_argument("--description", default="")

    sub.add_parser("list-systems")
    lg = sub.add_parser("list-grants")
    lg.add_argument("--status", default=None)
    lg.add_argument("--privilege", default=None)

    gr = sub.add_parser("grant")
    gr.add_argument("system", help="system name")
    gr.add_argument("role")
    gr.add_argument("--user", default=None, help="username (omit = orphan)")
    gr.add_argument("--account", default="", help="orphan account name")
    gr.add_argument("--privilege", default="standard")
    gr.add_argument("--granted", default=None)
    gr.add_argument("--expiry", default=None)
    gr.add_argument("--by", default="")

    rv = sub.add_parser("revoke")
    rv.add_argument("grant_id", type=int)
    rv.add_argument("--by", default="")

    rule = sub.add_parser("add-rule")
    rule.add_argument("name")
    rule.add_argument("role_a")
    rule.add_argument("role_b")
    rule.add_argument("--severity", default="high")
    rule.add_argument("--description", default="")

    cc = sub.add_parser("create-campaign")
    cc.add_argument("name")
    cc.add_argument("--scope", default="all",
                    help="all | privileged | department:<name> | system:<name>")
    cc.add_argument("--due", required=True)
    cc.add_argument("--reviewer", default="")

    sub.add_parser("list-campaigns")
    dc = sub.add_parser("decide")
    dc.add_argument("item_id", type=int)
    dc.add_argument("decision", choices=["approved", "revoked"])
    dc.add_argument("--reviewer", default="")
    dc.add_argument("--comment", default="")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    conn = dbmod.get_db(args.db)
    try:
        if args.command == "init":
            if args.demo:
                info = demo_data.load_demo(conn)
                print(f"DEMO loaded: {info['identities']} identities, "
                      f"{info['systems']} systems, {info['grants']} grants, "
                      f"{info['rules']} SoD rules, "
                      f"{info['campaigns']} campaigns")
            else:
                print("Database ready.")
        elif args.command == "stats":
            s = rep.dashboard_stats(conn)
            print(f"Identities: {s['identities']} "
                  f"({s['active_identities']} active, "
                  f"{s['disabled_identities']} disabled)")
            print(f"Systems: {s['systems']} · Active grants: "
                  f"{s['active_grants']} ({s['privileged_grants']} "
                  f"privileged/admin, {s['orphan_grants']} orphan)")
            print(f"MFA coverage: {s['mfa_coverage_pct']}% · "
                  f"SoD conflicts: {s['sod_conflicts']} · "
                  f"Risk flags: {s['risk_counts']['total']}")
            print(f"Active campaigns: {s['active_campaigns']} "
                  f"({s['overdue_campaigns']} overdue, "
                  f"{s['pending_reviews']} pending reviews)")
        elif args.command == "conflicts":
            conflicts = sod.find_conflicts(conn)
            if not conflicts:
                print("No SoD conflicts.")
            for c in conflicts:
                print(f"[{c['severity']}] {c['username']} ({c['full_name']}) "
                      f"holds {c['role_a']} + {c['role_b']} — {c['rule']}")
        elif args.command == "risks":
            risks = riskmod.find_risks(conn)
            if not risks:
                print("No risk flags.")
            for r in risks:
                print(f"[{r['severity']}] {r['type']}: {r['detail']}")
        elif args.command == "report":
            text = rep.grants_csv(conn) if args.csv \
                else rep.markdown_report(conn)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"Wrote {args.output}")
            else:
                print(text)
        elif args.command == "list-identities":
            for p in ident.list_identities(conn, args.status,
                                           args.department):
                print(f"{p['id']}\t{p['username']}\t{p['full_name']}\t"
                      f"{p['department']}\t{p['status']}\t"
                      f"MFA={'yes' if p['mfa_enabled'] else 'no'}\t"
                      f"last={p['last_login'] or 'never'}")
        elif args.command == "add-identity":
            pid = ident.add_identity(conn, args.username, args.full_name,
                                     args.email, args.department,
                                     args.manager, args.status, args.mfa,
                                     args.last_login)
            print(f"Identity {pid} added: {args.username}")
        elif args.command == "add-system":
            sid = ident.add_system(conn, args.name, args.owner,
                                   args.criticality, args.description)
            print(f"System {sid} added: {args.name}")
        elif args.command == "list-systems":
            for s in ident.list_systems(conn):
                print(f"{s['id']}\t{s['name']}\t{s['criticality']}\t"
                      f"owner={s['owner']}\tactive_grants="
                      f"{s['active_grants'] or 0}")
        elif args.command == "list-grants":
            for g in ent.list_grants(conn, status=args.status,
                                     privilege=args.privilege):
                who = g["username"] or g["account_name"]
                print(f"{g['id']}\t{who}\t{g['system_name']}\t{g['role']}\t"
                      f"{g['privilege']}\t{g['status']}")
        elif args.command == "grant":
            system = ident.get_system_by_name(conn, args.system)
            if not system:
                raise ValueError(f"system not found: {args.system}")
            identity_id = None
            if args.user:
                person = ident.get_identity_by_username(conn, args.user)
                if not person:
                    raise ValueError(f"user not found: {args.user}")
                identity_id = person["id"]
            gid = ent.grant(conn, system["id"], args.role,
                            identity_id=identity_id,
                            account_name=args.account,
                            privilege=args.privilege,
                            granted_date=args.granted,
                            expiry_date=args.expiry, granted_by=args.by)
            print(f"Grant {gid} created.")
        elif args.command == "revoke":
            ent.revoke(conn, args.grant_id, actor=args.by)
            print(f"Grant {args.grant_id} revoked.")
        elif args.command == "add-rule":
            rid = sod.add_rule(conn, args.name, args.role_a, args.role_b,
                               args.severity, args.description)
            print(f"SoD rule {rid} added: {args.name}")
        elif args.command == "create-campaign":
            cid = camp.create_campaign(conn, args.name, args.scope,
                                       args.due, args.reviewer)
            p = camp.progress(conn, cid)
            print(f"Campaign {cid} created with {p['total']} review items.")
        elif args.command == "list-campaigns":
            for c in camp.list_campaigns(conn):
                p = camp.progress(conn, c["id"])
                print(f"{c['id']}\t{c['name']}\t{c['scope']}\tdue "
                      f"{c['due_date']}\t{c['status']}\t"
                      f"{p['approved'] + p['revoked']}/{p['total']} decided")
        elif args.command == "decide":
            camp.decide(conn, args.item_id, args.decision, args.reviewer,
                        args.comment)
            print(f"Item {args.item_id}: {args.decision}")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
