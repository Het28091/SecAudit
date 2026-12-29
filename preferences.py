"""Owner settings and printable local snapshots. No destination access."""
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import getpass
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys

from flask import abort, g, make_response, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from activity import STATES, REASONS, TOOLS, imports, utc
from evidence import coverage_matrix
from results import LEVELS, collect
from workspace import lookup

OPTIONS = {"findings": "Finding details", "events": "Decision history",
           "changes": "Previous versions", "log": "Import log"}


def initialize(db, initial):
    db.execute("CREATE TABLE IF NOT EXISTS owner_login(id INTEGER PRIMARY KEY, digest TEXT, epoch TEXT)")
    db.execute("INSERT OR IGNORE INTO owner_login VALUES(1,?,?)", (initial, secrets.token_hex(24)))
    db.execute("CREATE TABLE IF NOT EXISTS visibility(project INTEGER PRIMARY KEY, hidden INTEGER)")


def rotate(db, epoch, password, repeat):
    if not isinstance(password, str) or not 16 <= len(password) <= 256 or password != repeat or not password.strip():
        return False
    with db:
        changed = db.execute("UPDATE owner_login SET digest=?,epoch=? WHERE id=1 AND epoch=?",
            (generate_password_hash(password), secrets.token_hex(24), epoch))
    return changed.rowcount == 1


def reset(database):
    if not sys.stdin.isatty() or len(sys.argv) != 1:
        raise SystemExit("Use the local interactive console without arguments.")
    with closing(sqlite3.connect(database)) as db:
        epoch = db.execute("SELECT epoch FROM owner_login WHERE id=1").fetchone()[0]
        if not rotate(db, epoch, getpass.getpass("New password (16–256 characters): "),
                      getpass.getpass("Repeat password: ")):
            raise SystemExit("Passwords must match and be 16–256 characters. Check for concurrent changes.")
    print("Password changed. All owner sessions ended.")


def sample(database, *, repeated=False):
    # Only used in the separately mounted, synthetic branch preview.
    with closing(sqlite3.connect(database)) as db, db:
        if db.execute("SELECT 1 FROM projects").fetchone():
            return
        policy = json.dumps(dict(allow=["192.0.2.1", "demo.example.test"], exclude=["private.example.test"]))
        db.executemany("INSERT INTO projects VALUES(?,?,?,?)",
                       [(1, "Example workspace", 1, policy), (2, "Training lab", 2, policy)])
        db.execute("INSERT INTO test_projects VALUES(2)")
        asset = "192.0.2.1"
        info = dict(tool="nmap", accepted=1, excluded=[], rejected=[], returned_count=1,
                    open_ports=[dict(asset=asset, ports=["443/tcp"])],
                    evidence=[dict(asset=asset, scope=["443/tcp"], reported_services={"443/tcp":"https"},
                                   confident_services=["443/tcp"])])
        db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Imported',?)", (json.dumps(info),))
        db.execute("INSERT INTO uploads(project,state,metadata) VALUES(1,'Unconfirmed',?)",
                   (json.dumps(dict(tool="semgrep", accepted=1, evidence=[])),))

        if repeated:
            # Keep existing examples available alongside a grouped-report example.
            db.execute("INSERT INTO projects VALUES(3,'Report examples',3,?)", (policy,))
            db.execute("INSERT INTO test_projects VALUES(3)")
            repeated_report = dict(tool="semgrep", accepted=24, returned_count=24, excluded=[], rejected=[],
                details=[dict(rule="Form validation", path="src/forms.py", line=i,
                              severity="ERROR" if i==1 else "WARNING", fix="Check the form length.")
                         for i in range(1,25)],
                evidence=[dict(asset="src/forms.py",scope=["Form validation · lines 1–24"])])
            db.execute("INSERT INTO uploads(project,state,metadata) VALUES(3,'Imported',?)",
                       (json.dumps(repeated_report),))


def group_findings(rows, grouped):
    """Group only matching guidance within this project. Never merge identities."""
    buckets = {}
    for row in rows:
        key = row["identity"]
        rule = row.get("web_rule") or row["rule"]
        if grouped and (rule or row["tool"] == "Nmap"):
            key = (row["tool"], rule, row["name"], row["message"], row["fix"])
        buckets.setdefault(key, []).append(row)
    return list(buckets.values())


def snapshot(project, selected):
    pid = project["id"]
    rows, _ = collect(pid)
    rows.sort(key=lambda x: (not x["review"], LEVELS.index(x["priority"]), -x["upload"]))
    grouped = request.args.get("layout") == "grouped" and "findings" in selected
    groups = group_findings(rows, grouped)
    first = [next((r for r in group if r["status"] == "Open"), None) for group in groups]
    first = sorted((r for r in first if r), key=lambda r: LEVELS.index(r["priority"]))[:3]
    matrix = coverage_matrix(pid)
    log = list(imports(project))
    pending = [r for r in log if r["state"] in ("Unconfirmed", "Pending", "RetryReady")]
    earlier = [json.loads(r[0]) for r in g.db.execute(
        "SELECT previous FROM scope_changes WHERE project=? ORDER BY id", (pid,))]
    return render_template("snapshot.html", project=project, policy=json.loads(project["policy"]),
        earlier=earlier, rows=rows, matrix=matrix, log=log, pending=pending,
        first=first, groups=groups, grouped=grouped,
        unlisted=sum(r["status"] == "Open" for r in rows) - len(first),
        limited=sum(bool(r["notes"]) for r in log),
        counts=Counter(r["status"] for r in matrix["coverage"]), states=STATES,
        priorities=Counter(r["priority"] for r in rows), levels=LEVELS,
        tools=TOOLS, reasons=REASONS, utc=utc, selected=selected,
        omitted=[label for key,label in OPTIONS.items() if key not in selected],
        generated=datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC"))


def install(app, database):
    preview = Path("/preview-password").is_file() and not Path("/run/secrets/token").exists()
    if preview:
        sample(database, repeated=True)

    @app.get("/settings")
    def settings():
        import report_setup
        tests = g.db.execute("""SELECT id,name,coalesce(hidden,0) AS hidden FROM projects
            JOIN test_projects t ON t.project=id LEFT JOIN visibility v ON v.project=id ORDER BY name""").fetchall()
        return render_template("preferences.html", view="settings", tests=tests, preview=preview,
                               folder=report_setup.settings(),
                               version=os.getenv("SECAUDIT_BUILD", "")[:12])

    @app.post("/settings/password")
    def change():
        data = request.get_json()
        if not isinstance(data, dict) or not isinstance(data.get("current"), str) or not check_password_hash(
                g.owner["digest"], data["current"]):
            return {"error":"Check your current password."}, 409
        if not rotate(g.db, session["epoch"], data.get("new"), data.get("repeat")):
            return {"error":"Use matching passwords of 16–256 characters or sign in again."}, 409
        session.clear()
        return "", 204

    @app.post("/settings/visibility")
    def visibility():
        data = request.get_json()
        if not isinstance(data, dict) or data.get("confirmed") is not True or type(data.get("hidden")) != bool:
            abort(400)
        ids = data.get("projects")
        if not isinstance(ids, list) or not ids or any(type(i) != int for i in ids):
            abort(400)
        with g.db:
            for pid in ids:
                if not g.db.execute("SELECT 1 FROM test_projects WHERE project=?", (pid,)).fetchone():
                    abort(400)
                g.db.execute("""INSERT INTO visibility VALUES(?,?) ON CONFLICT(project)
                    DO UPDATE SET hidden=excluded.hidden""", (pid, data["hidden"]))
        return "", 204

    @app.get("/reports")
    def reports_page():
        pid = request.args.get("project", type=int)
        projects = g.db.execute("""SELECT id,name,t.project IS NOT NULL AS test FROM projects
            LEFT JOIN test_projects t ON t.project=id
            WHERE id NOT IN (SELECT project FROM visibility WHERE hidden=1) ORDER BY name""").fetchall()
        if "project" in request.args and pid not in [p["id"] for p in projects]:
            abort(404)
        return render_template("preferences.html", view="reports", projects=projects, pid=pid, options=OPTIONS)

    @app.get("/reports/export")
    def export():
        g.db.execute("BEGIN")
        project = lookup(request.args.get("project", type=int))
        if not project:
            abort(404)
        selected = set(request.args.getlist("include"))
        if not selected <= OPTIONS.keys():
            abort(400)
        g.style_nonce = secrets.token_urlsafe(24)
        response = make_response(snapshot(project, selected))
        if request.args.get("format") == "html":
            response.headers["Content-Disposition"] = "attachment; filename=secaudit-report.html"
        return response


if __name__ == "__main__":
    reset("/data/settings.db")
