"""Local owner workspace. No calls to external services."""
import json
from collections import Counter

from flask import abort, g, render_template, request, session

from policy import Scope
from evidence import coverage_matrix


def lookup(pid):
    return g.db.execute("""
        SELECT projects.*, coalesce((SELECT max(id) FROM scope_changes WHERE project=projects.id),0) version
        FROM projects WHERE id=?""", (pid,)).fetchone()


def overview(pid):
    # Use only confirmed local revisions. A reported issue is not necessarily still open.
    latest = {}
    pending = 0
    for row in g.db.execute("SELECT id,state,metadata FROM uploads WHERE project=? ORDER BY id", (pid,)):
        if row["state"] in ("Unconfirmed", "Pending", "RetryReady"):
            pending += 1
        if row["state"] != "Imported":
            continue
        report = json.loads(row["metadata"])
        for obs in report.get("observations", []):
            if not report.get("details"):
                continue
            item = report["details"][obs["index"]]
            level = str(item.get("severity", item.get("Severity", "unknown"))).lower()
            level = {"error": "high", "warning": "medium"}.get(level, level)
            label = item.get("name") or item.get("rule") or item.get("VulnerabilityID") or item.get("ID")
            loc = item.get("path") or item.get("target") or ", ".join(item.get("paths", []))
            latest[obs["identity"]] = (level, label, loc, report["tool"].split("-")[0])
    order = ["critical", "high", "medium", "low", "info"]
    ranked = sorted(latest.values(), key=lambda x: order.index(x[0]) if x[0] in order else 5)
    counts = Counter(item["status"] for item in coverage_matrix(pid)["coverage"])
    return dict(issues=ranked[:3], total=len(ranked), pending=pending, counts=counts)


def install(app):
    @app.get("/")
    def landing():
        if not session.get("owner") or not session.get("nonce"):
            return render_template("login.html")
        projects = g.db.execute("""SELECT id,name,test_projects.project IS NOT NULL AS test
            FROM projects LEFT JOIN test_projects ON project=id ORDER BY name COLLATE NOCASE""").fetchall()
        selected = request.args.get("project", type=int)
        project = lookup(selected if selected is not None else projects[0]["id"]) if projects else None
        if not project and selected is not None:
            abort(404)
        return render_template("home.html", projects=projects, project=project,
                               policy=json.loads(project["policy"]) if project else None,
                               **(overview(project["id"]) if project else {}))

    @app.post("/projects/<int:pid>/scope")
    def update_scope(pid):
        data = request.get_json()
        if not isinstance(data, dict) or type(data.get("version")) is not int:
            abort(400)
        policy = dict(allow=data.get("allow"), exclude=data.get("exclude", []))
        Scope(**policy)
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            row = lookup(pid)
            if not row:
                abort(404)
            if row["version"] != data["version"]:
                return {"error": "Scope changed elsewhere. Reload before editing."}, 409
            if g.db.execute("""SELECT 1 FROM uploads WHERE project=?
                    AND state IN ('Pending','Unconfirmed','RetryReady')""", (pid,)).fetchone():
                return {"error": "Resolve the pending import before editing this scope."}, 409
            if json.loads(row["policy"]) != policy:
                replacement = json.dumps(policy)
                g.db.execute("INSERT INTO scope_changes(project,previous,replacement) VALUES(?,?,?)",
                             (pid, row["policy"], replacement))
                g.db.execute("UPDATE projects SET policy=? WHERE id=?", (replacement, pid))
        return {"id": pid}
