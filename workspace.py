"""Local owner workspace and recoverable creation in the assigned product."""
import json
import secrets
from collections import Counter

from flask import abort, g, render_template, request, session

from policy import Scope
from dojo import DojoError, NotConnected, Rejected
from evidence import coverage_matrix


def create_project(dojo, name, policy, test):
    """Reserve a unique request before POST. Never repeat an uncertain write."""
    spec = json.dumps([policy, test], sort_keys=True)
    db = g.db
    conflict = {"error": "That name is already in use. Check the project or choose another name."}, 409
    uncertain = {"error": "We could not confirm creation. Retry with the same details to check "
                 "DefectDojo. No second engagement will be sent while the result is uncertain."}, 503
    try:
        product = dojo.project_product()
    except Rejected:
        return {"error": "The service account needs access to exactly one DefectDojo product. "
                "Check its connection and product assignment."}, 503
    except DojoError:
        return {"error": "Cannot reach DefectDojo. Check that it is running, then retry."}, 503

    with db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT * FROM project_requests WHERE name=?", (name,)).fetchone()
        if prior and prior["state"] != "rejected":
            if prior["spec"] != spec or prior["product"] != product:
                return conflict
            if prior["project"]:
                return {"id": prior["project"], "reused": True}, 200
            marker = prior["marker"]
            sending = False
        else:
            if db.execute("SELECT 1 FROM projects WHERE name=?", (name,)).fetchone():
                return conflict
            marker = "SecAudit " + secrets.token_hex(16)
            db.execute("""INSERT INTO project_requests(name,product,marker,spec,state)
                       VALUES(?,?,?,?,'sending') ON CONFLICT(name) DO UPDATE SET
                       marker=excluded.marker,product=excluded.product,spec=excluded.spec,state='sending'""",
                       (name, product, marker, spec))
            sending = True

    try:
        if sending:
            try:
                engagement = dojo.create_engagement(product, marker)
            except (Rejected, NotConnected) as error:
                with db:
                    db.execute("UPDATE project_requests SET state='rejected' WHERE marker=?", (marker,))
                if isinstance(error, NotConnected):
                    return {"error": "Cannot reach DefectDojo. No project was added. Try again."}, 503
                return {"error": "DefectDojo declined the new engagement. Check project permissions "
                        "and try again. No project was added."}, 503
            except DojoError:
                engagement = dojo.find_engagement(product, marker)
        else:
            engagement = dojo.find_engagement(product, marker)
    except DojoError:
        return uncertain
    if not engagement:
        return uncertain

    with db:
        db.execute("BEGIN IMMEDIATE")
        current = db.execute("SELECT project FROM project_requests WHERE marker=?", (marker,)).fetchone()
        if not current:
            return uncertain
        if current["project"]:
            return {"id": current["project"], "reused": True}, 200
        pid = db.execute("INSERT INTO projects(name,engagement,policy) VALUES(?,?,?)",
                         (name, engagement, json.dumps(policy))).lastrowid
        if test:
            db.execute("INSERT INTO test_projects VALUES(?)", (pid,))
        db.execute("UPDATE project_requests SET state='created',project=? WHERE marker=?", (pid, marker))
    return {"id": pid}, 201


def lookup(pid):
    return g.db.execute("""
        SELECT projects.*, coalesce((SELECT max(id) FROM scope_changes WHERE project=projects.id),0) version
        FROM projects WHERE id=? AND id NOT IN (SELECT project FROM visibility WHERE hidden=1)""", (pid,)).fetchone()


def overview(pid):
    from results import collect, LEVELS
    rows, incomplete = collect(pid)
    pending = g.db.execute("""SELECT count(*) FROM uploads WHERE project=?
        AND state IN ('Unconfirmed','Pending','RetryReady')""", (pid,)).fetchone()[0]
    rows.sort(key=lambda x: (not x["review"], LEVELS.index(x["priority"]), -x["upload"]))
    ranked = [(x["severity"].lower(), x["name"], x["location"], x["tool"]) for x in rows]
    counts = Counter(item["status"] for item in coverage_matrix(pid)["coverage"])
    return dict(issues=ranked[:3], total=len(ranked), pending=pending, counts=counts,
                reviews=sum(x["review"] for x in rows), incomplete=len(incomplete))


def install(app):
    @app.get("/")
    def landing():
        if not session.get("owner") or not session.get("nonce"):
            return render_template("login.html")
        projects = g.db.execute("""SELECT id,name,test_projects.project IS NOT NULL AS test
            FROM projects LEFT JOIN test_projects ON project=id WHERE id NOT IN (SELECT project FROM visibility WHERE hidden=1) ORDER BY name COLLATE NOCASE""").fetchall()
        selected = request.args.get("project", type=int)
        project = lookup(selected if selected is not None else projects[0]["id"]) if projects else None
        if not project and selected is not None:
            abort(404)
        retry = None
        if project and request.args.get("view") == "upload":
            row = g.db.execute("SELECT metadata FROM uploads WHERE project=? AND state='RetryReady'",
                               (project["id"],)).fetchone()
            if row:
                retry = json.loads(row["metadata"])
        import report_setup
        import inbox
        show_setup = project and request.args.get("view") != "upload"
        return render_template("home.html", projects=projects, project=project, retry=retry,
                               setup=report_setup.project_status(project) if show_setup else None,
                               inbox=inbox.watch_status(project["id"]) if show_setup else None,
                               job=request.args.get("job", type=int),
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
