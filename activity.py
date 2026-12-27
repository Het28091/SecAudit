"""Local history and coverage, with a separate read-only connection indicator."""
from collections import Counter
from datetime import datetime, timezone
import hmac
import json
from urllib.parse import urlencode

from flask import abort, current_app, g, render_template, request
from dojo import DojoError
from evidence import coverage_matrix
from results import TOOLS as RESULT_TOOLS, legacy_ports

TOOLS = {**RESULT_TOOLS, "subfinder": "Subfinder"}

STATES = ("Tested", "Partial", "Failed", "Unknown", "Not tested")
REASONS = {
    "No completion evidence": "The report lists observations but does not prove the run finished.",
    "Invalid or missing completion time": "The report has no valid start and finish times.",
    "Out of date": "The scan finished more than 30 days ago.",
    "Report declares run failure": "The tool reported that the run failed.",
    "Import not confirmed": "SecAudit could not verify what DefectDojo received. Check History before retrying.",
    "Owner evidence out of date": "Your confirmation is more than 30 days old.",
    "Owner attested listed scope": "You confirmed only the checks listed here.",
    "Incomplete host accounting": "The report does not account for every host.",
    "Successful run, listed observations only": "The report confirms completion for the listed checks only.",
    "Some records excluded": "Some records were outside the approved scope.",
    "Some records rejected": "Some records could not be read safely.",
}


def utc(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, OverflowError, TypeError, OSError):
        return "Unknown"


def imports(project):
    pid = project["id"]
    key = hmac.digest(current_app.config["FINGERPRINT_KEY"], f"project:{pid}".encode(), "sha256")
    past = {}
    linked = {}
    for event in g.db.execute("""SELECT upload,action,decisions.created,evidence FROM decisions
            JOIN uploads ON uploads.id=upload WHERE project=? ORDER BY decisions.id""", (pid,)):
        if event["action"] == "link":
            linked[event["upload"]] = json.loads(event["evidence"])["tests"][0]["count"]
        past.setdefault(event["upload"], []).append(dict(action=event["action"],created=event["created"]))
    for row in g.db.execute("SELECT id,state,created,metadata FROM uploads WHERE project=?", (pid,)):
        m = json.loads(row["metadata"])
        kind = m["tool"].lower().split("-")[0]
        info = m.get("evidence", [])
        has_rows = bool(m.get("details") and (m.get("observations") or kind in ("semgrep","trivy")))
        notes = []
        if not info and row["state"] == "Imported" and "evidence" not in m:
            notes.append("This older import did not record checks by asset. Its coverage and completion cannot be verified.")
        if kind == "nmap":
            hosts = m.get("open_ports")
            if hosts is None:
                hosts = list(legacy_ports(m, key))
            has_rows = bool(hosts)
            if len(hosts) < m.get("accepted", 0):
                notes.append("The original open ports cannot be verified for every host. A checked port may have been closed.")
        if row["state"] == "Imported" and not has_rows:
            notes.append("No matching local finding history is available. Individual changes and owner decisions cannot be reconstructed.")
        if row["state"] == "Imported" and not m.get("details") and kind not in ("nmap","subfinder"):
            notes.append("This record has no saved finding locations, severity or fix text.")
        returned = m.get("returned_count",linked.get(row["id"]))
        if row["state"] == "Imported" and returned is None:
            notes.append("The original finding count was not saved. Accepted records and findings can differ.")
        yield dict(id=row["id"], state=row["state"], created=row["created"], pid=pid,
            project=project["name"], tool=TOOLS[kind], notes=notes,
            accepted=m.get("accepted"), excluded=len(m["excluded"]) if isinstance(m.get("excluded"),list) else None,
            rejected=len(m["rejected"]) if isinstance(m.get("rejected"),list) else None,
            returned=returned, scan=m.get("scan_time"),
            time_label="Report created" if kind == "trivy" else "Scan time",
            results=has_rows and row["state"]=="Imported", events=past.get(row["id"], []),
            hosts=m.get("hosts", []), evidence=info, details=m.get("details", []),
            source=m.get("reimport_of"))


def install(app, dojo):
    @app.get("/connection")
    def connection():
        try:
            dojo.project_product()
        except DojoError:
            return {"connected": False}
        return {"connected": True}

    @app.get("/coverage")
    @app.get("/history")
    @app.get("/choose-project")
    def activity_page():
        view = request.path[1:]
        args = request.args
        projects = g.db.execute("""SELECT id,name,project IS NOT NULL AS test FROM projects
            LEFT JOIN test_projects ON project=id WHERE id NOT IN (SELECT project FROM visibility WHERE hidden=1) ORDER BY name COLLATE NOCASE""").fetchall()
        pid = args.get("project",type=int)
        if "project" in args and pid not in [p["id"] for p in projects]:
            abort(404)
        rows, legacy, has_code = [], 0, False
        for p in projects:
            if (pid is None and p["test"]) or (pid and p["id"] != pid):
                continue
            if view == "history":
                rows.extend(imports(p))
            elif view == "coverage":
                matrix = coverage_matrix(p["id"], for_display=True)
                legacy += len(matrix["legacy"])
                has_code |= matrix["has_code"]
                for r in matrix["coverage"]:
                    manual = r["source"] == "Owner manual confirmation"
                    reason = r["reason"]
                    explanation = REASONS.get(reason, reason)
                    if reason == "No attributed evidence":
                        explanation = ("Older reports cannot be matched to this asset." if r["status"]=="Unknown"
                                       else "No check has been recorded for this asset and tool.")
                    rows.append(dict(**{**r,"tool":TOOLS[r["tool"]]}, project=p["name"], pid=p["id"],
                        manual=manual, when=utc(r.get("finished")), explanation=explanation,
                        eligible=not manual and reason=="No completion evidence" and r.get("state")=="Imported"
                                 and bool(r["scope"]) and r.get("can_confirm",False)))
        if view == "history":
            rows.sort(key=lambda x:-x["id"])
        counts = Counter(r.get("status",r.get("state")) for r in rows)
        query = args.get("q","").casefold()
        states = STATES if view=="coverage" else sorted(counts)
        filtered = [r for r in rows if
            (not args.get("status") or args["status"]==r.get("status",r.get("state"))) and
            (not args.get("tool") or args["tool"]==r["tool"]) and
            (not args.get("date") or r.get("created","")[:10]==args["date"]) and
            (not args.get("upload") or r.get("id")==args.get("upload",type=int)) and
            query in " ".join([r["project"],r["tool"],r.get("asset",""),r.get("created","")]).casefold()]
        pages = max(1,(len(filtered)+19)//20)
        page = min(pages,max(1,args.get("page",1,type=int)))
        def link(**changes):
            return request.path+"?"+urlencode({k:v for k,v in {**args.to_dict(),**changes}.items() if v})
        return render_template("activity.html",view=view,pid=pid,projects=projects,states=states,
            tools=TOOLS.values(),counts=counts,rows=filtered[20*(page-1):20*page],total=len(filtered),
            page=page,pages=pages,link=link,legacy=legacy,has_code=has_code)
