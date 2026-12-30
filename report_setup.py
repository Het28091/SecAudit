"""Phase 6A. Configuration only. Never open report files or contact a destination."""
import json
from ipaddress import ip_address
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from flask import abort, g, request
from policy import Scope, domain
from workspace import lookup
from launcher_backup import report_path

DECLARATION = "I own this domain or IP address or have written authorization to test it"
INBOX = Path("/reports/inbox")


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS report_folder(
        id INTEGER PRIMARY KEY CHECK(id=1), path TEXT NOT NULL, name TEXT NOT NULL,
        minutes INTEGER NOT NULL, revision INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS report_authorizations(
        id INTEGER PRIMARY KEY, project INTEGER REFERENCES projects(id), domain TEXT NOT NULL,
        scope_version INTEGER NOT NULL, declaration TEXT NOT NULL, day TEXT NOT NULL,
        offset_minutes INTEGER NOT NULL, recorded TEXT DEFAULT CURRENT_TIMESTAMP)""")


def accessible():
    try:
        if not (os.statvfs(INBOX).f_flag & os.ST_RDONLY):
            return False
        if not any(row.split()[4] == str(INBOX) and "ro" in row.split()[5].split(",")
                   for row in Path("/proc/self/mountinfo").read_text().splitlines()):
            return False
        with os.scandir(INBOX):
            return os.access(INBOX, os.R_OK | os.X_OK)
    except (OSError, AttributeError, UnicodeError):
        return False


def settings():
    row = g.db.execute("SELECT * FROM report_folder WHERE id=1").fetchone()
    config = dict(row) if row else dict(name="", path="", minutes=120, revision=0)
    mounted = os.getenv("SECAUDIT_REPORT_DIR", "")
    if mounted:
        try:
            mounted = report_path(mounted)
        except ValueError:
            mounted = ""
    if not row:
        state = "Not configured"
    elif config["path"] == mounted:
        state = "Connected" if accessible() else "Unavailable"
    elif os.getenv("SECAUDIT_REPORT_REJECTED") == str(row["revision"]):
        state = "Unavailable"
    elif os.getenv("SECAUDIT_BUILD") and not Path("/preview-password").is_file():
        state = "Restart required"
    else:
        state = "Path saved"
    return dict(**config, status=state)


def exact_target(value):
    """Keep IP objects for Scope.matches. The existing domain column stores text."""
    if not isinstance(value, str) or "%" in value:
        raise ValueError
    try:
        return ip_address(value)
    except ValueError:
        if domain(value) != value:
            raise ValueError
        return value


def project_status(project):
    record = g.db.execute("""SELECT * FROM report_authorizations WHERE project=?
        ORDER BY id DESC LIMIT 1""", (project["id"],)).fetchone()
    state = "Needed"
    if record:
        state = "Review required"
        if record["scope_version"] == project["version"]:
            try:
                target = exact_target(record["domain"])
            except ValueError:
                pass  # Leave malformed records pending owner review.
            else:
                if not Scope(**json.loads(project["policy"])).reason([target]):
                    state = "Authorized"
    return dict(folder=settings()["status"], record=record, status=state,
                declaration=DECLARATION, version=project["version"])


def install(app):
    @app.post("/settings/report-folder")
    def save_folder():
        body = request.get_json()
        if not isinstance(body, dict):
            abort(400)
        name, minutes = body.get("name", ""), body.get("minutes")
        try:
            path = report_path(body.get("path"))
        except ValueError:
            return {"error": "Choose a dedicated local folder. Roots, network paths and sensitive folders are not allowed."}, 400
        if (not isinstance(name, str) or len(name) > 80 or not name.isprintable()
                or type(minutes) is not int or not 1 <= minutes <= 1440):
            return {"error": "Use a short display name and a timeout of 1 to 1440 minutes."}, 400
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            old = settings()
            if type(body.get("revision")) is not int or body["revision"] != old["revision"]:
                return {"error": "Settings changed. Reload before saving."}, 409
            g.db.execute("""INSERT INTO report_folder VALUES(1,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET path=excluded.path,name=excluded.name,
                minutes=excluded.minutes,revision=excluded.revision""",
                (path, name.strip(), minutes, old["revision"] + 1))
        return settings()

    @app.post("/projects/<int:pid>/report-authorization")
    def authorize(pid):
        body = request.get_json()
        if not isinstance(body, dict) or body.get("confirmed") is not True:
            return {"error": "Confirm your authorization."}, 409
        offset = body.get("offset")
        if type(offset) is not int or not -720 <= offset <= 840:
            abort(400)
        today = datetime.now(timezone(timedelta(minutes=offset))).date().isoformat()
        if body.get("day") != today:
            return {"error": "Enter today's date on this computer."}, 409
        try:
            host = exact_target(body.get("domain"))
        except ValueError:
            return {"error": "Enter one lowercase domain or exact IP address. Omit URLs, ports, wildcards and ranges."}, 409
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            project = lookup(pid)
            if not project:
                abort(404)
            if type(body.get("version")) is not int or body["version"] != project["version"]:
                return {"error": "Scope changed. Reload and review it."}, 409
            reason = Scope(**json.loads(project["policy"])).reason([host])
            if reason:
                return {"error": reason + ". Choose an allowed domain or IP address."}, 409
            g.db.execute("""INSERT INTO report_authorizations
                (project,domain,scope_version,declaration,day,offset_minutes)
                VALUES(?,?,?,?,?,?)""", (pid, str(host), project["version"], DECLARATION, today, offset))
        return {"id": pid}
