import hmac
import json
import sqlite3
import socket
import sys
import secrets
import time
import threading
from contextlib import closing
from pathlib import Path

from flask import Flask, abort, g, request, session
from werkzeug.security import check_password_hash

from dojo import Dojo, DojoError
from policy import Scope
from reports import TYPES, fingerprint
from preview import review, detect
from reconcile import install, revisions, inspect
import evidence as coverage
import workspace
import preferences
import report_setup
import inbox
import results
import activity


def outbound_policy(addresses):
    """Limit Python client sockets to the Compose proxy resolved at startup."""
    def guard(event, args):
        if event == "socket.getaddrinfo" and args[0] != "nginx":
            raise PermissionError("Unapproved lookup")
        if event == "socket.connect" and args[1] not in addresses:
            raise PermissionError("Unapproved connection")
        if event in {"socket.sendto", "socket.sendmsg", "socket.gethostbyname",
                     "socket.gethostbyaddr", "socket.getnameinfo"}:
            raise PermissionError("Unapproved network operation")
    return guard


def create_app(database, key, password_hash, dojo, fingerprint_key):
    if not isinstance(fingerprint_key, bytes) or len(fingerprint_key) != 32:
        raise ValueError("Expected a 32-byte local fingerprint key")
    app = Flask(__name__)
    app.config["FINGERPRINT_KEY"] = fingerprint_key
    previews = {}
    lock = threading.Lock()

    def forget(token):
        with lock:
            previews.pop(token, None)
    app.config.update(SECRET_KEY=key, TRUSTED_HOSTS=["127.0.0.1"],
                      SESSION_COOKIE_NAME="secaudit_session", SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=1800, MAX_CONTENT_LENGTH=2_000_000)
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS projects(
            id INTEGER PRIMARY KEY, name TEXT UNIQUE, engagement INTEGER UNIQUE, policy TEXT);
        CREATE TABLE IF NOT EXISTS scope_changes(
            id INTEGER PRIMARY KEY, project INTEGER NOT NULL, previous TEXT NOT NULL,
            replacement TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS test_projects(project INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS finding_events(
            id INTEGER PRIMARY KEY, project INTEGER NOT NULL, identity TEXT NOT NULL,
            upload INTEGER NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL,
            status TEXT NOT NULL, priority TEXT, reviewed INTEGER NOT NULL,
            created TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE INDEX IF NOT EXISTS finding_event_lookup ON finding_events(project,identity,id);
        CREATE TABLE IF NOT EXISTS project_requests(
            name TEXT PRIMARY KEY, product INTEGER NOT NULL, marker TEXT NOT NULL UNIQUE,
            spec TEXT NOT NULL, state TEXT NOT NULL, project INTEGER);
        CREATE TABLE IF NOT EXISTS uploads(
            id INTEGER PRIMARY KEY, project INTEGER, sha256 TEXT, metadata TEXT,
            created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT, test INTEGER,
            UNIQUE(project, sha256));
        CREATE TABLE IF NOT EXISTS attestations(
            id INTEGER PRIMARY KEY, project INTEGER, upload INTEGER, asset TEXT,
            tool TEXT, finished INTEGER, created TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(upload,asset));
        CREATE TABLE IF NOT EXISTS decisions(
            id INTEGER PRIMARY KEY, upload INTEGER, action TEXT, evidence TEXT,
            created TEXT DEFAULT CURRENT_TIMESTAMP);
        """)
        with db:
            preferences.initialize(db, password_hash)
            report_setup.initialize(db)
            inbox.initialize(db)
            db.execute("UPDATE uploads SET state='Unconfirmed' WHERE state='Pending'")
            db.execute("CREATE TABLE IF NOT EXISTS local_keys(id INTEGER PRIMARY KEY, check_tag TEXT)")
            tag = fingerprint(fingerprint_key, "key-check", b"v1")
            db.execute("INSERT OR IGNORE INTO local_keys VALUES(1,?)", (tag,))
            if not hmac.compare_digest(tag, db.execute(
                    "SELECT check_tag FROM local_keys WHERE id=1").fetchone()[0]):
                raise RuntimeError("Restore the original fingerprint key")
            # Retire legacy unkeyed upload identifiers without reading reports.
            for uid, digest in db.execute("SELECT id,sha256 FROM uploads WHERE length(sha256)=64").fetchall():
                db.execute("UPDATE uploads SET sha256=? WHERE id=?", (
                    "legacy:" + fingerprint(fingerprint_key, "legacy", digest.encode()), uid))

    @app.before_request
    def protect():
        if request.host != "127.0.0.1:8090":
            abort(400)
        if request.method != "GET":
            if (request.headers.get("Origin") != "http://127.0.0.1:8090"
                    or request.headers.get("X-SecAudit") != "1"):
                abort(403)
        g.db = sqlite3.connect(database)
        g.db.row_factory = sqlite3.Row
        g.owner = g.db.execute("SELECT * FROM owner_login WHERE id=1").fetchone()
        if session.get("epoch") != g.owner["epoch"]:
            session.clear()
        if request.endpoint not in ("login", "landing", "static") and not (session.get("owner") and session.get("nonce")):
            abort(401)

    @app.teardown_request
    def close(error):
        if "db" in g:
            g.db.close()

    @app.after_request
    def secure(response):
        # Bound each write so Waitress can apply backpressure before spilling
        # large exports to the read-only filesystem.
        if response.content_length and response.content_length > 65536:
            data = response.get_data()
            response.response = (data[i:i+65536] for i in range(0, len(data), 65536))
        response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                 "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"})
        if response.mimetype == "text/html":
            # The installed launcher rewrites Host for the preview. Use its
            # server-side mode marker, never a client-supplied forwarding header.
            preview_mode = app.config["SESSION_COOKIE_NAME"] == "secaudit_preview"
            origin = "http://127.0.0.2:8091" if preview_mode else "http://127.0.0.1:8090"
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
                "script-src 'self'; style-src 'self'; connect-src 'self'; "
                f"img-src {origin}/static/favicon.ico {origin}/static/favicon.svg")
            if request.endpoint == "export" and "style_nonce" in g:
                response.headers["Content-Security-Policy"] = response.headers["Content-Security-Policy"].replace(
                    "style-src 'self'", "style-src 'self' 'nonce-" + g.style_nonce + "'")
            response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(ValueError)
    def invalid(error):
        return {"error": "Invalid input or unsupported report"}, 400

    @app.errorhandler(sqlite3.IntegrityError)
    def duplicate(error):
        return {"error": "Duplicate name, engagement or upload"}, 409

    @app.errorhandler(DojoError)
    def unavailable(error):
        return {"error": "DefectDojo read failed. Check the upload record."}, 502

    @app.post("/login")
    def login():
        session.clear()
        body = request.get_json()
        password = body.get("password") if isinstance(body, dict) else None
        if not isinstance(password, str) or not check_password_hash(g.owner["digest"], password):
            abort(401)
        session.permanent = True
        session["owner"] = True
        session["epoch"] = g.owner["epoch"]
        session["nonce"] = secrets.token_urlsafe(24)
        return {"authenticated": True}

    @app.post("/logout")
    def logout():
        with lock:
            for token in list(previews):
                if previews[token][0] == session.get("nonce"):
                    previews.pop(token)[-1].cancel()
        session.clear()
        return "", 204

    @app.get("/projects")
    def projects():
        return {"projects": [dict(row) for row in g.db.execute("SELECT * FROM projects WHERE id NOT IN (SELECT project FROM visibility WHERE hidden=1)")]}

    @app.post("/projects")
    def project():
        body = request.get_json()
        if not isinstance(body, dict):
            raise ValueError
        name, engagement = body.get("name"), body.get("engagement")
        if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 80
                or not name.isprintable() or "<" in name or ">" in name
                or ("engagement" in body and
                    (type(engagement) is not int or not 0 < engagement < 2**31))):
            raise ValueError
        policy = dict(allow=body.get("allow"), exclude=body.get("exclude", []))
        if type(body.get("test", False)) is not bool:
            abort(400)
        Scope(**policy)
        if "engagement" not in body:
            return workspace.create_project(dojo, name.strip(), policy, body.get("test", False))
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            if g.db.execute("SELECT 1 FROM project_requests WHERE name=?", (name.strip(),)).fetchone():
                abort(409)
            cursor = g.db.execute("INSERT INTO projects(name,engagement,policy) VALUES(?,?,?)",
                                  (name.strip(), engagement, json.dumps(policy)))
            if body.get("test"):
                g.db.execute("INSERT INTO test_projects VALUES(?)", (cursor.lastrowid,))
        return {"id": cursor.lastrowid}, 201

    @app.get("/uploads")
    def history():
        return {"uploads": [dict(row) for row in g.db.execute("SELECT * FROM uploads")]}

    @app.post("/projects/<int:pid>/uploads")
    @app.post("/projects/<int:pid>/uploads/<int:source>/reimport")
    def upload(pid, source=None):
        kind = request.headers.get("X-SecAudit-Format", "nmap")
        automatic = kind == "auto"
        raw = request.get_data(cache=False)
        if automatic:
            if request.mimetype != "application/octet-stream":
                abort(415)
            if len(raw) > 2_000_000:
                abort(413)
            raw = raw.removeprefix(b"\xef\xbb\xbf")
            try:
                kind = detect(raw)
            except (ValueError, RecursionError, OverflowError):
                return {"error": "Unrecognized or ambiguous report. Check the export format.",
                        "counts": {"accepted": 0, "excluded": 0, "rejected": 1},
                        "rejected": [{"reason": "Cannot identify a supported report."}]}, 400
        zap_help = {"error": "ZAP XML only. In ZAP choose Report > Generate Report, select "
                    "Traditional XML Report, generate it and upload the .xml file."}
        if kind == "zap-json" or (kind == "zap-xml" and request.is_json):
            return zap_help, 415
        if kind not in TYPES and kind not in ("subfinder-txt", "subfinder-jsonl"):
            abort(415)
        xml_format = kind in ("nmap", "zap-xml")
        mime = "application/xml" if xml_format else "application/json"
        if kind == "subfinder-txt":
            mime = "text/plain"
        if (not automatic and request.mimetype != mime) or (source is not None and kind not in TYPES):
            abort(415)
        row = workspace.lookup(pid)
        if not row:
            abort(404)
        previous = None
        known = {}
        generation = 0
        baseline = source
        if source is not None:
            original = g.db.execute(
                "SELECT test,metadata,sha256 FROM uploads WHERE id=? AND project=? AND state='Imported'",
                (source, pid)).fetchone()
            if (not original or not original["test"]
                    or json.loads(original["metadata"])["tool"].lower() != kind):
                abort(404)
            if kind != "nmap" and json.loads(original["metadata"]).get("schema") != 2:
                return {"error": "Older report identity. Start a fresh baseline in a new engagement."}, 409
            previous = original["test"]
            original_info = json.loads(original["metadata"])
            baseline = original_info.get("baseline", source)
            if "record_tags" not in original_info or ("observations" not in original_info
                    and kind in ("zap-xml", "nuclei-json", "nuclei-jsonl")):
                return {"error": "Older identities. Preserve this test and start a fresh baseline."}, 409
            generation, known, _ = revisions(g.db, pid, baseline)
        if kind == "zap-xml" and raw.lstrip().startswith((b"{", b"[")):
            return zap_help, 415
        project_key = hmac.digest(fingerprint_key, f"project:{pid}".encode(), "sha256")
        try:
            payload, info = review(kind, raw, Scope(**json.loads(row["policy"])), project_key,
                                   request.headers.get("X-SecAudit-Repo-Root"), known, known)
        except (ValueError, OverflowError, RecursionError):
            return {"tool": kind, "coverage": "Unknown", "counts": {"accepted": 0, "excluded": 0, "rejected": 1},
                    "rejected": [{"reason": "Invalid report envelope or import limit exceeded"}]}, 400
        if source is not None:
            info["reimport_of"] = source
            info["baseline"] = baseline
        purpose = "upload:" if "schema" not in info else "report-v2:"
        if request.headers.get("X-SecAudit-Repo-Root"):
            purpose += fingerprint(project_key, "projection", json.dumps(info.get("details", [])).encode())
        digest = "v1:" + fingerprint(project_key, purpose + kind, raw)
        if info.get("changed"):
            digest += ":revision:" + str(generation)
        del raw
        retry = g.db.execute("SELECT id,sha256,metadata FROM uploads WHERE project=? AND state='RetryReady'",
                             (pid,)).fetchone()
        if retry:
            original = json.loads(retry["metadata"])
            if retry["sha256"] != digest or original.get("reimport_of") != source:
                return {"error": "Retry requires the original file, format and source."}, 409
            info["retry_of"] = retry["id"]
        return issue_preview(pid, row, kind, payload, info, digest, previous, generation, automatic)

    def issue_preview(pid, row, kind, payload, info, digest, previous=None, generation=0,
                      automatic=True, job=None):
        summary = {k: v for k, v in info.items() if k not in ("record_tags", "observations")}
        summary["counts"] = {"accepted": info["accepted"], "excluded": len(info["excluded"]),
                             "rejected": len(info["rejected"])}
        summary["accepted_reason"] = "Valid records assigned to this project and within its applicable scope"
        summary["coverage"] = "Unknown"
        if not info["accepted"]:
            return summary, 422
        token = secrets.token_urlsafe(32)
        timer = threading.Timer(300, forget, args=(token,))
        timer.daemon = True
        with lock:
            if len(previews) >= 8:
                return {"error": "Cancel an outstanding preview or wait for expiry."}, 429
            previews[token] = (session["nonce"], time.monotonic()+300, pid, kind,
                               row["engagement"], payload, info, digest, previous, generation,
                               row["version"], automatic, job, timer)
        timer.start()
        return {"preview": token, "expires_in": 300, "project": pid,
                "engagement": row["engagement"], **summary}

    @app.post("/imports/confirm")
    @app.post("/imports/cancel")
    def confirm():
        body = request.get_json()
        if not isinstance(body, dict) or not isinstance(body.get("preview"), str):
            abort(400)
        cancel = request.path.endswith("/cancel")
        if not cancel and body.get("confirm") is not True:
            abort(400)
        with lock:
            entry = previews.get(body["preview"])
            if not entry or session.get("nonce") != entry[0]:
                abort(404)
            previews.pop(body["preview"])
            entry[-1].cancel()
        if cancel:
            return "", 204
        _, expiry, pid, kind, engagement, payload, info, digest, previous, known_count, version, automatic, job, _timer = entry
        if time.monotonic() >= expiry:
            abort(410)
        if job and not inbox.reviewable(pid, job):
            return {"error": "The folder preview is no longer current. Check report jobs."}, 409
        if automatic and payload is not None:
            if g.db.execute("SELECT 1 FROM uploads WHERE project=? AND state IN ('Pending','Unconfirmed')",
                            (pid,)).fetchone():
                return {"error": "Check the outstanding import before proceeding."}, 409
            try:
                remote = dojo.request("GET", f"engagements/{engagement}/")
                if remote.get("id") != engagement:
                    raise DojoError
            except DojoError:
                return {"error": "DefectDojo is offline or the project is unavailable. Nothing was sent. "
                        "Check the connection and preview the file again."}, 503
            if time.monotonic() >= expiry:
                abort(410)
        g.db.execute("BEGIN IMMEDIATE")
        project_row = workspace.lookup(pid)
        if job and not inbox.reviewable(pid, job):
            return {"error": "The folder preview is no longer current. Check report jobs."}, 409
        if not project_row or project_row["engagement"] != engagement or project_row["version"] != version:
            return {"error": "Project scope changed. Preview again."}, 409
        info["scope_version"] = version
        if g.db.execute("SELECT 1 FROM uploads WHERE project=? AND state IN ('Pending','Unconfirmed')",
                        (pid,)).fetchone():
            return {"error": "Reconcile the outstanding import before proceeding."}, 409
        ready = g.db.execute("SELECT id,sha256 FROM uploads WHERE project=? AND state='RetryReady'",
                             (pid,)).fetchone()
        if (ready and (ready["id"] != info.get("retry_of") or ready["sha256"] != digest)) or (
                not ready and info.get("retry_of")):
            abort(409)
        if ready:
            evidence = inspect(dojo, g.db, ready["id"], "RetryReady")
            approved = json.loads(g.db.execute(
                "SELECT evidence FROM decisions WHERE upload=? ORDER BY id DESC LIMIT 1",
                (ready["id"],)).fetchone()[0])
            if "retry" not in evidence["actions"] or evidence["tests"] != approved["tests"]:
                with g.db:
                    g.db.execute("UPDATE uploads SET state='Unconfirmed' WHERE id=?", (ready["id"],))
                return {"error": "Remote evidence changed. Inspect again."}, 409
        if previous is not None:
            current, _, _ = revisions(g.db, pid, info["baseline"])
            if current != known_count:
                return {"error": "Baseline changed. Preview again."}, 409
        xml_format = kind in ("nmap", "zap-xml")
        if job or "schema" in info:
            existing = g.db.execute(
                "SELECT id,test,state,metadata FROM uploads WHERE project=? AND sha256=?",
                (pid, digest)).fetchone()
            if job and existing and existing["state"] == "Inventory":
                inbox.link(job, existing["id"])
                g.db.commit()
                return {"id": existing["id"], "reused": True, **json.loads(existing["metadata"])}
            if existing and existing["state"] == "Imported":
                if job:
                    inbox.link(job, existing["id"])
                g.db.commit()
                return {"id": existing["id"], "reused": True, "accepted": info["accepted"],
                        "tool": info["tool"], **read(existing["id"])}
        state = "Pending"
        if payload is None:
            state = "Inventory"
        info["attempt"] = "SecAudit-" + secrets.token_hex(16)
        with g.db:
            if ready:
                g.db.execute("UPDATE uploads SET state='Retried',sha256=sha256||':attempt:'||id WHERE id=?",
                             (ready["id"],))
            uid = g.db.execute(
                "INSERT INTO uploads(project,sha256,metadata,state) VALUES(?,?,?,?)",
                (pid, digest, json.dumps(info), state)).lastrowid
            if job:
                inbox.link(job, uid)
        if state == "Inventory":
            return {"id": uid, "coverage": coverage.summary(info, state), **info}, 201
        test = None
        try:
            if previous is not None and not info["new"]:
                test = previous
            else:
                test = dojo.send(engagement, payload, scan_type=TYPES[kind], attempt=info["attempt"],
                                 extension="xml" if xml_format else "json")
            result = dojo.read(test, engagement)
        except DojoError:
            with g.db:
                g.db.execute("UPDATE uploads SET state='Unconfirmed', test=? WHERE id=?",
                             (test, uid))
            return {"id": uid, "coverage": "Unknown",
                    "error": "Import unconfirmed. SecAudit could not verify what DefectDojo received. Check History before retrying."}, 502
        with g.db:
            info["returned_count"] = result["total"]
            g.db.execute("UPDATE uploads SET state='Imported',test=?,metadata=? WHERE id=?",
                         (test, json.dumps(info), uid))
        if kind != "nmap" and info["new"] and result["total"] != info["new"]:
            result["warning"] = "Record count differs. Review grouping or missing findings."
        return {"id": uid, "test": test, "coverage": coverage.summary(info, "Imported"),
                **{k: v for k, v in info.items() if k != "record_tags"}, **result}, 201

    @app.get("/uploads/<int:uid>")
    def read(uid):
        row = g.db.execute("""SELECT test,engagement,metadata,state FROM uploads
            JOIN projects ON project=projects.id WHERE uploads.id=?""", (uid,)).fetchone()
        if not row or not row["test"]:
            abort(404)
        return {"test": row["test"], "coverage": coverage.summary(json.loads(row["metadata"]), row["state"]),
                "details": json.loads(row["metadata"]).get("details", []),
                **dojo.read(row["test"], row["engagement"])}

    @app.get("/uploads/<int:uid>/snapshot")
    def local_report(uid):
        row = g.db.execute("SELECT metadata,created FROM uploads WHERE id=? AND state='Imported'",
                           (uid,)).fetchone()
        if not row:
            abort(404)
        info = json.loads(row["metadata"])
        if info.get("schema") != 2:
            return {"error": "No local details for this upload"}, 409
        return {"upload": uid, "created": row["created"], "tool": info["tool"],
                "coverage": coverage.summary(info, "Imported"), "details": info["details"]}

    install(app, dojo)
    coverage.install(app)
    workspace.install(app)
    results.install(app)
    activity.install(app, dojo)
    preferences.install(app, database)
    report_setup.install(app)
    inbox.install(app, issue_preview)
    return app


if __name__ == "__main__":
    from waitress import create_server

    def secret(name):
        value = Path("/run/secrets", name).read_text().strip()
        if not value:
            raise RuntimeError("Missing configuration")
        return value

    allowed = frozenset(row[4] for row in socket.getaddrinfo(
        "nginx", 8080, type=socket.SOCK_STREAM))
    database = "/data/settings.db"
    application = create_app(database, secret("session"), secret("password"),
                             Dojo(secret("token")), bytes.fromhex(secret("fingerprint")))
    server = create_server(application,
          host="0.0.0.0", port=8090,
          max_request_body_size=2_000_001, inbuf_overflow=2_100_000,
          outbuf_high_watermark=524288, outbuf_overflow=1048576)
    sys.addaudithook(outbound_policy(allowed))
    inbox.start(application, database)
    server.run()
