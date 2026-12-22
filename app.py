import hmac
import json
import sqlite3
import socket
import sys
from contextlib import closing
from pathlib import Path

from flask import Flask, abort, g, request, session
from werkzeug.security import check_password_hash

from dojo import Dojo, DojoError
from policy import Scope
from reports import TYPES, fingerprint, prepare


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
    app.config.update(SECRET_KEY=key, TRUSTED_HOSTS=["127.0.0.1"],
                      SESSION_COOKIE_NAME="secaudit_session", SESSION_COOKIE_SAMESITE="Strict",
                      PERMANENT_SESSION_LIFETIME=1800, MAX_CONTENT_LENGTH=2_000_000)
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS projects(
            id INTEGER PRIMARY KEY, name TEXT UNIQUE, engagement INTEGER UNIQUE, policy TEXT);
        CREATE TABLE IF NOT EXISTS uploads(
            id INTEGER PRIMARY KEY, project INTEGER, sha256 TEXT, metadata TEXT,
            created TEXT DEFAULT CURRENT_TIMESTAMP, state TEXT, test INTEGER,
            UNIQUE(project, sha256));
        """)
        with db:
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
        if request.endpoint != "login" and not session.get("owner"):
            abort(401)
        g.db = sqlite3.connect(database)
        g.db.row_factory = sqlite3.Row

    @app.teardown_request
    def close(error):
        if "db" in g:
            g.db.close()

    @app.after_request
    def secure(response):
        response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                 "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"})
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
        if not isinstance(password, str) or not check_password_hash(password_hash, password):
            abort(401)
        session.permanent = True
        session["owner"] = True
        return {"authenticated": True}

    @app.post("/logout")
    def logout():
        session.clear()
        return "", 204

    @app.get("/projects")
    def projects():
        return {"projects": [dict(row) for row in g.db.execute("SELECT * FROM projects")]}

    @app.post("/projects")
    def project():
        body = request.get_json()
        if not isinstance(body, dict):
            raise ValueError
        name, engagement = body.get("name"), body.get("engagement")
        if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 80
                or not name.isprintable() or "<" in name or ">" in name
                or type(engagement) is not int or not 0 < engagement < 2**31):
            raise ValueError
        policy = dict(allow=body.get("allow"), exclude=body.get("exclude", []))
        Scope(**policy)
        with g.db:
            cursor = g.db.execute("INSERT INTO projects(name,engagement,policy) VALUES(?,?,?)",
                                  (name.strip(), engagement, json.dumps(policy)))
        return {"id": cursor.lastrowid}, 201

    @app.get("/uploads")
    def history():
        return {"uploads": [dict(row) for row in g.db.execute("SELECT * FROM uploads")]}

    @app.post("/projects/<int:pid>/uploads")
    @app.post("/projects/<int:pid>/uploads/<int:source>/reimport")
    def upload(pid, source=None):
        kind = request.headers.get("X-SecAudit-Format", "nmap")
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
        if request.mimetype != mime or (source is not None and kind not in TYPES):
            abort(415)
        row = g.db.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        if not row:
            abort(404)
        previous = None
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
        raw = request.get_data(cache=False)
        if kind == "zap-xml" and raw.lstrip().startswith((b"{", b"[")):
            return zap_help, 415
        project_key = hmac.digest(fingerprint_key, f"project:{pid}".encode(), "sha256")
        payload, info = prepare(kind, raw, Scope(**json.loads(row["policy"])), project_key,
                                request.headers.get("X-SecAudit-Repo-Root"))
        if source is not None:
            info["reimport_of"] = source
        purpose = "upload:" if "schema" not in info else "report-v2:"
        digest = "v1:" + fingerprint(project_key, purpose + kind, raw)
        del raw
        if "schema" in info:
            existing = g.db.execute(
                "SELECT id,test,state FROM uploads WHERE project=? AND sha256=?",
                (pid, digest)).fetchone()
            if (existing and existing["state"] == "Imported"
                    and (previous is None or previous == existing["test"])):
                return {"id": existing["id"], "reused": True, **read(existing["id"])}
        state = "Pending" if info["accepted"] else "Rejected"
        if payload is None:
            state = "Inventory"
        with g.db:
            uid = g.db.execute(
                "INSERT INTO uploads(project,sha256,metadata,state) VALUES(?,?,?,?)",
                (pid, digest, json.dumps(info), state)).lastrowid
        if state == "Rejected":
            return {"id": uid, **info}, 422
        if state == "Inventory":
            return {"id": uid, "coverage": "Unknown", **info}, 201
        try:
            test = dojo.send(row["engagement"], payload, previous, scan_type=TYPES[kind],
                             extension="xml" if xml_format else "json")
        except DojoError:
            with g.db:
                g.db.execute("UPDATE uploads SET state='Unconfirmed' WHERE id=?", (uid,))
            return {"id": uid, "error": "Import unconfirmed. Reconcile in DefectDojo."}, 502
        with g.db:
            g.db.execute("UPDATE uploads SET state='Imported',test=? WHERE id=?", (test, uid))
        result = read(uid)
        if kind != "nmap" and result["total"] != info["accepted"]:
            result["warning"] = "Record count differs. Review grouping or missing findings."
        return {"id": uid, **info, **result}, 201

    @app.get("/uploads/<int:uid>")
    def read(uid):
        row = g.db.execute("""SELECT test,engagement,metadata FROM uploads
            JOIN projects ON project=projects.id WHERE uploads.id=?""", (uid,)).fetchone()
        if not row or not row["test"]:
            abort(404)
        return {"test": row["test"], "coverage": "Unknown",
                "details": json.loads(row["metadata"]).get("details", []),
                **dojo.read(row["test"], row["engagement"])}

    @app.get("/uploads/<int:uid>/report")
    def local_report(uid):
        row = g.db.execute("SELECT metadata,created FROM uploads WHERE id=? AND state='Imported'",
                           (uid,)).fetchone()
        if not row:
            abort(404)
        info = json.loads(row["metadata"])
        if info.get("schema") != 2:
            return {"error": "No local details for this upload"}, 409
        return {"upload": uid, "created": row["created"], "tool": info["tool"],
                "coverage": "Unknown", "details": info["details"]}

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
    server = create_server(create_app("/data/settings.db", secret("session"), secret("password"),
                     Dojo(secret("token")), bytes.fromhex(secret("fingerprint"))),
          host="0.0.0.0", port=8090,
          max_request_body_size=2_000_001, inbuf_overflow=2_100_000)
    sys.addaudithook(outbound_policy(allowed))
    server.run()
