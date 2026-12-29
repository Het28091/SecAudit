"""Read-only local inbox. The worker has no destination adapter or session."""
import base64
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import threading
from contextlib import closing

from flask import abort, g, request
from policy import Scope
from preview import detect, review
from reports import fingerprint
import report_setup
import workspace

LIMIT = 2_000_000
MAX_FILES = 1000
STALE = "Folder, authorization or scope changed. Check setup."
INVALID = "Unrecognized or invalid report. Check the format and import limits."


def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS inbox_watch(
        id INTEGER PRIMARY KEY, project INTEGER, authorization INTEGER, revision INTEGER,
        baseline TEXT, active INTEGER, message TEXT, started TEXT DEFAULT CURRENT_TIMESTAMP)""")
    db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS one_inbox ON inbox_watch(active) WHERE active=1""")
    db.execute("""CREATE TABLE IF NOT EXISTS inbox_jobs(
        id INTEGER PRIMARY KEY, watch INTEGER REFERENCES inbox_watch(id), marker TEXT,
        state TEXT, message TEXT, queued TEXT DEFAULT CURRENT_TIMESTAMP, started TEXT, ended TEXT,
        kind TEXT, info TEXT, payload BLOB, digest TEXT, upload INTEGER, discarded INTEGER DEFAULT 0,
        UNIQUE(watch,marker))""")


def marker(key, name, meta):
    # Windows stat and fstat disagree about creation vs change time.
    data = (os.fsencode(name), meta.st_dev, meta.st_ino, meta.st_size, meta.st_mtime_ns,
            meta.st_ctime_ns if os.name != "nt" else None)
    return fingerprint(key, "inbox-entry", repr(data).encode())


def entries(key):
    found = {}
    with os.scandir(report_setup.INBOX) as files:
        for index, entry in enumerate(files):
            if index >= MAX_FILES:
                raise OverflowError
            if entry.name.startswith(".") or entry.name.lower().endswith((".tmp", ".part", ".crdownload")):
                continue
            try:
                meta = os.stat(entry.path, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1:
                found[marker(key, entry.name, meta)] = entry.name
    return found


def prepare(name, expected, key, pid, policy):
    """Only the subprocess sees the original report. No raw names or bytes in job storage."""
    if os.path.basename(name) != name:
        raise ValueError
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with open(report_setup.INBOX / name, "rb", opener=lambda p, _: os.open(p, flags)) as stream:
        def unchanged():
            meta = os.fstat(stream.fileno())
            return (stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                    marker(key, name, meta) == expected)
        if not unchanged():
            return {"error": "File changed before processing."}
        data = stream.read(LIMIT + 1)
        if not unchanged():
            return {"error": "File changed while being read."}
    if not data or len(data) > LIMIT:
        return {"error": "Choose a non-empty report up to 2 MB."}
    raw = data.removeprefix(b"\xef\xbb\xbf")
    kind = detect(raw)
    if kind == "zap-json":
        return {"error": "ZAP XML only. Export a Traditional XML Report."}
    project_key = hmac.digest(key, f"project:{pid}".encode(), "sha256")
    payload, info = review(kind, raw, Scope(**json.loads(policy)), project_key)
    purpose = "upload:" if "schema" not in info else "report-v2:"
    digest = "v1:" + fingerprint(project_key, purpose + kind, raw)
    return dict(kind=kind, info=info, digest=digest,
                payload=base64.b64encode(payload).decode() if payload is not None else None)


def process(name, expected, key, project, seconds):
    args = dict(name=name, expected=expected, key=key.hex(), pid=project["id"],
                policy=project["policy"], inbox=str(report_setup.INBOX))
    result = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve())],
                            input=json.dumps(args).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=seconds, check=True)
    return json.loads(result.stdout)


def active():
    return g.db.execute("SELECT * FROM inbox_watch WHERE active=1").fetchone()


def valid(watch):
    project = workspace.lookup(watch["project"])
    if not project:
        return False
    setup = report_setup.project_status(project)
    return (setup["status"] == "Authorized" and setup["record"]["id"] == watch["authorization"]
            and report_setup.settings()["revision"] == watch["revision"])


def stop(watch, message):
    g.db.execute("UPDATE inbox_watch SET active=0,message=? WHERE id=?", (message, watch["id"]))
    g.db.execute("""UPDATE inbox_jobs SET state='Failed',ended=CURRENT_TIMESTAMP,message=?
        WHERE watch=? AND state IN ('Queued','Running')""", (message, watch["id"]))


def watch_status(project):
    page = max(1, min(request.args.get("jobs_page", 1, type=int), 1000000))
    latest = g.db.execute("SELECT * FROM inbox_watch WHERE project=? ORDER BY id DESC LIMIT 1",
                          (project,)).fetchone()
    jobs = g.db.execute("""SELECT j.id,j.state,j.message,j.queued,j.started,j.ended,j.kind,j.discarded,
        j.upload,u.state AS outcome,json_extract(j.info,'$.accepted') accepted,
        json_array_length(j.info,'$.excluded') excluded,json_array_length(j.info,'$.rejected') rejected,
        j.info IS NOT NULL AS reviewed FROM inbox_jobs j JOIN inbox_watch w ON w.id=j.watch
        LEFT JOIN uploads u ON u.id=j.upload WHERE w.project=? ORDER BY j.id DESC LIMIT 26 OFFSET ?""",
                        (project, (page-1)*25)).fetchall()
    return dict(watch=latest, jobs=jobs[:25], page=page, older=len(jobs)>25)


def reviewable(pid, job):
    row = g.db.execute("""SELECT w.* FROM inbox_jobs j JOIN inbox_watch w ON w.id=j.watch
        WHERE w.project=? AND j.id=? AND j.state='Completed' AND j.upload IS NULL AND NOT j.discarded""",
                       (pid, job)).fetchone()
    return row and valid(row)


def link(job, uid):
    g.db.execute("UPDATE inbox_jobs SET upload=?,payload=NULL WHERE id=?", (uid, job))


def install(app, issue_preview):
    @app.post("/projects/<int:pid>/inbox/<action>")
    def watch_control(pid, action):
        body = request.get_json()
        if action not in ("start", "stop") or not isinstance(body, dict) or body.get("confirm") is not True:
            abort(400)
        target = workspace.lookup(pid)
        if not target:
            abort(404)
        if action == "start":
            if report_setup.project_status(target)["status"] != "Authorized":
                return {"error": STALE}, 409
            settings = report_setup.settings()
            if settings["status"] != "Connected":
                return {"error": "Connect the report folder first."}, 409
            try:
                baseline = entries(app.config["FINGERPRINT_KEY"])
            except (OverflowError, OSError):
                return {"error": "Check folder access and keep at most 1,000 entries."}, 409
        with g.db:
            g.db.execute("BEGIN IMMEDIATE")
            watch = active()
            if action == "stop":
                if not watch or watch["project"] != pid:
                    abort(409)
                stop(watch, "Stopped by owner.")
            else:
                if watch:
                    return {"error": "Stop the current folder watch before starting another."}, 409
                project = workspace.lookup(pid)
                if not project:
                    abort(404)
                setup = report_setup.project_status(project)
                if (setup["status"] != "Authorized" or setup["folder"] != "Connected" or
                        settings["revision"] != report_setup.settings()["revision"]):
                    return {"error": STALE}, 409
                g.db.execute("""INSERT INTO inbox_watch(project,authorization,revision,baseline,active,message)
                    VALUES(?,?,?,?,1,?)""", (pid, setup["record"]["id"], settings["revision"],
                    json.dumps(list(baseline)), "Watching for new files. No new reports yet."))
        return {"id": pid}

    @app.post("/projects/<int:pid>/inbox/<int:job>/preview")
    def folder_preview(pid, job):
        row = workspace.lookup(pid)
        item = g.db.execute("""SELECT j.* FROM inbox_jobs j JOIN inbox_watch w ON w.id=j.watch
            WHERE w.project=? AND j.id=? AND NOT j.discarded AND j.upload IS NULL AND j.info IS NOT NULL""",
                            (pid,job)).fetchone()
        if not row or not item:
            abort(404)
        if not valid(g.db.execute("SELECT * FROM inbox_watch WHERE id=?", (item["watch"],)).fetchone()):
            return {"error": STALE}, 409
        if g.db.execute("SELECT 1 FROM uploads WHERE project=? AND state='RetryReady'", (pid,)).fetchone():
            return {"error": "Finish the prepared retry through Upload before reviewing this job."}, 409
        return issue_preview(pid, row, item["kind"], item["payload"], json.loads(item["info"]),
                             item["digest"], job=job)

    @app.post("/projects/<int:pid>/inbox/<int:job>/discard")
    def discard(pid, job):
        body = request.get_json()
        if not workspace.lookup(pid) or not isinstance(body, dict) or body.get("confirm") is not True:
            abort(400)
        with g.db:
            changed = g.db.execute("""UPDATE inbox_jobs SET discarded=1,payload=NULL WHERE id=?
                AND upload IS NULL AND NOT discarded AND state IN ('Completed','Failed','Timed out')
                AND watch IN (SELECT id FROM inbox_watch WHERE project=?)""", (job,pid))
            if not changed.rowcount:
                abort(409)
        return {"id":pid}


class Worker:
    def __init__(self, app, database, interval=2, runner=process):
        self.app, self.database, self.interval, self.runner = app, database, interval, runner
        self.key = app.config["FINGERPRINT_KEY"]
        self.last = set()
        self.closed = threading.Event()

    def run(self):
        while not self.closed.is_set():
            try:
                self.tick()
            except (sqlite3.Error, OSError, ValueError):
                self.app.logger.warning("Inbox temporarily unavailable. Retrying.")
            self.closed.wait(self.interval)

    def tick(self):
        with self.app.app_context(), closing(sqlite3.connect(self.database)) as db:
            db.row_factory = sqlite3.Row
            g.db = db
            watch = active()
            if not watch:
                self.last = set()
                return
            if not valid(watch):
                with db:
                    stop(watch, STALE)
                return
            config = report_setup.settings()
            try:
                if config["status"] != "Connected":
                    raise OSError
                files = entries(self.key)
            except (OverflowError, OSError):
                with db:
                    stop(watch, "Watch stopped. Check folder access and the 1,000 entry limit.")
                return
            stable = set(files).intersection(self.last)
            self.last = set(files)
            with db:
                db.execute("BEGIN IMMEDIATE")
                current = active()
                if not current or current["id"] != watch["id"] or not valid(current):
                    return
                # Keep the initial snapshot across restarts. Only queue stable new versions.
                known = set(json.loads(watch["baseline"]))
                new = stable - known
                if new:
                    db.executemany("""INSERT OR IGNORE INTO inbox_jobs(watch,marker,state,message)
                        VALUES(?,?,'Queued','Waiting for local preview.')""",
                        [(watch["id"], tag) for tag in sorted(new)])
                    db.execute("UPDATE inbox_watch SET baseline=?,message=? WHERE id=?",
                               (json.dumps(list((known & set(files)) | new)),
                                "Watching for new files.", watch["id"]))
                # This single worker processes one job at a time. Recover a stranded
                # Running row if a prior result transaction failed (e.g. SQLite busy).
                job = db.execute("""SELECT * FROM inbox_jobs WHERE watch=? AND state IN ('Queued','Running')
                    ORDER BY id LIMIT 1""", (watch["id"],)).fetchone()
                if not job:
                    return
                db.execute("""UPDATE inbox_jobs SET state='Running', started=CURRENT_TIMESTAMP,
                    message='Preparing local preview.' WHERE id=?""", (job["id"],))
                project = workspace.lookup(watch["project"])
            result, state, message = {}, "Failed", INVALID
            try:
                name = files.get(job["marker"])
                if not name:
                    message = "File moved or changed before processing."
                else:
                    result = self.runner(name, job["marker"], self.key, project, config["minutes"] * 60)
                    if "error" in result:
                        message = result["error"]
                    elif not result["info"]["accepted"]:
                        message = "No accepted records. Review the reasons."
                    else:
                        state, message = "Completed", "Preview ready. Nothing sent."
            except subprocess.TimeoutExpired:
                state, message = "Timed out", "Local preview exceeded its time limit."
            except (OSError, ValueError, subprocess.CalledProcessError):
                message = "Unable to prepare a local preview."
            with db:
                db.execute("BEGIN IMMEDIATE")
                if not valid(watch):
                    stop(watch, STALE)
                    return
                db.execute("""UPDATE inbox_jobs SET state=?, message=?, ended=CURRENT_TIMESTAMP,
                    kind=?, info=?, payload=?, digest=? WHERE id=? AND state='Running'""",
                    (state, message, result.get("kind"),
                     json.dumps(result["info"]) if "info" in result else None,
                     base64.b64decode(result["payload"]) if result.get("payload") else None,
                     result.get("digest"), job["id"]))


def start(app, database):
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("""UPDATE inbox_jobs SET state='Queued',message='Resuming interrupted preview.'
            WHERE state='Running'""")
    worker = Worker(app, database)
    threading.Thread(target=worker.run, name="local-inbox", daemon=True).start()
    return worker


if __name__ == "__main__":
    args = json.load(sys.stdin)
    args["key"] = bytes.fromhex(args["key"])
    report_setup.INBOX = Path(args.pop("inbox"))
    try:
        output = prepare(**args)
    except (ValueError, OverflowError, RecursionError):
        output = {"error": INVALID}
    except OSError:
        output = {"error": "Cannot read this file. Check folder access."}
    print(json.dumps(output))
