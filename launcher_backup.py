"""Run in a network-disabled helper, with only the source volume mounted read-only."""
from contextlib import closing
import hashlib
import hmac
import json
import re
from pathlib import Path
import sqlite3
import sys


def report_path(value):
    """Lexical checks shared by the app and the separately installed launcher."""
    if (not isinstance(value, str) or not value.isprintable() or len(value) > 500
            or any(c in value for c in ',*?"<>|') or value != value.strip()):
        raise ValueError
    path = value.replace("\\", "/")
    win = bool(re.match("^[A-Za-z]:/", path))
    if not win and (not path.startswith("/") or path.startswith("//")):
        raise ValueError
    parts = path[3 if win else 1:].removesuffix("/").split("/")
    denied = {"windows","program files","program files (x86)","programdata","appdata",
              "system volume information","recovery","$recycle.bin","users default",
              "secaudit","secrets","docker","etc","root","proc","sys","dev","run","boot",
              "bin","sbin","var","usr","data","app","mnt","net","media","volumes","opt"}
    for part in parts:
        if (not part or part.startswith(".") or part.endswith(".") or ":" in part
                or part != part.strip() or part.casefold() in denied or "~" in part
                or re.match(r"(?i)^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", part)):
            raise ValueError
    if parts[0].lower() in ("users", "home") and len(parts) <= 2:
        raise ValueError
    return (path[:1].upper() + ":/" if win else "/") + "/".join(parts)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check(db, key):
    require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "Integrity check failed")
    require(not db.execute("PRAGMA foreign_key_check").fetchall(), "Reference check failed")
    expected = hmac.digest(key, b"key-check\0v1", "sha256").hex()
    tag = db.execute("SELECT check_tag FROM local_keys WHERE id=1").fetchone()
    require(len(key) == 32 and tag and hmac.compare_digest(tag[0], expected), "Fingerprint key mismatch")
    require(not db.execute("SELECT 1 FROM uploads WHERE state='Pending'").fetchone(),
            "Import in progress")
    require(not db.execute("SELECT 1 FROM project_requests WHERE state='sending'").fetchone(),
            "Project creation in progress")
    return snapshot(db)


def snapshot(db):
    result = {}
    for name, in db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        quoted = name.replace('"', '""')
        digest = hashlib.sha256()
        for row in db.execute(f'SELECT * FROM "{quoted}" ORDER BY rowid'):
            digest.update(repr(row).encode("utf-8"))
        result[name] = digest.digest()
    return result


def read_only(path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True))


def backup(source, keyfile, folder):
    key = bytes.fromhex(keyfile.read_text().strip())
    with read_only(source) as src:
        original = check(src, key)
        target = folder / "settings.db"
        target.touch(exist_ok=False)
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
        with (folder / "fingerprint.key").open("x") as stream:
            stream.write(key.hex())
        with read_only(target) as saved:
            require(check(saved, key) == original, "Backup mismatch")


def restore(folder, restored):
    key = bytes.fromhex((folder / "fingerprint.key").read_text().strip())
    restored.touch(exist_ok=False)
    with read_only(folder / "settings.db") as saved:
        expected = check(saved, key)
        with closing(sqlite3.connect(restored)) as copy:
            saved.backup(copy)
    with read_only(restored) as reopened:
        require(check(reopened, key) == expected, "Restored data mismatch")
    return key, expected


def rehearse(folder, restored):
    key, expected = restore(folder, restored)
    sys.path.insert(0, "/app")
    from app import create_app
    from werkzeug.security import generate_password_hash
    app = create_app(restored, "isolated", generate_password_hash("isolated"), None, key)
    require(app.test_client().get("/", base_url="http://127.0.0.1:8090").status_code == 200,
            "Application readiness failed")
    with read_only(restored) as db:
        rows = check(db, key)
        require(all(rows.get(name) == value for name, value in expected.items()),
                "Existing records would change. Manual migration review required.")


if __name__ == "__main__":
    folder = Path("/backup")
    source = Path("/source/settings.db")
    keyfile = Path("/key")
    if sys.argv[1] == "folder":
        with read_only(source) as db:
            row = None
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='report_folder'").fetchone():
                row = db.execute("SELECT path,revision FROM report_folder WHERE id=1").fetchone()
            print(json.dumps(row))
    elif sys.argv[1] == "backup":
        backup(source, keyfile, folder)
    elif sys.argv[1] == "restore":
        rehearse(folder, Path("/tmp/restored.db"))
    elif sys.argv[1] == "check":
        with read_only(source) as db:
            check(db, bytes.fromhex(keyfile.read_text().strip()))
    else:
        raise SystemExit(2)
