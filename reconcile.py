"""Read-only evidence and explicit local decisions. No remote mutations."""
import json
from itsdangerous import URLSafeTimedSerializer, BadSignature
from flask import g, request, session, abort

from dojo import DojoError
from reports import TYPES
from evidence import entries, summary


def revisions(db, pid, baseline):
    latest, history = {}, {}
    cursor = db.execute("SELECT id,created,metadata FROM uploads WHERE project=? AND state='Imported' ORDER BY id",
                        (pid,))
    last = 0
    for row in cursor:
        info = json.loads(row["metadata"])
        if info.get("baseline", row["id"]) != baseline:
            continue
        last = row["id"]
        records = info.get("observations")
        if records is None:
            from reports import fingerprint
            import hmac
            from flask import current_app
            key = hmac.digest(current_app.config["FINGERPRINT_KEY"], f"project:{pid}".encode(), "sha256")
            records = []
            for index, item in enumerate(info.get("details", [])):
                if info["tool"] == "semgrep":
                    identity = [item["rule"], item["path"], item["line"]]
                elif info["tool"] == "trivy":
                    identity = ([item["target"], item["PkgName"], item["InstalledVersion"], item["VulnerabilityID"]]
                                if "VulnerabilityID" in item else [item["target"], item["ID"]])
                else:
                    continue
                records.append({"identity": fingerprint(key, "identity:" + info["tool"],
                                                        json.dumps(identity).encode()),
                                "index": index, "version": "legacy"})
            if not records:
                latest.update(dict.fromkeys(info.get("record_tags", []), "legacy"))
        for record in records:
            identity, version = record["identity"], record["version"]
            if latest.get(identity) == version:
                continue
            latest[identity] = version
            detail = info["details"][record["index"]] if info.get("details") else {}
            history.setdefault(identity, []).append(dict(upload=last, at=row["created"], values=detail))
    return last, latest, history


def inspect(dojo, db, uid, state=None):
    row = db.execute("""SELECT uploads.*,engagement FROM uploads JOIN projects
                        ON projects.id=project WHERE uploads.id=? AND state IN ('Unconfirmed','RetryReady')""",
                     (uid,)).fetchone()
    if not row or (state and row["state"] != state):
        abort(409)
    info = json.loads(row["metadata"])
    known = {x[0] for x in db.execute("SELECT test FROM uploads WHERE project=? AND id!=? AND test IS NOT NULL",
                                      (row["project"], uid))}
    tests = []
    for test in dojo.pages("tests/", {"engagement": row["engagement"]}):
        if test.get("engagement") != row["engagement"]:
            raise DojoError
        tid = test["id"]
        if tid in known:
            continue
        if row["test"] and tid != row["test"]:
            continue
        if test.get("scan_type") != TYPES[info["tool"].lower()]:
            if tid == row["test"]:
                raise DojoError
            continue
        ids = []
        for item in dojo.pages("findings/", {"test": tid}):
            if item.get("test") != tid or type(item.get("active")) is not bool:
                raise DojoError
            ids.append({"id": item["id"], "active": item["active"]})
        tests.append({"test": tid, "count": len(ids), "findings": sorted(ids, key=lambda x: x["id"]),
                      "identified": bool(row["test"] or (info.get("attempt") and
                                                         test.get("title") == info["attempt"]))})
    tests.sort(key=lambda x: x["test"])
    expected = info.get("new", info["accepted"])
    actions = ["discard"]
    if expected and ((not tests and not row["test"]) or
                     (len(tests) == 1 and tests[0]["count"] == 0)):
        actions.append("retry")
    if (len(tests) == 1 and tests[0]["count"] == expected and expected and
            tests[0]["identified"] and info["tool"].lower() != "nmap"):
        actions.append("link")
    if len(tests) > 1 or (row["test"] and not tests):
        actions = []
    if any(test["count"] for test in tests):
        actions = ["link"] if "link" in actions else []
    if row["state"] == "RetryReady" and not state:
        actions = [a for a in actions if a != "retry"]
    return {"upload": uid, "state": row["state"], "project": row["project"], "engagement": row["engagement"],
            "expected_records": expected, "tests": tests, "actions": actions,
            "match": "identified" if len(tests) == 1 and tests[0]["identified"] else "unverified"}


def install(app, dojo):
    signer = URLSafeTimedSerializer(app.secret_key, salt="reconciliation-v1")

    def stamp(evidence):
        import hashlib
        return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()

    @app.get("/uploads/<int:uid>/reconcile")
    def reconcile(uid):
        evidence = inspect(dojo, g.db, uid)
        return {**evidence, "receipt": signer.dumps([session["nonce"], stamp(evidence)])}

    @app.post("/uploads/<int:uid>/resolve")
    def resolve(uid):
        body = request.get_json()
        if not isinstance(body, dict) or body.get("confirm") is not True:
            abort(400)
        action = body.get("action")
        if not isinstance(body.get("receipt"), str):
            abort(400)
        try:
            proof = signer.loads(body["receipt"], max_age=300)
        except BadSignature:
            abort(409)
        g.db.execute("BEGIN IMMEDIATE")
        evidence = inspect(dojo, g.db, uid)
        if proof != [session["nonce"], stamp(evidence)] or action not in evidence["actions"]:
            abort(409)
        if body.get("processing_finished") is not True:
            abort(409)
        state = {"discard": "Discarded", "retry": "RetryReady", "link": "Imported"}[action]
        tid = evidence["tests"][0]["test"] if action == "link" else None
        with g.db:
            g.db.execute("UPDATE uploads SET state=?,test=coalesce(test,?) WHERE id=?", (state, tid, uid))
            g.db.execute("INSERT INTO decisions(upload,action,evidence) VALUES(?,?,?)",
                         (uid, action, json.dumps(evidence)))
        return {"id": uid, "state": state, "remote_changes": False}

    def current(uid):
        row = g.db.execute("SELECT project,metadata,created FROM uploads WHERE id=? AND state='Imported'", (uid,)).fetchone()
        if not row:
            abort(404)
        info = json.loads(row["metadata"])
        if not info.get("observations") and not (info.get("details") and info["tool"] in ("semgrep", "trivy")):
            abort(409)
        baseline = info.get("baseline", uid)
        generation, _, items = revisions(g.db, row["project"], baseline)
        return row, info, baseline, generation, items

    @app.get("/uploads/<int:uid>/history")
    def finding_history(uid):
        *_, items = current(uid)
        return {"findings": [{"identity": key, "latest": values[-1], "history": values}
                             for key, values in items.items()], "status_source": "DefectDojo"}

    @app.get("/uploads/<int:uid>/findings")
    @app.get("/uploads/<int:uid>/priority")
    @app.get("/uploads/<int:uid>/report")
    def latest_view(uid):
        if request.path.endswith("/report"):
            record = g.db.execute("SELECT metadata,state,created FROM uploads WHERE id=?",
                                  (uid,)).fetchone()
            if not record or record["state"] not in ("Imported", "Inventory"):
                abort(404)
            meta = json.loads(record["metadata"])
            if record["state"] == "Inventory" or meta["tool"].lower() == "nmap":
                if not meta.get("evidence"):
                    return {"error": "No retained scope for this historical upload"}, 409
                return dict(upload=uid, created=record["created"], tool=meta["tool"],
                            coverage=summary(meta, record["state"]),
                            details=entries(meta, record["state"]), export_type="Scoped observations")
        row, info, baseline, generation, items = current(uid)
        if info.get("schema") != 2:
            return {"error": "No local details for this upload"}, 409
        ranks = {"critical": 0, "error": 1, "high": 1, "warning": 2,
                 "medium": 2, "low": 3, "info": 4}
        findings = []
        for key, versions in items.items():
            last = versions[-1]
            values = last["values"]
            level = values.get("severity", values.get("Severity", "unknown"))
            findings.append(dict(identity=key, upload=last["upload"], values=values,
                                 priority=ranks.get(level.lower(), 5)))
        if request.path.endswith("/priority"):
            findings.sort(key=lambda finding: finding["priority"])
        result = dict(upload=uid, baseline=baseline, through_upload=generation,
                      tool=info["tool"], coverage="Unknown", status_source="DefectDojo")
        if request.path.endswith("/report"):
            return dict(result, created=row["created"], details=[x["values"] for x in findings],
                        export_type="Current findings", upload_scope=entries(info, "Imported"))
        return dict(result, findings=findings)
