"""Coverage for retained report evidence only. No remote requests."""
import json
from ipaddress import ip_address
import time
from urllib.parse import urlsplit

from flask import abort, g, request
from policy import Scope

TOOLS = ("nmap", "subfinder", "nuclei", "zap", "semgrep", "gitleaks", "trivy")
CODE_TOOLS = frozenset(("semgrep", "gitleaks", "trivy"))
WINDOW = 30 * 86400


def observations(kind, rows, info):
    # Inputs have already passed scope and redaction. Never inspect raw text here.
    groups = {}
    tool = kind.split("-")[0]
    for i, row in enumerate(rows):
        if tool == "nmap":
            asset = row.find("address").get("addr")
            if asset in groups:
                continue
            checks = info["checked_ports"][asset]
        elif tool == "subfinder":
            asset, checks = row, ["inventory only"]
        elif tool == "nuclei":
            location = urlsplit(row["matched-at"])
            asset = location.hostname
            checks = [row["template-id"] + " @ " + row["matched-at"]]
        elif tool == "zap":
            asset = urlsplit(row.get("name")).hostname
            alert = row.find("alerts/alertitem")
            checks = [alert.findtext("pluginid") + " @ " + u.text
                      for u in alert.findall("instances/instance/uri")]
        else:
            detail = info["details"][i]
            asset = detail["target" if tool == "trivy" else "path"]
            checks = ([detail.get("VulnerabilityID") or detail.get("ID")] if tool == "trivy"
                      else [detail["rule"] + " @ line " + str(detail["line"])])
        groups.setdefault(asset, set()).update(checks)
    return [{"asset": asset, "scope": sorted(checks)} for asset, checks in groups.items()]


def classify(info, state, now):
    if state not in ("Imported", "Inventory"):
        return "Unknown", "Import not confirmed"
    run = info.get("run", {})
    end = run.get("ended")
    if run and (end is None or run.get("start") is None or not run["start"] <= end <= now):
        return "Unknown", "Invalid or missing completion time"
    if end is not None and now - end > WINDOW:
        return "Unknown", "Out of date"
    if run.get("outcome") == "error":
        return "Failed", "Report declares run failure"
    if not run:
        return "Unknown", "No completion evidence"
    if info.get("rejected"):
        return "Partial", "Some records rejected"
    if run.get("outcome") != "success":
        return "Unknown", "No completion evidence"
    if info.get("excluded"):
        return "Partial", "Some records excluded"
    if not run["hosts_complete"]:
        return "Partial", "Incomplete host accounting"
    return "Tested", "Successful run, listed observations only"


def entries(info, state, now=None):
    status, reason = classify(info, state, time.time() if now is None else now)
    tool = info["tool"].lower().split("-")[0]
    return [dict(item, tool=tool, status=status, reason=reason, source="Report",
                 finished=info.get("run", {}).get("ended"))
            for item in info.get("evidence", [])]


def summary(info, state):
    return classify(info, state, time.time())[0] if info.get("evidence") else "Unknown"


def coverage_matrix(pid, *, for_display=False):
    project = g.db.execute("SELECT policy FROM projects WHERE id=?", (pid,)).fetchone()
    if not project:
        abort(404)
    scope = Scope(**json.loads(project["policy"]))
    applicable = {}
    has_code = False

    def register(asset, tool=None, *, web_service=False):
        # A filename may also look like a domain. Use provenance, not its suffix.
        tools = applicable.setdefault(asset, set())
        if tool in CODE_TOOLS:
            tools.update(CODE_TOOLS)
            return
        tools.update(("nmap", "nuclei"))
        try:
            ip_address(asset)
        except ValueError:
            tools.add("subfinder")
            if tool is None:  # Exact, non-excluded domain from project scope.
                tools.add("zap")
        if web_service or tool in ("zap", "nuclei"):
            tools.add("zap")

    for item in scope.allow:
        if isinstance(item, str):
            if item.startswith("*."):
                continue
            asset = item
        elif item.num_addresses == 1:
            asset = item.network_address
        else:
            continue
        if not scope.reason([asset]):
            register(str(asset))
    latest, legacy = {}, []
    uncertain = set()
    now = time.time()
    for row in g.db.execute("SELECT id,state,metadata FROM uploads WHERE project=? ORDER BY id", (pid,)):
        if row["state"] in ("Discarded", "Retried"):
            continue
        info = json.loads(row["metadata"])
        tool = info["tool"].lower().split("-")[0]
        if tool in CODE_TOOLS and row["state"] == "Imported":
            has_code = True
        if "evidence" not in info:
            # An unattributed ZAP report remains Unknown in the legacy list.
            # It cannot establish that any individual web asset was checked.
            if tool != "zap":
                uncertain.add(tool)
            legacy.append(dict(upload=row["id"], tool=tool, status="Unknown", state=row["state"]))
            continue
        # A service guess or a familiar port number alone is not web evidence.
        open_ports = set()
        if tool == "nmap" and row["state"] == "Imported":
            open_ports = {(host["asset"], port) for host in info.get("open_ports", [])
                          for port in host["ports"]}
        for entry in entries(info, row["state"], now):
            asset, tool = entry["asset"], entry["tool"]
            web = any((asset, port) in open_ports and
                      entry.get("reported_services", {}).get(port) in ("http", "https")
                      for port in entry.get("confident_services", []))
            register(asset, tool, web_service=web)
            latest[asset, tool] = dict(entry, upload=row["id"], state=row["state"])
            if for_display:
                latest[asset, tool]["can_confirm"] = not any(
                    info.get(k) for k in ("run","excluded","rejected"))
    for row in g.db.execute("SELECT * FROM attestations WHERE project=? ORDER BY id", (pid,)):
        key = row["asset"], row["tool"]
        current = latest.get(key)
        if (current and current["upload"] == row["upload"] and current["state"] == "Imported"
                and current["source"] == "Report"):
            fresh = 0 <= now - row["finished"] <= WINDOW
            current.update(source="Owner manual confirmation", finished=row["finished"],
                           report_status=current["status"], status="Tested" if fresh else "Unknown",
                           reason="Owner attested listed scope" if fresh else "Owner evidence out of date")
    return {"project": pid, "freshness_days": WINDOW // 86400, "legacy": legacy, "has_code": has_code,
            "coverage": [latest.get((asset, tool), dict(asset=asset, tool=tool, scope=[],
                         status="Unknown" if tool in uncertain else "Not tested",
                         source="None", reason="No attributed evidence"))
                         for asset in sorted(applicable) for tool in TOOLS if tool in applicable[asset]]}


def install(app):
    app.get("/projects/<int:pid>/coverage")(coverage_matrix)

    @app.get("/uploads/<int:uid>/coverage")
    def detail(uid):
        row = g.db.execute("SELECT state,metadata FROM uploads WHERE id=?", (uid,)).fetchone()
        if not row:
            abort(404)
        info = json.loads(row["metadata"])
        return {"status": summary(info, row["state"]), "coverage": entries(info, row["state"])}

    @app.post("/uploads/<int:uid>/coverage/confirm")
    def owner(uid):
        body = request.get_json()
        now = time.time()
        if (not isinstance(body, dict) or body.get("confirm") is not True or
                type(body.get("finished")) is not int or not 0 <= now - body["finished"] <= WINDOW):
            abort(400)
        row = g.db.execute("SELECT project,state,metadata FROM uploads WHERE id=?", (uid,)).fetchone()
        if not row or row["state"] != "Imported":
            abort(409)
        info = json.loads(row["metadata"])
        if g.db.execute("SELECT 1 FROM attestations WHERE upload=? AND asset=?",
                        (uid, str(body.get("asset")))).fetchone():
            abort(409)
        for entry in entries(info, row["state"], now):
            if (entry["asset"] == body.get("asset") and entry["scope"] and
                    entry["scope"] == body.get("scope") and entry["reason"] == "No completion evidence"
                    and not info.get("run") and not info.get("excluded") and not info.get("rejected")):
                with g.db:
                    g.db.execute("INSERT INTO attestations(project,upload,asset,tool,finished) VALUES(?,?,?,?,?)",
                                 (row["project"], uid, entry["asset"], entry["tool"], body["finished"]))
                return {"source": "Owner manual confirmation", "upload": uid, "scope": entry["scope"]}, 201
        abort(409)
