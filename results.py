"""Local owner review. Only confirmed, minimized observations enter the results list."""
from collections import Counter, defaultdict
import hmac
import json
from xml.etree import ElementTree as ET
from urllib.parse import urlencode

from flask import abort, current_app, g, request, render_template

from local_fields import LocalFields, MASK
from reports import fingerprint

LEVELS = ("Critical", "High", "Medium", "Low", "Info", "Unknown")
STATES = ("Open", "Fixed", "Risk accepted", "False positive")
ACTIONS = {"Mark fixed": "Fixed", "Accept risk": "Risk accepted",
           "False positive": "False positive", "Reopen": "Open"}
TOOLS = {"nmap": "Nmap", "semgrep": "Semgrep", "trivy": "Trivy",
         "gitleaks": "Gitleaks", "zap": "ZAP", "nuclei": "Nuclei"}
SERVICES = {
    "http": "HTTP serves web pages and application requests.",
    "https": "HTTPS carries web requests over an encrypted connection.",
    "ssh": "SSH provides encrypted remote administration.",
    "smtp": "SMTP transfers outgoing email.",
    "domain": "DNS translates names into network addresses.",
    "ftp": "FTP transfers files between systems.",
    "imap": "IMAP synchronizes mailboxes across devices.",
    "pop3": "POP3 downloads messages from a mail server.",
    "ntp": "NTP synchronizes system clocks.",
    "msrpc": "Microsoft Remote Procedure Call lets Windows programs request work from other services.",
}


def service_detail(asset, port, evidence):
    name = evidence.get("reported_services", {}).get(port)
    title = "Unknown service"
    message = "This port was reported open. The report does not reliably identify the service."
    if name in SERVICES:
        label = "DNS" if name == "domain" else name.upper()
        if port in evidence.get("confident_services", []):
            title = label + " service"
            message = "Nmap reported " + label + ". " + SERVICES[name]
        else:
            message = "Nmap suggested " + label + " (uncertain). " + SERVICES[name]
    if asset.startswith("127."):
        message += " This loopback scan does not show whether other computers can reach the service."
    return title + " · Open port " + port, "An open port is an observation. It does not prove a vulnerability. " + message


def legacy_ports(meta, key):
    # A checked port need not have been open. Require the original sanitized host HMAC.
    tags = {o["identity"] for o in meta.get("observations", [])}
    for entry in meta.get("evidence", []):
        ports = entry["scope"]
        host = ET.Element("host")
        ET.SubElement(host, "address", addr=entry["asset"], addrtype="ipv4")
        ET.SubElement(host, "hostnames")
        group = ET.SubElement(host, "ports")
        for label in sorted(ports, key=lambda p: (p.split("/")[1], int(p.split("/")[0]))):
            number, protocol = label.split("/")
            item = ET.SubElement(group, "port", protocol=protocol, portid=number)
            ET.SubElement(item, "state", state="open")
        if fingerprint(key, "record:nmap", ET.tostring(host)) in tags:
            yield {"asset": entry["asset"], "ports": ports}


def records(meta, key):
    kind = meta["tool"].lower()
    if kind == "nmap":
        by_asset = {e["asset"]: e for e in meta.get("evidence", [])}
        for host in meta["open_ports"]:
            for port in host["ports"]:
                loc = host["asset"] + " · " + port
                title, message = service_detail(host["asset"], port, by_asset.get(host["asset"], {}))
                yield fingerprint(key, "port", loc.encode()), dict(
                    name=title, path=loc, severity="Info", message=message,
                    fix="Check whether the service is required and approved for this host.")
        return
    details = meta.get("details", [])
    locations = meta.get("locations", [])
    observations = meta.get("observations") or []
    if not observations and kind in ("semgrep", "trivy"):
        for i, d in enumerate(details):
            if kind == "semgrep":
                stable = [d["rule"], d["path"], d["line"]]
            elif "VulnerabilityID" in d:
                stable = [d["target"], d["PkgName"], d["InstalledVersion"], d["VulnerabilityID"]]
            else:
                stable = [d["target"], d["ID"]]
            observations.append(dict(index=i, identity=fingerprint(
                key, "identity:" + kind, json.dumps(stable).encode())))
    for obs in observations:
        index = obs["index"]
        if index < len(details):
            detail = details[index].copy()
            titles = meta.get("titles", [])
            if index < len(titles) and titles[index]:
                detail["name"] = titles[index]
            detail["source"] = kind.split("-")[0]
            rules = meta.get("web_rules", [])
            if index < len(rules):
                detail["web_rule"] = rules[index]
            if index < len(locations):
                detail["asset"] = locations[index]
            yield obs["identity"], detail


def describe(item):
    level = (item.get("severity") or item.get("Severity") or "Unknown").title()
    level = {"Error": "High", "Warning": "Medium"}.get(level, level)
    path = item.get("path") or item.get("target") or ", ".join(item.get("paths", []))
    if item.get("line"):
        path += " · line " + str(item["line"])
    if item.get("asset"):
        path = item["asset"] + " · " + path
    name = item.get("name") or item.get("rule") or item.get("VulnerabilityID") or item.get("ID")
    if item.get("PkgName"):
        name += " · " + item["PkgName"] + " " + item.get("InstalledVersion", "")
    fix = item.get("solution") or item.get("fix")
    if item.get("FixedVersion"):
        fix = "Fixed version: " + item["FixedVersion"]
    if not fix or fix == MASK:
        fix = {
            "semgrep": "Review the highlighted line with the code owner and add a regression test.",
            "trivy": "Check the package advisory for a supported update." if item.get("PkgName")
                     else "Compare the listed configuration with the approved baseline.",
            "gitleaks": "Ask the credential owner to verify the match and rotate any exposed credential.",
            "zap": "Ask the application owner to review the reported path against the alert guidance.",
            "nuclei": "Compare the reported path with the template guidance before changing the application.",
        }.get(item.get("source"), "Ask the asset owner to verify this report entry.")
    return dict(name=name, location=path, severity=level if level in LEVELS else "Unknown",
                fix=fix, rule=item.get("rule") or item.get("VulnerabilityID") or item.get("ID"),
                message=item.get("message") or "", reference=item.get("reference", ""))


def collect(pid=None, upload=None):
    found, incomplete = {}, []
    projects = g.db.execute("""SELECT id,name FROM projects WHERE
        (? IS NULL AND id NOT IN (SELECT project FROM test_projects)) OR id=?""", (pid, pid))
    for project in projects.fetchall():
        p = project["id"]
        key = hmac.digest(current_app.config["FINGERPRINT_KEY"], f"project:{p}".encode(), "sha256")
        events = defaultdict(list)
        for event in g.db.execute("SELECT * FROM finding_events WHERE project=? ORDER BY id", (p,)):
            events[event["identity"]].append(dict(event))
        for row in g.db.execute("""SELECT id,metadata,created FROM uploads
                WHERE project=? AND state='Imported' ORDER BY id""", (p,)):
            meta = json.loads(row["metadata"])
            tool = TOOLS.get(meta["tool"].lower().split("-")[0])
            partial = False
            if tool == "Nmap" and "open_ports" not in meta:
                meta["open_ports"] = list(legacy_ports(meta, key))
                partial = len(meta["open_ports"]) < meta.get("accepted", 0)
            seen = 0
            for identity, detail in records(meta, key):
                seen += 1
                obj = found.setdefault((p, identity), dict(project=p, project_name=project["name"],
                    tool=tool, identity=identity, history=[], events=events[identity], imports=[]))
                obj["imports"].append(row["id"])
                obj["web_rule"] = detail.get("web_rule")
                data = describe(detail)
                if not obj["history"] or data != obj["history"][-1]["data"]:
                    obj["history"].append(dict(at=row["created"], data=data))
                obj.update(**data, upload=row["id"], at=row["created"])
            if (not upload or upload == row["id"]) and (not seen or partial):
                incomplete.append(row["id"])
    output = []
    for obj in found.values():
        if upload and upload not in obj["imports"]:
            continue
        event = obj["events"][-1] if obj["events"] else {}
        status = event.get("status", "Open")
        obj.update(status=status, priority=event.get("priority") or obj["severity"],
                   override=event.get("priority"), revision=event.get("id", 0),
                   changed=len(obj["history"]) > 1,
                   review=status in ("Fixed", "False positive") and obj["upload"] > event["reviewed"])
        output.append(obj)
    return output, incomplete


def available(item):
    actions = [a for a, s in ACTIONS.items() if s != item["status"] or item["review"]]
    actions.append("Override priority")
    if item["override"]:
        actions.append("Reset priority")
    if item["revision"]:
        actions.append("Undo last decision")
    return actions


def install(app):
    @app.post("/projects/<int:pid>/results/<identity>/decision")
    def decide(pid, identity):
        body = request.get_json()
        if not isinstance(body, dict) or body.get("confirm") is not True:
            abort(400)
        reason = body.get("reason")
        if (not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 500
                or LocalFields().text(reason.strip(), prose=True) != reason.strip() or MASK in reason):
            return {"error": "Use a short plain-language reason without secrets, links or code."}, 400
        g.db.execute("BEGIN IMMEDIATE")
        item = next((x for x in collect(pid)[0] if x["identity"] == identity), None)
        if not item:
            abort(404)
        if any(type(body.get(k)) is not int or body[k] != item[k] for k in ("revision", "upload")):
            return {"error": "This finding changed. Reload and review it again."}, 409
        action = body.get("action")
        if action not in available(item):
            abort(400)
        status, priority = item["status"], item["override"]
        reviewed = item["events"][-1]["reviewed"] if item["events"] else 0
        if action in ACTIONS:
            status, reviewed = ACTIONS[action], item["upload"]
        elif action == "Override priority":
            priority = body.get("priority")
            if priority not in LEVELS[:-1]:
                abort(400)
        elif action == "Reset priority":
            priority = None
        else:
            prior = item["events"][-2] if len(item["events"]) > 1 else {}
            status, priority, reviewed = prior.get("status", "Open"), prior.get("priority"), prior.get("reviewed", 0)
        with g.db:
            g.db.execute("""INSERT INTO finding_events
                (project,identity,upload,action,reason,status,priority,reviewed) VALUES(?,?,?,?,?,?,?,?)""",
                (pid, identity, item["upload"], action, reason.strip(), status, priority, reviewed))
        return {"status": status, "storage": "SecAudit only"}, 201

    @app.get("/results")
    def results_page():
        args = request.args
        pid = args.get("project", type=int)
        upload = args.get("upload", type=int)
        projects = g.db.execute("""SELECT id,name,project IS NOT NULL AS test FROM projects
            LEFT JOIN test_projects ON project=id WHERE id NOT IN (SELECT project FROM visibility WHERE hidden=1) ORDER BY name COLLATE NOCASE""").fetchall()
        if ("project" in args and pid not in [p["id"] for p in projects]) or ("upload" in args and (
                not upload or upload >= 2**63 or not
                g.db.execute("SELECT 1 FROM uploads WHERE id=? AND project=? AND state='Imported'",
                             (upload, pid)).fetchone())):
            abort(404)
        rows, incomplete = collect(pid, upload)
        focus = None
        if "item" in args:
            focus = next((x for x in rows if x["identity"] == args["item"] and x["project"] == pid), None)
            if not focus:
                abort(404)
        counts = Counter(x["severity"] for x in rows)
        filters = {"severity": LEVELS, "tool": tuple(TOOLS.values()), "status": STATES,
                   "priority": LEVELS}
        query = args.get("q", "").casefold()
        matches = [x for x in rows if all(not args.get(k) or args[k] == x[k] for k in filters)
                   and (not args.get("review") or x["review"])
                   and query in " ".join(x[k] for k in ("name", "location", "project_name", "fix")).casefold()]
        order = args.get("sort")
        matches.sort(key=lambda x: -x["upload"] if order == "Newest" else (
            LEVELS.index(x["severity" if order == "Severity" else "priority"]), -x["review"], -x["upload"]))
        pages = max(1, (len(matches)+19)//20)
        page = min(pages, max(1, args.get("page", 1, type=int)))
        def link(**changes):
            params = {**args.to_dict(), **changes}
            return "/results?" + urlencode({k:v for k,v in params.items() if v is not None})
        return render_template("results.html", projects=projects, pid=pid, upload=upload,
            rows=matches[(page-1)*20:page*20], total=len(matches), counts=counts, page=page,
            pages=pages, levels=LEVELS, filters=filters, link=link, focus=focus,
            actions=available(focus) if focus else [], incomplete=len(incomplete),
            reviews=sum(x["review"] for x in rows))
