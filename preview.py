"""Record-level validation and sanitized, append-only updates."""
import json
import re
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from reports import Excluded, RecordError, fingerprint, prepare, snapshot, unique
from evidence import observations
from policy import report_xml


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=unique)


def detect(raw):
    """Classify in memory by structure. Never use filenames or execute content."""
    text = raw.decode("utf-8-sig").strip()
    if not text:
        raise ValueError
    if text.startswith("<"):
        root = report_xml(raw)
        if root.tag == "OWASPZAPReport":
            return "zap-xml"
        if root.tag == "nmaprun":
            return "nmap"
        raise ValueError
    if not text.startswith(("{", "[")):
        from policy import rule
        for line in text.splitlines()[:10000]:
            try:
                if "/" in line or "*" in line:
                    continue
                rule(line)
            except ValueError:
                continue
            return "subfinder-txt"
        raise ValueError
    array = text.startswith("[")
    try:
        obj = parse_json(text)
    except json.JSONDecodeError:
        if array:
            raise ValueError
        obj = None
    if isinstance(obj, dict):
        signatures = sum(key in obj for key in ("site", "results", "Results", "template-id", "Secret"))
        if signatures > 1:
            raise ValueError
        if "site" in obj or "@version" in obj:
            return "zap-json"
        if "results" in obj and "Results" not in obj:
            return "semgrep"
        if "SchemaVersion" in obj and "Results" in obj and "results" not in obj:
            return "trivy"
    if isinstance(obj, list):
        rows = obj
    else:
        rows = []
        for line in text.splitlines()[:10000]:
            try:
                rows.append(parse_json(line))
            except json.JSONDecodeError:
                continue
    kinds = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        if "template-id" in row:
            kinds.add("nuclei-json" if array else "nuclei-jsonl")
        elif "host" in row and not array and not any(key in row for key in ("matched-at", "info", "matcher-name")):
            kinds.add("subfinder-jsonl")
        if "Secret" in row or "RuleID" in row:
            kinds.add("gitleaks" if array else "unsupported")
    if len(kinds) != 1 or "unsupported" in kinds:
        raise ValueError
    return kinds.pop()


def provenance(kind, raw):
    """Only retain allowlisted envelope fields. Match times are not scan times."""
    version, scanned = None, None
    if kind == "zap-xml":
        version = fromstring(raw, forbid_dtd=True).get("version")
    elif kind in ("semgrep", "trivy"):
        envelope = parse_json(raw)
        if kind == "semgrep":
            version = envelope.get("version")
        else:
            scanner = envelope.get("Trivy")
            if isinstance(scanner, dict):
                version = scanner.get("Version")
            value = envelope.get("CreatedAt")
            if isinstance(value, str) and len(value) <= 40:
                try:
                    stamp = datetime.fromisoformat(value)
                    if stamp.tzinfo:
                        scanned = stamp.astimezone(timezone.utc).isoformat()
                except (ValueError, OverflowError):
                    pass
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){1,3}", version):
        version = None
    return {"version": version, "scan_time": scanned}


def records(kind, raw):
    if kind in ("subfinder-txt", "subfinder-jsonl", "nuclei-jsonl"):
        for row in raw.splitlines():
            yield row
    elif kind == "zap-xml":
        root = fromstring(raw, forbid_dtd=True)
        if root.tag != "OWASPZAPReport":
            raise ValueError
        for site in root.findall("site"):
            for alert in site.findall("alerts/alertitem"):
                node = ET.Element(root.tag)
                group = ET.SubElement(ET.SubElement(node, "site", site.attrib), "alerts")
                group.append(alert)
                yield ET.tostring(node)
    else:
        data = parse_json(raw)
        if kind == "semgrep":
            if data.get("findings") or not isinstance(data["results"], list):
                raise ValueError
            for _ in data.get("errors", []):
                yield None
            for row in data["results"]:
                yield json.dumps({"results": [row]}).encode()
        elif kind == "trivy":
            if data["SchemaVersion"] != 2 or any(data.get(k) for k in (
                    "Secrets", "Vulnerabilities", "Misconfigurations")):
                raise ValueError
            for target in data["Results"]:
                for name in ("Vulnerabilities", "Misconfigurations", "Secrets", "Licenses"):
                    for row in target.get(name, []):
                        item = {"Target": target.get("Target"), "Class": target.get("Class"), name: [row]}
                        yield json.dumps({"SchemaVersion": 2, "Results": [item]}).encode()
        else:
            if not isinstance(data, list):
                raise ValueError
            for row in data:
                yield json.dumps([row]).encode()


def split_clean(kind, payload):
    if kind in ("nmap", "zap-xml"):
        root = fromstring(payload, forbid_dtd=True)
        if kind == "nmap":
            return list(root)
        return list(root.findall("site"))
    if kind == "nuclei-jsonl":
        return [parse_json(x) for x in payload.splitlines()]
    data = parse_json(payload)
    if kind == "semgrep":
        return data["results"]
    if kind == "trivy":
        return data["Results"]
    return data


def combine(kind, rows, original=None):
    if kind in ("nmap", "zap-xml"):
        root = (fromstring(original, forbid_dtd=True) if kind == "nmap"
                else ET.Element("OWASPZAPReport"))
        root[:] = rows
        return ET.tostring(root)
    if kind == "nuclei-jsonl":
        return b"\n".join(json.dumps(row).encode() for row in rows)
    if kind == "semgrep":
        rows = {"results": rows}
    if kind == "trivy":
        rows = {"SchemaVersion": 2, "Results": rows}
    return json.dumps(rows).encode()


def identity(kind, item):
    if kind == "semgrep":
        return [item["check_id"], item["path"], item["start"]["line"]]
    if kind == "trivy":
        if item["Vulnerabilities"]:
            v = item["Vulnerabilities"][0]
            return [item["Target"], v["PkgName"], v["InstalledVersion"], v["VulnerabilityID"]]
        return [item["Target"], item["Misconfigurations"][0]["ID"]]
    if kind.startswith("nuclei-"):
        return [item["template-id"], item["matched-at"]]
    if kind == "zap-xml":
        alert = item.find("alerts/alertitem")
        return [item.get("name"), alert.findtext("pluginid"),
                sorted(uri.text for uri in alert.findall("instances/instance/uri"))]
    return None


def report_title(kind, unit):
    from local_fields import LocalFields, MASK
    if kind == "semgrep":
        extra = parse_json(unit)["results"][0]["extra"]
        value = extra.get("title") or extra.get("metadata", {}).get("title")
    elif kind == "trivy":
        target = parse_json(unit)["Results"][0]
        value = (target.get("Vulnerabilities") or target.get("Misconfigurations") or [{}])[0].get("Title")
    else:
        return None
    if isinstance(value, str) and len(value) <= 160:
        try:
            clean = LocalFields().text(value, prose=True)
            if MASK not in clean and clean == value.strip():
                return clean
        except ValueError:
            pass


def review(kind, raw, scope, key, root=None, known=(), latest=None):
    excluded, rejected = [], []
    if kind == "nmap":
        payload, info = prepare(kind, raw, scope, key)
        for issue in info.pop("excluded"):
            destination = excluded if issue["reason"] in ("Explicit exclusion", "Outside allowed scope") else rejected
            destination.append(issue)
        rows = split_clean(kind, payload)
        info["open_ports"] = [{"asset": host.find("address").get("addr"),
                               "ports": [p.get("portid") + "/" + p.get("protocol")
                                         for p in host.findall("ports/port")]} for host in rows]
    else:
        rows, titles = [], []
        try:
            for index, unit in enumerate(records(kind, raw), 1):
                if index > 10000:
                    raise ValueError
                if unit is None:
                    rejected.append({"record": index, "reason": "Semgrep reported an analysis error"})
                    continue
                try:
                    data, meta = prepare(kind, unit, scope, key, root)
                    if kind in ("semgrep", "trivy"):
                        titles.append(report_title(kind, unit))
                    rows.extend(meta["hosts"] if data is None else split_clean(kind, data))
                except Excluded as exc:
                    excluded.append({"record": index, "reason": str(exc)})
                except RecordError as exc:
                    rejected.append({"record": index, "reason": str(exc)})
                except ValueError:
                    reason = "Malformed or unsupported " + kind + " record"
                    if kind.startswith("nuclei-"):
                        try:
                            parse_json(unit)
                        except (ValueError, UnicodeError):
                            reason = "Invalid JSON or duplicate field names."
                        else:
                            reason = "Cannot safely retain this path or report text."
                    rejected.append({"record": index, "reason": reason})
        except (AttributeError, KeyError, TypeError, RecursionError, DefusedXmlException,
                ET.ParseError, LookupError) as exc:
            raise ValueError from exc
        if not rows and not excluded and not rejected and not raw.strip():
            raise ValueError
        info = {"tool": kind, **provenance(kind, raw)}
        if any(titles):
            info["titles"] = titles
        payload = None
    info.update(accepted=len(rows), excluded=excluded, rejected=rejected)
    if kind.startswith("subfinder"):
        info["hosts"] = rows
        info["evidence"] = observations(kind, rows, info)
        return None, info
    if kind == "gitleaks" and rows:
        # Apply cross-record secret masking too, including values from rejected rows.
        from local_fields import LocalFields
        secrets = [x.get("Secret") for x in parse_json(raw) if isinstance(x, dict)]
        masker = LocalFields(secrets=secrets)
        for row in rows:
            for name in ("File", "RuleID"):
                row[name] = masker.mask_known(row[name])
    latest = latest or {}
    seen = set(known)
    revisions, changed = [], 0
    batch = {}
    new, tags = [], []
    for index, item in enumerate(rows):
        encoded = (ET.tostring(item) if isinstance(item, ET.Element)
                   else json.dumps(item, sort_keys=True).encode())
        version = fingerprint(key, "record:" + kind, encoded)
        stable = identity(kind, item)
        tag = (fingerprint(key, "identity:" + kind, json.dumps(stable).encode())
               if stable is not None else version)
        if tag in batch and batch[tag] != version:
            raise ValueError("Conflicting versions in the same report")
        if tag not in batch:
            if tag in latest and latest[tag] != version:
                changed += 1
            revisions.append({"identity": tag, "version": version, "index": index})
        batch[tag] = version
        if tag not in seen:
            new.append(item)
            seen.add(tag)
            tags.append(tag)
    info.update(unchanged=len(rows)-len(new)-changed, changed=changed, new=len(new),
                record_tags=tags, observations=revisions)
    if kind != "nmap":
        info.update(schema=2, details=snapshot(kind, combine(kind, rows)) if rows else [])
        if kind.startswith("nuclei-") or kind == "zap-xml":
            from urllib.parse import urlsplit
            # Keep identifiers separate from revision values and upload digests.
            info["web_rules"] = [row.findtext("alerts/alertitem/pluginid") if kind == "zap-xml"
                                 else row["template-id"] for row in rows]
            info["locations"] = [urlsplit(row.get("name") if kind == "zap-xml"
                                          else row["matched-at"]).netloc for row in rows]
    info["evidence"] = observations(kind, rows, info)
    info.pop("checked_ports", None)
    services = info.pop("reported_services", {})
    confident = info.pop("confident_services", {})
    for entry in info["evidence"]:
        if entry["asset"] in services:
            entry["reported_services"] = services[entry["asset"]]
            entry["confident_services"] = confident.get(entry["asset"], [])
    return combine(kind, new, payload), info
