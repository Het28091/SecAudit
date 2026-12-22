"""Minimize report data in memory before persistence or API calls."""
import hashlib
import ipaddress
import json
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException

from policy import domain, sanitize


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate keys")
    return result


def opaque(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError
    return hashlib.sha256(value.encode()).hexdigest()[:24]


def line(number):
    if type(number) is not int or not 0 < number < 2**31:
        raise ValueError
    return number


def leaks(raw):
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, list) or not data:
        raise ValueError
    rows = []
    for entry in data:
        file_id = opaque(entry["File"])
        rule = opaque(entry["RuleID"])
        rows.append({"Description": "Credential candidate " + rule,
                     "File": "file-" + file_id, "StartLine": line(entry["StartLine"]),
                     "RuleID": rule, "Secret": "[REDACTED]"})
    return json.dumps(rows).encode(), len(rows)


TYPES = {"gitleaks": "Gitleaks Scan", "nmap": "Nmap Scan", "zap-xml": "ZAP Scan",
         "semgrep": "Semgrep JSON Report", "trivy": "Trivy Scan",
         "nuclei-json": "Nuclei Scan", "nuclei-jsonl": "Nuclei Scan"}


def allowed_host(value, scope):
    if not isinstance(value, str) or not value.isascii() or "%" in value:
        raise ValueError
    try:
        asset = ipaddress.ip_address(value)
    except ValueError:
        asset = domain(value)
    if scope.reason([asset]):
        raise ValueError
    return str(asset)


def origin(value, scope):
    if not isinstance(value, str) or any(ord(c) <= 32 for c in value):
        raise ValueError
    url = urlsplit(value if "://" in value else "https://" + value)
    if url.scheme not in {"http", "https"} or url.username is not None:
        raise ValueError
    name = allowed_host(url.hostname, scope)
    if ":" in name:
        name = "[" + name + "]"
    return url.scheme + "://" + name + (f":{url.port}" if url.port else "")


def severity(value, choices):
    if value not in choices:
        raise ValueError
    return value


def inventory(raw, kind, scope):
    hosts = []
    for record in raw.decode().splitlines():
        if kind == "subfinder-jsonl":
            record = json.loads(record, object_pairs_hook=unique)["host"]
        hosts.append(allowed_host(record, scope))
    if not hosts:
        raise ValueError
    return hosts


def nuclei(rows, scope):
    result = []
    if not isinstance(rows, list):
        raise ValueError
    for item in rows:
        rule = opaque(item["template-id"])
        target = origin(item["matched-at"], scope)
        if "host" in item and urlsplit(origin(item["host"], scope)).hostname != urlsplit(target).hostname:
            raise ValueError
        if "ip" in item:
            allowed_host(item["ip"], scope)
        level = severity(item["info"]["severity"], ("info", "low", "medium", "high", "critical"))
        result.append({"template-id": rule, "matched-at": target, "type": "http",
                       "info": {"name": "Report rule " + rule, "severity": level}})
        if item.get("type") not in ("http", "https"):
            raise ValueError
    return result, len(result)


def semgrep(data):
    rows = []
    if data.get("errors") or data.get("findings"):
        raise ValueError
    for item in data["results"]:
        level = severity(item["extra"]["severity"], ("INFO", "WARNING", "ERROR"))
        rows.append({"check_id": opaque(item["check_id"]), "path": "file-" + opaque(item["path"]),
                     "start": {"line": line(item["start"]["line"])},
                     "extra": {"message": "[REDACTED]", "metadata": {}, "severity": level}})
    return {"results": rows}, len(rows)


def trivy(data):
    if data["SchemaVersion"] != 2 or any(data.get(k) for k in ("Secrets", "Misconfigurations", "Vulnerabilities")):
        raise ValueError
    count = 0
    targets = []
    levels = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    for target in data["Results"]:
        if target.get("Secrets") or target.get("Licenses"):
            raise ValueError
        vulns = [{"VulnerabilityID": opaque(row["VulnerabilityID"]),
                  "PkgName": opaque(row["PkgName"]), "Severity": severity(row["Severity"], levels)}
                 for row in target.get("Vulnerabilities", [])]
        configs = [{"ID": opaque(row["ID"]), "Title": "Configuration " + opaque(row["ID"]),
                    "Severity": severity(row["Severity"], levels)}
                   for row in target.get("Misconfigurations", [])]
        count += len(vulns) + len(configs)
        targets.append({"Target": opaque(target["Target"]), "Vulnerabilities": vulns,
                        "Misconfigurations": configs})
    return {"SchemaVersion": 2, "Results": targets}, count


def zap(raw, scope):
    root = fromstring(raw, forbid_dtd=True)
    if root.tag != "OWASPZAPReport":
        raise ValueError
    out = ET.Element("OWASPZAPReport")
    count = 0
    for site in root.findall("site"):
        site_url = origin(site.get("name"), scope)
        group = ET.SubElement(ET.SubElement(out, "site", name=site_url), "alerts")
        for alert in site.findall("alerts/alertitem"):
            key = opaque(alert.findtext("pluginid"))
            risk = severity(alert.findtext("riskcode"), ("0", "1", "2", "3"))
            item = ET.SubElement(group, "alertitem")
            for tag, text in dict(pluginid=key, alert="Alert " + key, riskcode=risk,
                                  desc="[REDACTED]", solution="[REDACTED]", reference="None").items():
                ET.SubElement(item, tag).text = text
            instances = ET.SubElement(item, "instances")
            for source in alert.findall("instances/instance"):
                uri = origin(source.findtext("uri"), scope)
                if uri != site_url:
                    raise ValueError
                ET.SubElement(ET.SubElement(instances, "instance"), "uri").text = uri
            count += 1
    if not count:
        raise ValueError
    return ET.tostring(out), count


def prepare(kind, raw, scope):
    try:
        if kind == "nmap":
            return sanitize(raw, scope)
        if kind in ("subfinder-txt", "subfinder-jsonl"):
            hosts = inventory(raw, kind, scope)
            return None, {"tool": kind, "accepted": len(hosts), "hosts": hosts}
        if kind == "gitleaks":
            payload, count = leaks(raw)
        elif kind == "zap-xml":
            payload, count = zap(raw, scope)
        else:
            if kind == "nuclei-jsonl":
                data = [json.loads(row, object_pairs_hook=unique) for row in raw.decode().splitlines()]
            else:
                data = json.loads(raw, object_pairs_hook=unique)
            if kind in ("nuclei-json", "nuclei-jsonl"):
                clean, count = nuclei(data, scope)
            elif kind == "semgrep":
                clean, count = semgrep(data)
            elif kind == "trivy":
                clean, count = trivy(data)
            else:
                raise ValueError
            payload = json.dumps(clean).encode()
            if kind == "nuclei-jsonl":
                payload = b"\n".join(json.dumps(row).encode() for row in clean)
        if not count:
            raise ValueError
        return payload, {"tool": kind, "accepted": count}
    except (AttributeError, KeyError, TypeError, RecursionError, ET.ParseError,
            DefusedXmlException, LookupError, OverflowError) as exc:
        raise ValueError from exc
