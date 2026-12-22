"""Minimize report data in memory before persistence or API calls."""
import hmac
import re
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


def fingerprint(key, purpose, value):
    return hmac.digest(key, purpose.encode() + b"\0" + value, "sha256").hex()


def opaque(key, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError
    return fingerprint(key, "label", value.encode())[:24]


def file_label(key, path):
    label = "file-" + opaque(key, path)
    suffix = path.rpartition(".")[2]
    if "." in path and suffix in {"py", "js", "ts", "java", "env", "yaml", "json", "toml", "go"}:
        label += "." + suffix
    return label


def version(value):
    if isinstance(value, str) and re.fullmatch(r"\d{1,4}(?:\.\d{1,4}){1,3}", value, re.ASCII):
        return value
    return ""


def line(number):
    if type(number) is not int or not 0 < number < 2**31:
        raise ValueError
    return number


def leaks(raw, key):
    data = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(data, list) or not data:
        raise ValueError
    rows = []
    for entry in data:
        secret = entry["Secret"]
        if not isinstance(secret, str) or not secret.strip() or secret.strip().upper() in (
                "REDACTED", "[REDACTED]", "***"):
            raise ValueError
        file_id = file_label(key, entry["File"])
        rule = opaque(key, entry["RuleID"])
        number = line(entry["StartLine"])
        identity = json.dumps([file_id, number, rule, secret], ensure_ascii=False).encode()
        tag = fingerprint(key, "credential", identity)
        category = {"generic-api-key": "API key", "private-key": "Private key",
                    "github-pat": "GitHub token"}.get(entry["RuleID"], "Credential candidate")
        rows.append({"Description": category + " " + tag,
                     "File": file_id, "StartLine": number,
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


def nuclei(rows, scope, key):
    result = []
    if not isinstance(rows, list):
        raise ValueError
    for item in rows:
        rule = advisory(key, item["template-id"])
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


def semgrep(data, key):
    rows = []
    if data.get("errors") or data.get("findings"):
        raise ValueError
    for item in data["results"]:
        level = severity(item["extra"]["severity"], ("INFO", "WARNING", "ERROR"))
        metadata = item["extra"].get("metadata", {})
        codes = metadata.get("cwe", [])
        codes = [codes] if isinstance(codes, str) else codes
        safe = [x.split(":")[0] for x in codes if isinstance(x, str)
                and re.fullmatch(r"CWE-[1-9][0-9]{0,4}", x.split(":")[0])]
        rows.append({"check_id": opaque(key, item["check_id"]), "path": file_label(key, item["path"]),
                     "start": {"line": line(item["start"]["line"])},
                     "extra": {"message": "Review reported line", "metadata": {"cwe": safe} if safe else {},
                               "severity": level}})
    return {"results": rows}, len(rows)


def advisory(key, value):
    if isinstance(value, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,9}", value):
        return value
    return opaque(key, value)


def trivy(data, key):
    if data["SchemaVersion"] != 2 or any(data.get(k) for k in ("Secrets", "Misconfigurations", "Vulnerabilities")):
        raise ValueError
    count = 0
    targets = []
    levels = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    for target in data["Results"]:
        if target.get("Secrets") or target.get("Licenses"):
            raise ValueError
        vulns = [{"VulnerabilityID": advisory(key, row["VulnerabilityID"]),
                  "PkgName": opaque(key, row["PkgName"]), "Severity": severity(row["Severity"], levels),
                  "InstalledVersion": version(row.get("InstalledVersion")),
                  "FixedVersion": version(row.get("FixedVersion"))}
                 for row in target.get("Vulnerabilities", [])]
        configs = [{"ID": opaque(key, row["ID"]), "Title": "Configuration " + opaque(key, row["ID"]),
                    "Severity": severity(row["Severity"], levels)}
                   for row in target.get("Misconfigurations", [])]
        count += len(vulns) + len(configs)
        targets.append({"Target": file_label(key, target["Target"]), "Vulnerabilities": vulns,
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
            key = alert.findtext("pluginid")
            if not key or not re.fullmatch("[0-9]{1,8}", key):
                raise ValueError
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
                instance = ET.SubElement(instances, "instance")
                ET.SubElement(instance, "uri").text = uri
                method = source.findtext("method")
                if method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                    ET.SubElement(instance, "method").text = method
            count += 1
    if not count:
        raise ValueError
    return ET.tostring(out), count


def prepare(kind, raw, scope, key):
    try:
        if kind == "nmap":
            return sanitize(raw, scope)
        if kind in ("subfinder-txt", "subfinder-jsonl"):
            hosts = inventory(raw, kind, scope)
            return None, {"tool": kind, "accepted": len(hosts), "hosts": hosts}
        if kind == "gitleaks":
            payload, count = leaks(raw, key)
        elif kind == "zap-xml":
            payload, count = zap(raw, scope)
        else:
            if kind == "nuclei-jsonl":
                data = [json.loads(row, object_pairs_hook=unique) for row in raw.decode().splitlines()]
            else:
                data = json.loads(raw, object_pairs_hook=unique)
            if kind in ("nuclei-json", "nuclei-jsonl"):
                clean, count = nuclei(data, scope, key)
            elif kind == "semgrep":
                clean, count = semgrep(data, key)
            elif kind == "trivy":
                clean, count = trivy(data, key)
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
