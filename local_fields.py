"""Local-only report fields. Never use these records for AI."""
import html
import json
import re
import unicodedata
from urllib.parse import quote, unquote, urlsplit

from defusedxml.ElementTree import fromstring

MASK = "[REDACTED]"
CREDENTIAL = re.compile(
    r"(?i)(?:\b(?:bearer|basic)\s+\S+|"
    r"(?:access[-_]?token|api[-_]?key|password|passwd|secret|token|credential|sessionid)"
    r"""["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)|"""
    r"(?:gh[pousr]_|github_pat_|sk[-_]|gsk_|xox[baprs]-|AKIA|ASIA|AIza|glpat-|"
    r"fake[-_]|dummy[-_]|secret[-_]|token[-_]|password[-_]|api[-_]?key[-_])[a-z0-9_~-]+|"
    r"eyJ[\w-]+\.[\w-]+\.[\w-]+|[a-z0-9+_-]{32,}={0,2}|"
    r"[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,})")
PRIVATE = re.compile(
    r"(?i)-----BEGIN |(?:cookie|authorization|set-cookie|x-api-key|content-type|"
    r"request(?:body|header)?|response(?:body|header)?|headers?|body)\s*:"
    r"|<\s*(?:pre|code|script|style)\b|\x60|~~~|(?m:^\s*[\w-]+:\s*\S+.*\n)"
    r"|\b(?:x-[\w-]+|accept|user-agent|referer|origin|location)\s*:")
SENSITIVE = {"token", "tokens", "password", "secret", "secrets", "apikey", "api-key",
             "api_key", "session", "sessions", "reset", "reset-password", "auth-token",
             "users", "home", "profiles"}


def decode(value):
    if not isinstance(value, str) or len(value) > 16384:
        raise ValueError
    for _ in range(4):
        clean = unicodedata.normalize("NFKC", html.unescape(unquote(value, errors="strict")))
        if clean == value:
            break
        value = clean
    else:
        raise ValueError
    return "".join(c for c in value if unicodedata.category(c) != "Cf")


class LocalFields:
    def __init__(self, root=None, secrets=()):
        self.root = decode(root).replace("\\", "/").rstrip("/") if root else None
        self.secrets = tuple(sorted({decode(s) for s in secrets if isinstance(s, str) and s},
                                    key=len, reverse=True))

    def mask_known(self, value):
        for secret in self.secrets:
            if secret and secret in value:
                value = value.replace(secret, MASK)
        return value

    def text(self, value, *, prose=False):
        value = self.mask_known(decode(value)).strip()
        if not value:
            return ""
        if PRIVATE.search(value) or "\x00" in value:
            return MASK
        if prose:
            value = re.sub(r"(?is)<[^>]*>", " ", value)
            value = re.sub(r"(?i)https?://\S+", "[link removed]", value)
            value = re.sub(r"(?i)(?:[a-z]:)?[\\/](?:users|home)[\\/]\S+", "[path removed]", value)
            if any(x in value for x in ("{", "}", ";", "=>", "</", "$(", " = ")):
                return MASK
        elif re.search(r"(?i)(?:^|[\\/])(?:users|home|profiles)[\\/]|^[a-z]:[\\/]|://", value):
            return MASK
        if re.search(r"(?i)\b(?:access[_-]?token|password|api[_-]?key|secret|token)\s+(?:is\s+)?\S+", value):
            return MASK
        if re.search(r"(?i)(?:^|\s)(?:def |class |function |import |const |var |let )\w+", value):
            return MASK
        value = CREDENTIAL.sub(MASK, value)
        value = " ".join(value.split())
        if any(c in value for c in "<>") or len(value) > (4096 if prose else 240):
            return MASK
        return value

    def path(self, value, *, web=False):
        path = self.mask_known(decode(value)).replace("\\", "/")
        path = re.split(r"[?#]", path, maxsplit=1)[0]
        if ".." in path.split("/") or "\x00" in path:
            raise ValueError
        if not web:
            if path.startswith("~/"):
                path = path[1:]
            if self.root and path.startswith(self.root + "/"):
                path = path[len(self.root) + 1:]
            elif path.startswith("/") or re.match(r"^[a-zA-Z]:", path):
                path = re.sub(r"(?i)^(?:[a-z]:)?/(?:users|home|profiles)/[^/]+/", "/", path)
                match = re.search(r"(?i)/(src|lib|app|config|packages|tests|services|vendor|deploy)/", path)
                path = path[match.start()+1:] if match else path.rsplit("/", 1)[-1]
            path = re.sub(r"(?i)(?:^|/)(?:users|home|profiles)/[^/]+/", "/", path)
        parts = []
        hide = False
        for part in path.split("/"):
            if part in ("", "."):
                continue
            label = MASK if hide or ";" in part or "@" in part else self.text(part)
            hide = part.lower() in SENSITIVE
            if not label or ":" in label:
                label = MASK
            parts.append(label)
        result = "/".join(parts)
        if not result and not web:
            raise ValueError
        return "/" + result if web else result

    def url(self, value, origin):
        path = self.path(urlsplit(value if "://" in value else "https://" + value).path, web=True)
        return origin + quote(path, safe="/-._~")


def snapshot(kind, payload):
    """Project only cleaned fields from an already minimized payload."""
    if kind == "zap-xml":
        return [{"name": alert.findtext("alert"), "solution": alert.findtext("solution"),
                 "severity": {"0":"Info","1":"Low","2":"Medium","3":"High"}[alert.findtext("riskcode")],
                 "paths": [unquote(urlsplit(uri.text).path) for uri in alert.findall("instances/instance/uri")]}
                for alert in fromstring(payload).findall("site/alerts/alertitem")]
    if kind.startswith("nuclei-"):
        rows = (json.loads(payload) if kind == "nuclei-json"
                else [json.loads(row) for row in payload.splitlines()])
        return [{"name": x["info"]["name"], "path": unquote(urlsplit(x["matched-at"]).path),
                 "severity": x["info"]["severity"], "solution": x["info"]["remediation"]} for x in rows]
    if kind == "semgrep":
        return [{"rule": x["check_id"], "path": x["path"], "line": x["start"]["line"],
                 "severity": x["extra"]["severity"], "message": x["extra"]["message"], "fix": x["extra"]["fix"]}
                for x in json.loads(payload)["results"]]
    if kind == "gitleaks":
        return [{"rule": x["RuleID"], "path": x["File"], "line": x["StartLine"],
                 "reference": x["Description"].split()[-1][:16]} for x in json.loads(payload)]
    if kind == "trivy":
        return [{"target": target["Target"], **row} for target in json.loads(payload)["Results"]
                for row in target["Vulnerabilities"] + target["Misconfigurations"]]
    return []
