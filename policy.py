"""Pure scope and data minimization. Never resolve or contact a reported asset."""
import ipaddress as ip
import re
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import fromstring
from defusedxml.common import DefusedXmlException


def domain(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError
    name = value.lower().removesuffix(".")
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not labels[-1].isalpha():
        raise ValueError
    for label in labels:
        if label.startswith("xn--") or not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label
        ):
            raise ValueError
    return name


def rule(value):
    if not isinstance(value, str):
        raise ValueError
    try:
        if "%" in value:
            raise ValueError
        return ip.ip_network(value)
    except ValueError:
        return "*." + domain(value[2:]) if value.startswith("*.") else domain(value)


class Scope:
    def __init__(self, allow, exclude):
        if not allow or any(type(x) is not list or len(x) > 256 for x in (allow, exclude)):
            raise ValueError
        self.allow = list(map(rule, allow))
        self.exclude = list(map(rule, exclude))

    @staticmethod
    def matches(asset, rules):
        for item in rules:
            if isinstance(item, str) and isinstance(asset, str):
                if item == asset or (item.startswith("*.") and asset.partition(".")[2] == item[2:]):
                    return True
            elif not isinstance(item, str) and not isinstance(asset, str) and asset in item:
                return True
        return False

    def reason(self, assets):
        if any(self.matches(a, self.exclude) for a in assets):
            return "Explicit exclusion"
        if not all(self.matches(a, self.allow) for a in assets):
            return "Outside allowed scope"
        return None


def clean_host(host, scope):
    addresses = [a for a in host.findall("address") if a.get("addrtype") != "mac"]
    if len(addresses) != 1 or addresses[0].get("addrtype") != "ipv4":
        raise ValueError
    addr = ip.IPv4Address(addresses[0].get("addr", ""))
    names = []
    for node in host.findall("hostnames/hostname"):
        if (addr == ip.IPv4Address("127.0.0.1") and node.get("type") == "PTR"
                and node.get("name") == "localhost"):
            # This alias grants no access. The numeric address must pass policy.
            continue
        names.append(domain(node.get("name")))
    reason = scope.reason([addr, *names])
    if reason:
        return None, {"address": str(addr), "reason": reason}
    clean = ET.Element("host")
    ET.SubElement(clean, "address", addr=str(addr), addrtype="ipv4")
    ET.SubElement(clean, "hostnames")
    ports = ET.SubElement(clean, "ports")
    for entry in host.findall("ports/port"):
        protocol = entry.get("protocol")
        number = entry.get("portid", "")
        state = entry.find("state")
        if (protocol not in ("tcp", "udp") or not re.fullmatch("[0-9]{1,5}", number)
                or not 1 <= int(number) <= 65535 or state is None
                or state.get("state") not in ("open", "closed", "filtered", "unfiltered",
                                              "open|filtered", "closed|filtered")):
            raise ValueError
        if state.get("state") == "open":
            port = ET.SubElement(ports, "port", protocol=protocol, portid=str(int(number)))
            ET.SubElement(port, "state", state="open")
    if not len(ports):
        return None, {"address": str(addr), "reason": "No supported open port records"}
    return clean, None


def report_xml(raw):
    """Allow Nmap's exact empty prolog marker. Never load a stylesheet or DTD."""
    raw = raw.removeprefix(b"\xef\xbb\xbf")
    body, removed = re.subn(
        rb'\A((?:<\?xml[ \t\r\n]+[^<>?]*\?>)?[ \t\r\n]*)<!DOCTYPE nmaprun>',
        rb'\1', raw, count=1)
    try:
        root = fromstring(body, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ET.ParseError, DefusedXmlException, LookupError, OverflowError) as exc:
        raise ValueError from exc
    if removed and root.tag != "nmaprun":
        raise ValueError
    return root


def sanitize(raw, scope):
    root = report_xml(raw)
    try:
        if root.tag != "nmaprun" or root.get("scanner") != "nmap":
            raise ValueError
        start = int(root.get("start", ""))
        timestamp = datetime.fromtimestamp(start, timezone.utc).isoformat()
        if start < 0 or not root.findall("host"):
            raise ValueError
    except (OverflowError, OSError) as exc:
        raise ValueError from exc
    out = ET.Element("nmaprun", scanner="nmap", start=str(start))
    rejected = []
    checked = {}
    services = {}
    confident = {}
    for index, host in enumerate(root.findall("host"), 1):
        if index > 1000:
            raise ValueError
        try:
            item, error = clean_host(host, scope)
        except ValueError:
            item, error = None, {"reason": "Invalid or unsupported host record"}
        if error:
            rejected.append({"record": index, **error})
        else:
            out.append(item)
            asset = item.find("address").get("addr")
            checked.setdefault(asset, set()).update(
                str(int(port.get("portid"))) + "/" + port.get("protocol")
                for port in host.findall("ports/port"))
            for port in host.findall("ports/port"):
                service = port.find("service")
                if service is None or service.get("name") not in {
                        "http", "https", "ssh", "smtp", "domain", "ftp", "imap", "pop3", "ntp", "msrpc"}:
                    continue
                label = str(int(port.get("portid"))) + "/" + port.get("protocol")
                services.setdefault(asset, {})[label] = service.get("name")
                if service.get("method") == "probed" and service.get("conf") == "10":
                    confident.setdefault(asset, set()).add(label)
                elif asset in confident:
                    confident[asset].discard(label)
    version = root.get("version", "")
    # Retain only the run outcome and time, never arguments or error text.
    finishes = root.findall("runstats/finished")
    outcome, ended = None, None
    if len(finishes) == 1 and len(root.findall("runstats")) == 1:
        record = finishes[0]
        if record.get("exit") in ("success", "error"):
            outcome = record.get("exit")
        if re.fullmatch("[0-9]{1,11}", record.get("time", "")):
            ended = int(record.get("time"))
    hosts = root.findall("host")
    summary = root.findall("runstats/hosts")
    complete = (len(checked) == len(hosts) and len(summary) == 1 and len(finishes) == 1
                and not finishes[0].get("errormsg") and summary[0].get("total") == str(len(hosts))
                and summary[0].get("up") == str(len(hosts)) and summary[0].get("down") == "0"
                and all(len(h.findall("status")) == 1 and h.find("status").get("state") == "up"
                        for h in hosts))
    return ET.tostring(out), {
        "checked_ports": {asset: sorted(ports) for asset, ports in checked.items()},
        "reported_services": services, "confident_services": {a: sorted(v) for a, v in confident.items()},
        "run": {"outcome": outcome, "ended": ended, "start": start, "hosts_complete": complete},
        "tool": "Nmap", "version": version if re.fullmatch(r"\d{1,3}\.\d{1,3}", version) else None,
        "scan_time": timestamp, "accepted": len(out), "excluded": rejected,
    }
