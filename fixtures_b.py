"""Generated examples only, reserved domains and documentation addresses."""
import json
from xml.etree import ElementTree as ET

NMAP_FULL = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.95 scan initiated Tue Nov 14 22:13:20 2023 as: PRIVATE_COMMAND -->
<nmaprun scanner="nmap" args="PRIVATE_ARGS" start="1700000000" version="7.95" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="3" services="80,443,8080"/>
<verbose level="0"/><debugging level="0"/>
<host starttime="1700000000" endtime="1700000001">
<status state="up" reason="syn-ack" reason_ttl="64"/>
<address addr="192.0.2.7" addrtype="ipv4"/>
<hostnames><hostname name="library.example.test" type="PTR"/></hostnames>
<ports><extraports state="closed" count="2"><extrareasons reason="resets" count="2"/></extraports>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack" reason_ttl="64"/>
<service name="https" product="PRIVATE_BANNER" method="probed" conf="10"/>
<script id="http-title" output="PRIVATE_TITLE"/></port></ports>
<times srtt="100" rttvar="50" to="100000"/></host>
<runstats><finished time="1700000001" elapsed="1.00" summary="PRIVATE_SUMMARY" exit="success"/>
<hosts up="1" down="0" total="1"/></runstats></nmaprun>
"""


def examples(marker):
    yield "subfinder-txt", b"a.example.test\nb.example.test\n"
    yield "subfinder-jsonl", "\n".join(json.dumps({"host": x + ".example.test", "source": marker})
                                        for x in ("a", "b")).encode()
    yield "nmap", (f'<nmaprun scanner="nmap" start="1700000000"><host>'
                   f'<address addrtype="ipv4" addr="192.0.2.7"/><ports>'
                   f'<port protocol="tcp" portid="1"><state state="open"/>'
                   f'<script output="{marker}"/></port>'
                   f'<port protocol="tcp" portid="2"><state state="open"/></port>'
                   f'</ports></host></nmaprun>').encode()
    rows = [{"template-id": f"CVE-2099-900{i}", "type": "http",
             "host": f"https://{i}.example.test", "response": marker,
             "matched-at": f"https://{i}.example.test/?x={marker}",
             "info": {"name": marker, "severity": "low"}} for i in (1, 2)]
    yield "nuclei-json", json.dumps(rows).encode()
    yield "nuclei-jsonl", "\n".join(map(json.dumps, rows)).encode()
    alerts = [dict(pluginid=str(i), alert=f"Example {i}", riskcode="1", desc="Example",
                   solution="Review", reference="None",
                   instances=[dict(uri="https://a.example.test/", method="GET")]) for i in (1, 2)]
    yield "zap-json", json.dumps({"site": [{"@name": "https://a.example.test",
                                            "alerts": alerts}]}).encode()
    root = ET.Element("OWASPZAPReport")
    site = ET.SubElement(root, "site", name="https://a.example.test")
    group = ET.SubElement(site, "alerts")
    for alert in alerts:
        item = ET.SubElement(group, "alertitem")
        for key, value in alert.items():
            if key != "instances":
                ET.SubElement(item, key).text = value
        instance = ET.SubElement(ET.SubElement(item, "instances"), "instance")
        ET.SubElement(instance, "uri").text = "https://a.example.test/"
        ET.SubElement(instance, "method").text = "GET"
        ET.SubElement(instance, "requestheader").text = marker
    yield "zap-xml", ET.tostring(root)
    yield "semgrep", json.dumps({"results": [
        {"check_id": f"example.{i}", "path": marker + ".py", "start": {"line": i},
         "extra": {"message": marker, "severity": "WARNING",
                   "metadata": {"cwe": ["CWE-20: " + marker]}, "lines": marker}}
        for i in (1, 2)]}).encode()
    yield "trivy", json.dumps({"SchemaVersion": 2, "Results": [
        {"Target": marker, "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2099-9003", "PkgName": marker, "InstalledVersion": "1.0",
             "FixedVersion": "1.1",
             "Severity": "LOW", "Description": marker}],
         "Misconfigurations": [{"ID": "EXAMPLE-2", "Title": marker, "Severity": "LOW"}]}
    ]}).encode()
