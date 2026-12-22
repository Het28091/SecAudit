"""Local owner-run round trip. Writes a new project and import into a dedicated engagement."""
import argparse
import json
from getpass import getpass
from pathlib import Path

import requests

BASE = "http://127.0.0.1:8090"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path)
    parser.add_argument("--engagement", type=int)
    parser.add_argument("--name")
    parser.add_argument("--allow", action="append")
    parser.add_argument("--project", type=int)
    parser.add_argument("--source", type=int)
    parser.add_argument("--format", default="nmap", choices=[
        "nmap", "semgrep", "trivy", "gitleaks", "nuclei-json", "nuclei-jsonl",
        "zap-xml", "subfinder-txt", "subfinder-jsonl"])
    parser.add_argument("--exclude", action="append", default=[])
    args = parser.parse_args()
    if not args.project and not (args.name and args.engagement and args.allow):
        parser.error("Choose --project or specify --name, --engagement and --allow")
    if args.project and (args.name or args.engagement or args.allow or args.exclude):
        parser.error("Existing project scope cannot be overridden")
    with args.file.open("rb") as source:
        data = source.read(2_000_001)
    if not 0 < len(data) <= 2_000_000:
        raise SystemExit("Invalid report size")
    with requests.Session() as client:
        client.trust_env = False
        client.headers.update({"Origin": BASE, "X-SecAudit": "1"})

        def call(method, path, **kwargs):
            response = client.request(method, BASE + path, timeout=340,
                                      allow_redirects=False, **kwargs)
            if response.status_code not in (200, 201, 204):
                if response.headers.get("Content-Type", "").startswith("application/json"):
                    print(json.dumps(response.json(), indent=2))
                raise SystemExit(f"{path} returned {response.status_code}. Check history before retrying.")
            return response.json() if response.content else {}

        call("POST", "/login", json={"password": getpass("Secaudit password: ")})
        try:
            project = {"id": args.project} if args.project else call("POST", "/projects", json={
                "name": args.name, "allow": args.allow, "exclude": args.exclude,
                "engagement": args.engagement})
            mime = {"nmap": "application/xml", "zap-xml": "application/xml",
                    "subfinder-txt": "text/plain"}.get(args.format, "application/json")
            suffix = f"/{args.source}/reimport" if args.source else ""
            preview = call("POST", f"/projects/{project['id']}/uploads" + suffix, data=data,
                           headers={"Content-Type": mime, "X-SecAudit-Format": args.format})
            print(json.dumps({k: v for k, v in preview.items() if k != "preview"}, indent=2))
            ticket = {"preview": preview["preview"]}
            if input("Type IMPORT to confirm this preview: ") != "IMPORT":
                call("POST", "/imports/cancel", json=ticket)
                return
            result = call("POST", "/imports/confirm", json={**ticket, "confirm": True})
            if "hosts" in result:
                print("Inventory recorded", result["accepted"])
                return
            read = call("GET", f"/uploads/{result['id']}")
            if (not read["findings"] or read["test"] != result["test"]
                    or read["findings"] != result["findings"]):
                raise SystemExit("Empty or inconsistent readback. Investigate in DefectDojo.")
            print("Test", read["test"], "records", read["total"], "accepted",
                  preview["accepted"], "excluded", len(preview["excluded"]))
            if "warning" in result:
                print(result["warning"])
        finally:
            call("POST", "/logout")


if __name__ == "__main__":
    main()
