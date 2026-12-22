"""Local owner-run round trip. Writes a new project and import into a dedicated engagement."""
import argparse
from getpass import getpass
from pathlib import Path

import requests

BASE = "http://127.0.0.1:8090"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path)
    parser.add_argument("--engagement", required=True, type=int)
    parser.add_argument("--name", required=True)
    parser.add_argument("--allow", action="append", required=True)
    parser.add_argument("--exclude", action="append", default=[])
    args = parser.parse_args()
    with args.file.open("rb") as source:
        data = source.read(2_000_001)
    if not 0 < len(data) <= 2_000_000:
        raise SystemExit("Invalid report size")
    with requests.Session() as client:
        client.trust_env = False
        client.headers.update({"Origin": BASE, "X-SecAudit": "1"})

        def call(method, path, **kwargs):
            response = client.request(method, BASE + path, timeout=120,
                                      allow_redirects=False, **kwargs)
            if response.status_code not in (200, 201, 204):
                raise SystemExit(f"{path} returned {response.status_code}. Check history before retrying.")
            return response.json() if response.content else {}

        call("POST", "/login", json={"password": getpass("Secaudit password: ")})
        try:
            project = call("POST", "/projects", json={
                "name": args.name, "allow": args.allow, "exclude": args.exclude,
                "engagement": args.engagement})
            result = call("POST", f"/projects/{project['id']}/uploads", data=data,
                          headers={"Content-Type": "application/xml"})
            read = call("GET", f"/uploads/{result['id']}")
            if (not read["findings"] or read["test"] != result["test"]
                    or read["findings"] != result["findings"]):
                raise SystemExit("Empty or inconsistent readback. Investigate in DefectDojo.")
            print("Test", read["test"], "records", read["total"], "accepted hosts",
                  result["accepted"], "excluded", len(result["excluded"]))
        finally:
            call("POST", "/logout")


if __name__ == "__main__":
    main()
