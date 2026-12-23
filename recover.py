"""Interactive owner-only recovery. No automatic retry or remote mutation."""
import argparse
import json
from getpass import getpass

import requests

from acceptance import BASE


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("upload", type=int)
    args = parser.parse_args()
    with requests.Session() as client:
        client.trust_env = False
        client.headers.update({"Origin": BASE, "X-SecAudit": "1"})

        def call(method, path, **kwargs):
            response = client.request(method, BASE + path, allow_redirects=False, timeout=120, **kwargs)
            if response.status_code not in (200, 204):
                raise SystemExit(f"Stopped at {path} (HTTP {response.status_code}). Check history.")
            return response.json() if response.content else {}

        call("POST", "/login", json={"password": getpass("SecAudit password: ")})
        try:
            path = f"/uploads/{args.upload}"
            report = call("GET", path + "/reconcile")
            receipt = report.pop("receipt")
            print(json.dumps(report, indent=2))
            print("Verify the listed test IDs and completion in DefectDojo. Legacy matches are tentative.")
            if not report["actions"]:
                print("Ambiguous or partial result. Leave blocked and review manually.")
                return
            print("Discard preserves all data. Retry requires a new preview of the original file.")
            print("Link accepts an existing completed test after you verify its contents.")
            action = input("Choose a listed action or Enter to exit: ").strip()
            if action not in report["actions"]:
                return
            phrase = f"{action.upper()} {args.upload}"
            if input(f"After verifying processing has ended, type {phrase} to confirm: ") != phrase:
                return
            print(call("POST", path + "/resolve", json={"action": action, "receipt": receipt,
                      "processing_finished": True, "confirm": True}))
        finally:
            call("POST", "/logout")


if __name__ == "__main__":
    main()
