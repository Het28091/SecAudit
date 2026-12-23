"""One-time local setup for a dedicated product. Run with the app stopped."""
import argparse
import secrets
from getpass import getpass

import requests

from configure import private_dir

BASE = "http://127.0.0.1:8080/api/v2/"


def call(session, method, path, **kwargs):
    response = session.request(method, BASE + path, timeout=30, allow_redirects=False, **kwargs)
    if response.status_code not in (200, 201):
        raise SystemExit(f"{method} {path} failed ({response.status_code})")
    return response.json()


def provision(product_id, control_id, username, admin_token):
    if product_id == control_id or min(product_id, control_id) < 1:
        raise ValueError("Provide two distinct product IDs")
    with requests.Session() as admin, requests.Session() as service:
        admin.trust_env = service.trust_env = False
        admin.headers["Authorization"] = "Token " + admin_token
        path = f"products/{product_id}/"
        control = f"products/{control_id}/"
        members = call(admin, "GET", path)["authorized_users"]
        call(admin, "GET", control)
        password = "Aa1!" + secrets.token_urlsafe(24)
        user = call(admin, "POST", "users/", json={
            "username": username, "password": password, "is_active": True,
            "email": username + "@example.invalid", "is_staff": False, "is_superuser": False,
        })
        if user.get("is_staff") is not False or user.get("is_superuser") is not False:
            raise SystemExit("Unexpected privileges")
        call(admin, "PATCH", path, json={"authorized_users": [*members, user["id"]]})
        token = call(service, "POST", "api-token-auth/", json={
            "username": username, "password": password})["token"]
        service.headers["Authorization"] = "Token " + token
        if call(service, "GET", path)["id"] != product_id:
            raise SystemExit("Incorrect product")
        denied = service.get(BASE + control, timeout=15, allow_redirects=False)
        if denied.status_code not in (403, 404):
            raise SystemExit("Unrelated product accessible")
        print("Non-staff account verified. Other product denied", denied.status_code)
        target = private_dir() / "token"
        if not target.is_file() or target.is_symlink():
            raise SystemExit("Expected existing local token file")
        target.write_text(token)
        print("Replaced application credential. Recreate app container.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", type=int)
    parser.add_argument("control", type=int)
    parser.add_argument("username")
    args = parser.parse_args()
    provision(args.product, args.control, args.username, getpass("Local Dojo admin token: "))
