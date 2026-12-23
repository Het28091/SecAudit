"""Run from a private terminal. No credential arguments or console output."""
import os
import secrets
import subprocess
import sys
from getpass import getpass
from pathlib import Path

from werkzeug.security import generate_password_hash


def private_dir():
    folder = Path.home() / ".secaudit-private"
    if folder.resolve().is_relative_to(Path(__file__).resolve().parent):
        raise SystemExit("Private directory must be outside the repository")
    return folder


def create_fingerprint_key(folder):
    path = folder / "fingerprint.key"
    with path.open("x", encoding="ascii") as stream:
        stream.write(secrets.token_hex(32))
    if os.name != "nt":
        path.chmod(0o644)  # readable by container UID inside private 0700 directory


def initialize(folder):
    if folder.exists():
        raise SystemExit("Already configured. Refusing to overwrite.")
    password = getpass("New Secaudit password (16+ characters): ")
    if len(password) < 16 or password != getpass("Confirm: "):
        raise SystemExit("Invalid password or mismatch")
    folder.mkdir(mode=0o700)
    if os.name == "nt":
        account = subprocess.check_output(["whoami"], text=True).strip()
        subprocess.run(["icacls", str(folder), "/inheritance:r", "/grant:r",
                        account + ":(OI)(CI)F"], check=True)
    if any(c in folder.as_posix() for c in "'\n\r"):
        raise SystemExit("Unsupported private path")
    values = {"PRIVATE_DIR": folder.as_posix(), "ADMIN_PASSWORD": secrets.token_hex(24),
              "DB_PASSWORD": secrets.token_hex(32), "AES_KEY": secrets.token_hex(16),
              "DJANGO_KEY": secrets.token_hex(48)}
    (folder / "dojo.env").write_text("".join(f"{k}='{v}'\n" for k, v in values.items()))
    (folder / "password").write_text(generate_password_hash(password))
    (folder / "session").write_text(secrets.token_hex(32))
    (folder / "token").touch()
    create_fingerprint_key(folder)


def main():
    folder = private_dir()
    if sys.argv[1:] == ["init"]:
        initialize(folder)
    elif sys.argv[1:] == ["fingerprint"] and (folder / "dojo.env").is_file():
        if (folder / "fingerprint.key").exists():
            raise SystemExit("Fingerprint key already exists. Refusing to rotate it.")
        create_fingerprint_key(folder)
        return
    elif sys.argv[1:] == ["token"] and (folder / "token").is_file():
        token = getpass("DefectDojo token: ").strip()
        if not token.isascii() or not token.isalnum() or len(token) < 20:
            raise SystemExit("Invalid token")
        (folder / "token").write_text(token)
    else:
        raise SystemExit("Use configure.py init, fingerprint or token")
    # Docker Compose bind mounts must be readable by the container's non-root UID.
    # The enclosing 0700 directory prevents other host users from traversing it.
    if os.name != "nt":
        for name in ("password", "session", "token"):
            (folder / name).chmod(0o644)


if __name__ == "__main__":
    main()
