"""One-time bootstrap for a fresh, dedicated, pinned DefectDojo instance."""
import argparse
from pathlib import Path
import re
import subprocess

from configure import private_dir


SETUP = """
from django.contrib.auth import get_user_model
from django.db import transaction
from dojo.models import Product_Type, Product
from rest_framework.authtoken.models import Token
with transaction.atomic():
    if Product.objects.exists():
        raise ValueError("Existing products. Fresh installation only.")
    kind = Product_Type.objects.create(name="SecAudit local")
    product = Product.objects.create(name="SecAudit", description="Local reports", prod_type=kind)
    user = get_user_model().objects.create_user(username="secaudit_local", password=None,
                                                is_staff=False, is_superuser=False)
    product.authorized_users.add(user.pk)
    print("LOCAL_ONLY=" + Token.objects.create(user=user).key)
"""


def initialize(folder, project):
    token = folder / "token"
    if token.is_symlink() or not token.is_file() or token.stat().st_size:
        raise ValueError("Expected an empty token file from configure.py init")
    if not re.fullmatch("[a-z0-9][a-z0-9_-]{0,48}", project):
        raise ValueError("Invalid Compose project")
    cmd = ["docker", "compose", "-p", project, "--env-file", str(folder / "dojo.env"),
           "-f", str(Path(__file__).with_name("compose.yaml")), "exec", "-T", "uwsgi",
           "python", "manage.py", "shell", "-c", SETUP]
    response = subprocess.run(cmd, capture_output=True)
    keys = re.findall(rb"(?m)^LOCAL_ONLY=([0-9a-f]{40})\r?$", response.stdout)
    if response.returncode or len(keys) != 1:
        raise SystemExit("Setup stopped. Check service readiness and existing products before retrying.")
    with token.open("r+b") as stream:
        if stream.read(1):
            raise ValueError("Token changed during setup. Stop and inspect the service account.")
        stream.write(keys[0])
    print("Local product and restricted account created. Check Settings after startup.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True)
    args = parser.parse_args()
    initialize(private_dir(), args.project)
