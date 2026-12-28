"""Offline same-host Compose recovery. Run only with a trusted local archive."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

VOLUMES = ("db", "cache", "media", "settings")
FILES = ("dojo.env", "password", "session", "token", "fingerprint.key")
IMAGE = "python:3.14.11-slim@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76"


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def inventory(folder):
    names = [v + ".tar" for v in VOLUMES] + list(FILES)
    result = {}
    for name in names:
        path = folder / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError("Missing or unsafe file " + name)
        with path.open("rb") as stream:
            result[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def verify(folder):
    meta = json.loads((folder / "manifest.json").read_text())
    if meta["format"] != 1 or inventory(folder) != meta["sha256"]:
        raise ValueError("Incomplete or altered backup")
    return meta


def transfer(folder, project, part, restore):
    name = project + "_" + part
    label = "com.docker.compose."
    if restore:
        docker("volume", "create", "--label", label + "project=" + project,
               "--label", label + "volume=" + part, name)
    info = json.loads(docker("volume", "inspect", name))[0]
    if (info["Labels"].get(label + "project") != project
            or info["Labels"].get(label + "volume") != part
            or info["Driver"] != "local" or info["Options"]
            or docker("ps", "-q", "--filter", "volume=" + name)):
        raise ValueError("Volume ownership or offline check failed")
    action = ["-xpf", "/archive/" + part + ".tar"] if restore else [
        "-cpf", "/archive/" + part + ".tar", "."]
    if restore:
        action = ["sh", "-ec", 'test -z "$(ls -A)" && exec tar "$@"', "sh", *action]
    else:
        action = ["tar", *action]
    docker("run", "--rm", "--network", "none", "--read-only", "--user", "0",
           "-v", name + ":/volume" + ("" if restore else ":ro"),
           "-v", str(folder) + ":/archive" + (":ro" if restore else ""),
           "-w", "/volume", IMAGE, *action)


def run(mode, folder, project, private):
    if not re.fullmatch("[a-z0-9][a-z0-9_-]{0,48}", project):
        raise ValueError("Specify a simple Compose project name")
    for path in (folder, private):
        if path.resolve().is_relative_to(Path(__file__).resolve().parent):
            raise ValueError("Keep both directories outside the checkout")
    if mode == "save":
        if docker("ps", "-q", "--filter", "label=com.docker.compose.project=" + project):
            raise ValueError("Stop the entire project first")
        apps = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + project,
                      "--filter", "label=com.docker.compose.service=app").splitlines()
        if len(apps) != 1:
            raise ValueError("Expected one stopped Compose app to verify key ownership")
        mounts = json.loads(docker("inspect", "--format", "{{json .Mounts}}", apps[0]))
        sources = {m["Destination"]: Path(m["Source"]).resolve() for m in mounts}
        for name in FILES:
            if (private / name).is_symlink():
                raise ValueError("Use original private files")
            if name != "dojo.env":
                secret = "fingerprint" if name == "fingerprint.key" else name
                if sources.get("/run/secrets/" + secret) != (private / name).resolve():
                    raise ValueError("Private folder does not match stopped app")
        folder.mkdir(mode=0o700)
        for name in FILES:
            shutil.copyfile(private / name, folder / name)
        for part in VOLUMES:
            transfer(folder, project, part, False)
        meta = dict(format=1, project=project, sha256=inventory(folder))
        (folder / "manifest.json").write_text(json.dumps(meta, indent=2))
        verify(folder)
    else:
        meta = verify(folder)
        if (project == meta["project"]
                or docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + project)
                or set(docker("volume", "ls", "-q").splitlines()).intersection(
                    project + "_" + v for v in VOLUMES)):
            raise ValueError("Restore requires a new project and unused volumes")
        private.mkdir(mode=0o700)
        for name in FILES:
            shutil.copyfile(folder / name, private / name)
        env = private / "dojo.env"
        path = private.resolve().as_posix()
        if any(c in path for c in "'\r\n"):
            raise ValueError("Unsupported private path")
        lines = env.read_text().splitlines()
        if sum(line.startswith("PRIVATE_DIR=") for line in lines) != 1:
            raise ValueError("Invalid private directory setting")
        env.write_text("".join((f"PRIVATE_DIR='{path}'" if line.startswith("PRIVATE_DIR=")
                                else line) + "\n" for line in lines))
        for part in VOLUMES:
            transfer(folder, project, part, True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["save", "restore"])
    parser.add_argument("folder", type=Path)
    parser.add_argument("project")
    parser.add_argument("private", type=Path)
    args = parser.parse_args()
    run(args.mode, args.folder.resolve(), args.project, args.private.resolve())
    print("Offline copy complete. Verify the restored application before use.")
