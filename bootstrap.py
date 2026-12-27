"""Small Windows dispatcher. Only verified main may supply installed launcher code."""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parent
HOME = ROOT.parent
POINTER = HOME / "launcher-current.txt"
FILES = ("launcher.py", "launcher_backup.py", "launcher_preview.py", "Stop-SecAudit.ps1",
         "compose.yaml", "Start SecAudit.cmd", "Start SecAudit Offline.cmd",
         "Test SecAudit Branch.cmd", "Stop SecAudit.cmd")


def load(folder):
    spec = importlib.util.spec_from_file_location("release_launcher", folder / "launcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def current():
    if not POINTER.exists():
        return ROOT
    name = POINTER.read_text(encoding="ascii").strip()
    if not re.fullmatch("[a-f0-9]{40}-[0-9a-f]{8}", name):
        raise RuntimeError("Invalid launcher pointer")
    return HOME / "versions" / name


def refresh(client, branch="main"):
    previous = current()
    if branch != "main":
        return previous
    sha = client.remote_version("main")
    if not sha:
        return previous
    installed = client.installed().get("sha")
    for base in (installed, previous.name[:40] if previous != ROOT else None):
        if base:
            client.git("merge-base", "--is-ancestor", base, sha)
    files = {name: client.git("show", sha + ":" + name, binary=True) for name in FILES}
    if previous != ROOT and previous.name.startswith(sha + "-") and all(
            (previous / f).read_bytes() == data for f, data in files.items()):
        return previous
    folder = HOME / "versions" / (sha + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True)
    for name, data in files.items():
        if not data:
            raise RuntimeError("Empty launcher file")
        if name.endswith(".py"):
            compile(data, name, "exec")
        (folder / name).write_bytes(data)
    module = load(folder)
    if not callable(module.main):
        raise RuntimeError("Incomplete launcher")
    temp = HOME / ("pointer-" + uuid.uuid4().hex)
    temp.write_text(folder.name, encoding="ascii")
    temp.replace(POINTER)
    return folder


def main():
    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    mode = sys.argv[1] if len(sys.argv)>1 else "main"
    folder = current()
    if mode == "--stop":
        return subprocess.call(["powershell.exe","-NoProfile","-File",str(folder/"Stop-SecAudit.ps1")])
    if mode == "main":
        folder = refresh(load(folder))
    module = load(folder)
    if mode == "main":
        # Pin the app and the launcher to one verified release even if main moves.
        original = module.remote_version
        def verified(branch):
            sha = original(branch)
            if sha and not folder.name.startswith(sha+"-"):
                raise module.Stop("Main changed. Relaunch to use its matching launcher.")
            return sha
        module.remote_version = verified
    module.main()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        from tkinter import messagebox
        messagebox.showerror("SecAudit", "Launcher update stopped. Check GitHub checks and local files. "
                             "Use Start SecAudit Offline to run the installed version.")
        sys.exit(1)
