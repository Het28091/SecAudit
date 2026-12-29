"""Windows application launcher for the installed single-owner stack."""
from datetime import datetime, timezone
from pathlib import Path
import http.client
import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent
HOME = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SecAudit"
PRIVATE = Path.home() / ".secaudit-private"
CACHE = HOME / "releases.git"
REMOTE = "https://github.com/Het28091/SecAudit.git"
COMPOSE = "1963f23044f07df5d315e6c4c6ed3f0b21448353"
SERVICE_BUILD = "dbb6437cacafcab29959d248468294d9d44a531d"
URL = "http://127.0.0.1:8090/"
PREVIEW = "http://127.0.0.2:8091/"
ORIGINAL = "secaudit-app-1"
VOLUME = "secaudit_settings"
MAIN_PREFIX = "secaudit-release-"
TEST_PREFIX = "secaudit-preview-"
SERVICES = ("postgres", "valkey", "uwsgi", "celeryworker", "celerybeat", "nginx")


class Stop(Exception):
    pass


def require(ok, message):
    if not ok:
        raise Stop(message)


def execute(*args, data=None, timeout=180, optional=False, binary=False):
    try:
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        if optional:
            return None
        raise Stop(f"Cannot run {args[0]} {args[1]}. Check installation and try again.") from None
    if result.returncode:
        if optional:
            return None
        raise Stop(f"{args[0]} {args[1]} failed. No automatic cleanup was performed.")
    return result.stdout if binary else result.stdout.decode("utf-8").strip()


def docker(*args, **options):
    return execute("docker", *args, **options)


def git(*args, **options):
    return execute("git", "--git-dir=" + str(CACHE), *args, **options)


def branch_name(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,120}", name) and
            ".." not in name and "//" not in name and not name.endswith(("/", ".")),
            "Enter a valid GitHub branch name.")
    return name


def verify_run(sha, branch, runs):
    matching = [r for r in runs if r.get("path") == ".github/workflows/check.yml"
                and r.get("head_sha") == sha and r.get("head_branch") == branch
                and r.get("event") == "push"]
    require(matching and matching[0]["status"] == "completed" and
            matching[0]["conclusion"] == "success",
            "The exact commit has no passing completed Foundation checks. Update blocked.")


def remote_version(branch):
    branch_name(branch)
    ref = "refs/heads/" + branch
    found = execute("git", "ls-remote", "--heads", REMOTE, ref, timeout=25, optional=True)
    if found is None:
        return None
    require(re.fullmatch("[0-9a-f]{40}\t" + re.escape(ref), found), "Branch not found on GitHub.")
    sha = found.split()[0]
    url = f"https://api.github.com/repos/Het28091/SecAudit/actions/runs?head_sha={sha}&event=push"
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            verify_run(sha, branch, json.load(response)["workflow_runs"])
    except (OSError, KeyError, ValueError):
        return None
    if not CACHE.exists():
        execute("git", "init", "--bare", str(CACHE))
    if git("cat-file", "-e", sha + "^{commit}", optional=True) is None:
        git("fetch", "--no-tags", "--no-auto-maintenance", REMOTE, ref)
        require(git("rev-parse", "FETCH_HEAD") == sha, "Branch moved during download. Try again.")
    require(git("rev-parse", sha + ":compose.yaml") == COMPOSE
            and git("rev-parse", sha + ":images/Dockerfile") == SERVICE_BUILD,
            "Infrastructure changed. Automatic installation is blocked pending migration review.")
    return sha


def build(sha, preview, log):
    tag = ("secaudit-preview:" if preview else "secaudit-release:") + sha
    image = docker("image", "inspect", tag, "--format", "{{.Id}}", optional=True)
    if not image:
        log("Building the application from the verified commit")
        archive = git("archive", "--format=tar", sha, binary=True)
        docker("build", "--quiet", "--label", "org.opencontainers.image.revision="+sha,
               "--tag", tag, "-", data=archive, timeout=600)
    label = docker("image", "inspect", tag, "--format",
                   '{{index .Config.Labels "org.opencontainers.image.revision"}}')
    require(label == sha, "The cached build does not match the requested commit.")
    return docker("image", "inspect", tag, "--format", "{{.Id}}")


def mount(source, target, readonly=True):
    require("," not in str(source), "Mount path contains an unsupported comma.")
    return ["--mount", f"type=bind,source={source},target={target}" + (",readonly" if readonly else "")]


def volume(name, target, readonly=False):
    return ["--mount", f"type=volume,source={name},target={target}" + (",readonly" if readonly else "")]


def running():
    return set(docker("ps", "--format", "{{.Names}}").splitlines())


def safe_names(names):
    return {n for n in names if n == ORIGINAL or re.fullmatch(r"secaudit-release-[0-9a-f]{12}-[0-9a-f]{8}", n)}


def ready(port, address="127.0.0.1", path="/", seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        conn = http.client.HTTPConnection(address, port, timeout=3)
        try:
            conn.request("GET", path)
            res = conn.getresponse()
            if res.status == 200 and (port == 8080 or b"SecAudit" in res.read(200000)):
                return True
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(1)
    return False


def verify_services():
    for service in SERVICES:
        name = f"secaudit-{service}-1"
        actual = docker("inspect", name, "--format", "{{.Image}}")
        expected = docker("image", "inspect", f"secaudit-{service}:latest",
                          "--format", "{{.Id}}", optional=True)
        require(expected and actual == expected,
                "Service image changed. Complete the backed-up Compose migration before updating.")


def ensure_stack(log):
    log("Starting existing DefectDojo services without running the initializer")
    names = running()
    for service in SERVICES:
        name = f"secaudit-{service}-1"
        if name not in names:
            if service == "celerybeat":
                for _ in range(90):
                    if docker("inspect", "secaudit-uwsgi-1", "--format", "{{.State.Health.Status}}") == "healthy":
                        break
                    time.sleep(1)
                else:
                    raise Stop("DefectDojo did not become healthy.")
            try:
                docker("start", name)
            except Stop:
                raise Stop("Cannot start " + service + ". Check the existing stack and port 8080.") from None
    require(ready(8080, path="/login"), "DefectDojo did not respond on 8080.")


def backup_step(image, action, folder=None):
    params = ["run", "--read-only", "--network", "none", "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges:true", "--user", "10001",
              "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--entrypoint", "python",
              *mount(ROOT / "launcher_backup.py", "/verify.py")]
    if action in ("check", "backup"):
        params += volume(VOLUME, "/source", True) + mount(PRIVATE / "fingerprint.key", "/key")
    if folder:
        params += mount(folder, "/backup", action != "backup")
    try:
        docker(*params, image, "-IB", "/verify.py", action)
    except Stop:
        raise Stop(f"Database {action} failed. Check unfinished imports, storage, integrity and the original fingerprint key.") from None


def protect_data(old_image, new_image, log):
    folder = PRIVATE / "backups" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log("Backing up SQLite and the matching fingerprint key")
    backup_step(old_image, "backup", folder)
    log("Restoring a copy and checking existing records with the new app")
    backup_step(new_image, "restore", folder)
    (folder / "verified.txt").write_text(old_image + "\n" + new_image + "\n", encoding="ascii")
    log("Verified backup " + folder.name)
    return folder


def container_id(name):
    return docker("inspect", "--format", "{{.Image}}", name)


def stop(name):
    docker("stop", "--timeout", "45", name)
    require(docker("inspect", "--format", "{{.State.ExitCode}}", name) == "0",
            "The app did not stop cleanly. Review before trying again.")


def save(record):
    path = HOME / "installed.json"
    temp = HOME / ("state-" + uuid.uuid4().hex)
    temp.write_text(json.dumps(record), encoding="utf8")
    temp.replace(path)


def installed():
    path = HOME / "installed.json"
    if not path.exists():
        return {"name": ORIGINAL, "sha": None}
    state = json.loads(path.read_text(encoding="utf8"))
    require(state["name"] in safe_names([state["name"]]) and
            re.fullmatch("[0-9a-f]{40}", state["sha"]), "Invalid installed version record.")
    return state


def checked_folder(raw):
    """Check the host path before Docker sees it, including mapped drives and junctions."""
    import stat
    spec = importlib.util.spec_from_file_location("folder_rules", ROOT / "launcher_backup.py")
    rules = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rules)
    value = rules.report_path(raw)
    path = Path(value)
    if os.name != "nt" or not path.drive:
        raise ValueError
    import ctypes
    if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != 3:
        raise ValueError
    for parent in [*reversed(path.parents), path]:
        if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError
    resolved = path.resolve(strict=True)
    if resolved != path or not path.is_dir() or not os.access(path, os.R_OK):
        raise ValueError
    for blocked in (PRIVATE, HOME, ROOT, Path.home() / "AppData"):
        if resolved.is_relative_to(blocked) or blocked.is_relative_to(resolved):
            raise ValueError
    return value


def folder_request(image):
    raw = docker("run", "--network", "none", "--read-only", "--user", "10001",
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                 *volume(VOLUME, "/source", True), *mount(ROOT / "launcher_backup.py", "/verify.py"),
                 "--entrypoint", "python", image, "-IB", "/verify.py", "folder")
    return json.loads(raw)


def folder_plan(old_image, state, log, ask):
    request = folder_request(old_image)
    if not request:
        return "", 0
    path, revision = request
    try:
        path = checked_folder(path)
        if path != state.get("report_dir"):
            require(ask("Connect report folder?", "Give SecAudit read-only access to this folder and its contents?\n"
                        + path + "\nThe app container will restart. No files will be imported."),
                    "Folder connection cancelled. No mount was changed.")
        return checked_folder(path), 0
    except (OSError, ValueError):
        log("Folder unavailable or unsafe. Continuing without report access.")
        return "", revision


def start_main(sha, image, state, log, ask=None):
    old = state["name"]
    old_image = container_id(old)
    docker("volume", "inspect", VOLUME, "--format", "{{.Name}}")
    active = safe_names(running())
    require(not active or active == {old}, "A different app is active. Stop it explicitly first.")
    folder_path, rejected = folder_plan(old_image, state, log, ask) if ask else ("", 0)
    changed = (folder_path != state.get("report_dir", "") or rejected != state.get("rejected", 0))
    if (not sha or sha == state["sha"]) and not changed:
        if not active:
            backup_step(old_image, "check")
            docker("start", old)
        require(ready(8090), "The installed app did not respond on port 8090.")
        return
    if not sha or sha == state["sha"]:
        sha, image = state["sha"], old_image
    elif state["sha"]:
        git("merge-base", "--is-ancestor", state["sha"], sha)
    log("Checking for unfinished writes")
    backup_step(old_image, "check")
    if active:
        stop(old)
    try:
        folder = protect_data(old_image, image, log)
    except Exception:
        if active:
            # Nothing has run against the live volume. Resume the previous service only.
            log("Update blocked. Restarting the previous application")
            docker("start", old)
            require(ready(8090), "Update blocked. Previous application did not become ready.")
        raise
    try:
        return run_candidate(sha, image, old, folder, folder_path, rejected, log)
    except (Stop, OSError, ValueError):
        if active and not safe_names(running()) and not state.get("report_dir"):
            docker("start", old)
            require(ready(8090), "Previous application did not become ready.")
        raise Stop("Start failed. Backup retained. Check Docker folder sharing and retry.") from None


def run_candidate(sha, image, old, folder, folder_path, rejected, log):
    name = MAIN_PREFIX + sha[:12] + "-" + uuid.uuid4().hex[:8]
    bindings = []
    if folder_path:
        bindings += mount(checked_folder(folder_path), "/reports/inbox")
        bindings += ["-e", "SECAUDIT_REPORT_DIR=" + folder_path]
    if rejected:
        bindings += ["-e", "SECAUDIT_REPORT_REJECTED=" + str(rejected)]
    for key in ("password", "session", "token", "fingerprint"):
        source = PRIVATE / ("fingerprint.key" if key == "fingerprint" else key)
        bindings += mount(source, "/run/secrets/" + key)
    log("Starting the new application on 127.0.0.1:8090")
    docker("run", "-d", "--name", name, "-e", "SECAUDIT_BUILD=" + sha, "--network", "secaudit_frontend",
           "--user", "10001", "--stop-signal", "SIGINT", "--stop-timeout", "45",
           "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "-p", "127.0.0.1:8090:8090", *volume(VOLUME, "/data"), *bindings, image)
    if not ready(8090) or name not in running():
        if name in running():
            stop(name)
        raise Stop("New app did not become ready. Previous container and backup retained. Review the database before rollback.")
    save(dict(name=name, sha=sha, previous=old, backup=folder.name,
              report_dir=folder_path, rejected=rejected))


def test_branch(sha, image, log):
    label = sha[:12] + "-" + uuid.uuid4().hex[:8]
    name = TEST_PREFIX + label
    password = secrets.token_urlsafe(20)
    folder = PRIVATE / "previews" / label
    folder.mkdir(parents=True)
    secret = folder / "preview-password"
    secret.write_text(password, encoding="ascii")
    network = "secaudit-preview-net"
    if docker("network", "inspect", network, "--format", "{{.Name}}", optional=True) is None:
        docker("network", "create", "--driver", "bridge", "--opt",
               "com.docker.network.bridge.enable_ip_masquerade=false", network)
    require(docker("network", "inspect", network, "--format",
                   '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}') == "false",
            "Preview network configuration mismatch.")
    log("Starting the isolated preview with a separate password")
    docker("run", "-d", "--name", name, "-e", "SECAUDIT_BUILD=" + sha, "--network", network, "--user", "10001",
           "--stop-signal", "SIGINT", "--stop-timeout", "45", "--read-only",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
           "-p", "127.0.0.2:8091:8090", *volume(name, "/data"),
           *mount(ROOT / "launcher_preview.py", "/preview.py"),
           *mount(secret, "/preview-password"), "--entrypoint", "python", image, "-IB", "/preview.py")
    require(ready(8091, "127.0.0.2") and name in running(), "Preview did not start. Check port 8091.")
    return password


def launch(branch, log, ask, offline=False):
    preview = branch != "main"
    state = installed()
    log("Checking Docker Desktop")
    require(not os.getenv("DOCKER_HOST") and docker("context", "show") == "desktop-linux"
            and docker("context", "inspect", "desktop-linux", "--format", "{{.Endpoints.docker.Host}}")
            == "npipe:////./pipe/dockerDesktopLinuxEngine", "Select the local Docker Desktop Linux context.")
    if docker("info", "--format", "{{.OSType}}", optional=True, timeout=10) != "linux":
        docker("desktop", "start", "--timeout", "180", timeout=195)
    require(PRIVATE.is_dir(), "Complete first-time SecAudit setup before using this launcher.")
    log("Checking GitHub for " + branch if not offline else "Starting the installed version offline")
    sha = None if offline else remote_version(branch)
    image = None
    if not sha:
        require(not preview, "Cannot verify the preview branch. No switch was made.")
        log("Using the installed version without updating")
    else:
        log("Verified " + branch + " at " + sha[:12])
        if preview:
            require(ask("Run this branch in isolation?", branch + "  " + sha[:12] +
                "\nUse only trusted branches and synthetic data.\nA new preview will use its own database and password.\n"
                "Live DefectDojo is disconnected. Your main app and Git checkout stay unchanged."),
                "Preview cancelled.")
        if preview or sha != state["sha"]:
            image = build(sha, preview, log)
    tests = sorted(n for n in running() if re.fullmatch(r"secaudit-preview-[0-9a-f]{12}-[0-9a-f]{8}", n))
    if tests:
        require(ask("Stop the active preview?", "The preview database will be retained.\nContinue to " + branch + "?"),
                "Preview left running.")
        for name in tests:
            stop(name)
    if preview:
        password = test_branch(sha, image, log)
        return PREVIEW, branch + "  " + sha[:12], password
    if sha:
        verify_services()
    ensure_stack(log)
    start_main(sha, image, state, log, ask)
    version = sha or state["sha"]
    return URL, ("main  " + version[:12]) if version else "Existing installation", None


def main():
    import msvcrt
    import tkinter as tk
    from tkinter import messagebox, simpledialog
    from queue import Queue
    from threading import Event, Thread

    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    os.environ["PATH"] += os.pathsep + str(Path(os.environ["LOCALAPPDATA"]) / "Programs/DockerDesktop/resources/bin")
    os.environ["PATH"] += os.pathsep + str(Path(os.environ["ProgramFiles"]) / "Docker/Docker/resources/bin")
    root = tk.Tk()
    root.title("SecAudit  |  " + ("Test branch" if "--preview" in sys.argv else
               "Offline start" if "--offline" in sys.argv else "Application launcher"))
    root.configure(bg="#f3f7f7")
    root.resizable(False, False)
    HOME.mkdir(parents=True, exist_ok=True)
    lock = (HOME / "running.lock").open("a+b")
    try:
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        messagebox.showerror("SecAudit", "Another launch is in progress.")
        return
    branch = "main"
    if "--preview" in sys.argv:
        root.withdraw()
        branch = simpledialog.askstring("SecAudit test build", "Enter the remote branch name to preview.\nYour development checkout will not change.",parent=root)
        if not branch or branch == "main":
            return
        root.deiconify()
    bar = tk.Frame(root, bg="#102d39", padx=25, pady=19)
    bar.pack(fill="x")
    tk.Label(bar,text="SecAudit",fg="#79e2bf",bg="#102d39",font=("Segoe UI",20,"bold")).pack(side="left")
    tk.Label(bar,text="WINDOWS   /   " + ("MAIN" if branch=="main" else "BRANCH PREVIEW"),
             bg="#102d39",fg="#c8e7dd",font=("Segoe UI",10,"bold")).pack(side="right")
    body = tk.Frame(root,bg="#f3f7f7",padx=26,pady=22)
    body.pack(fill="both")
    title = tk.Label(body,text="Starting SecAudit",bg="#f3f7f7",fg="#152d39",font=("Segoe UI",18,"bold"))
    title.pack(anchor="w")
    steps = tk.Label(body,text="",justify="left",anchor="nw",width=68,wraplength=550,
                     bg="#f3f7f7",fg="#354c59",font=("Segoe UI",11))
    steps.pack(anchor="w",pady=14)
    footer = tk.Label(body,text="Your development checkout stays unchanged.",bg="#f3f7f7",
                      fg="#006958",font=("Segoe UI",10,"bold"),wraplength=530,justify="left")
    footer.pack(anchor="w")
    root.protocol("WM_DELETE_WINDOW",lambda:messagebox.showinfo("SecAudit","Wait for startup to finish."))
    events = Queue()

    def ask(label, question):
        done, reply = Event(), []
        events.put(("ask", (label,question,done,reply)))
        done.wait()
        return reply[0]

    def run():
        try:
            result = launch(branch,lambda msg:events.put(("log",msg)),ask,"--offline" in sys.argv)
            events.put(("done",result))
        except Stop as error:
            events.put(("error",str(error)))
        except Exception as error:
            events.put(("error","Startup stopped (" + type(error).__name__ + "). Check local files and Docker Desktop."))

    def poll():
        while not events.empty():
            kind, value = events.get()
            if kind == "log":
                steps["text"] += "•   " + value + "\n"
            elif kind == "ask":
                label, question, done, reply = value
                reply.append(messagebox.askyesno(label,question,parent=root,default="no"))
                done.set()
            else:
                root.protocol("WM_DELETE_WINDOW",root.destroy)
                lock.close()
                if kind == "error":
                    title.config(text="Launch stopped",fg="#a73336")
                    footer.config(text=value,fg="#a73336")
                else:
                    url, version, password = value
                    title.config(text="Ready  /  " + version)
                    footer.config(text=url + ("   |   Synthetic data only" if password else ""))
                    if password:
                        tk.Label(body,text="Preview password only. Never enter your owner password.",
                                 bg="#f3f7f7",fg="#814300").pack(anchor="w",pady=8)
                        entry = tk.Entry(body,width=40,show="*")
                        entry.insert(0,password)
                        entry.configure(state="readonly")
                        entry.pack(anchor="w")
                        tk.Button(body,text="Show preview password",command=lambda:entry.configure(show="")).pack(anchor="w")
                    try:
                        os.startfile(url)
                    except OSError:
                        footer.config(text="Open " + url)
                tk.Button(body,text="Close launcher",command=root.destroy,bg="#006958",fg="white",
                          padx=14,pady=5,relief="flat").pack(anchor="e",pady=10)
                return
        root.after(80,poll)

    Thread(target=run,daemon=True).start()
    root.after(80,poll)
    root.mainloop()


if __name__ == "__main__":
    main()
