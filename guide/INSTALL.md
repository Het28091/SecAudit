# First installation for a single local owner

The patched stack builds its service images locally from pinned bases, Alpine packages and checksum-verified static assets. Keep the images folder alongside compose.yaml. Older launcher installations stop at the infrastructure check. Never bypass that check. Review [service changes](STAGE5_AUDIT.md) and rehearse recovery before a migration.

Use this path only for a new installation. Existing users should keep their current setup. Never run these commands beside another SecAudit installation. Stop if the private folder, the Compose project named secaudit or either port already belongs to another installation. Use only a trusted Docker host. Anyone with Docker administrator rights can access stored reports and credentials.

## 1. Prepare the computer

Use x86-64, Git, Python 3.14 and Docker with Compose supporting Linux containers. On Windows use Docker Desktop with WSL 2 running. On Linux use Docker Engine with the Compose plugin. The clean rehearsal used Linux containers under Docker Desktop, with a Windows host already set up. Native OS installation remains unverified.

Start a private terminal in an empty parent folder. For a new checkout of this review branch use the following commands. If already in the review folder containing compose.yaml, skip the first two lines. Stop at any failed command. These steps need internet access for Git, dependencies, audit and container images.

~~~text
git clone --branch codex/stage-5-release https://github.com/Het28091/SecAudit.git SecAuditReview
cd SecAuditReview
docker info
docker compose version
docker compose ls -a
docker system df
docker volume ls --filter label=com.docker.compose.project=secaudit
~~~

If the project already appears or has volumes, stop. Check ports with the command for your platform. Any listener on these ports means stop. Check for the private folder too. If it exists, stop.

Windows PowerShell

~~~powershell
Get-NetTCPConnection -State Listen | Where-Object LocalPort -In 8080,8090
Test-Path "$HOME\.secaudit-private"  # Expect False
py -3.14 -m venv .venv
$py = ".\.venv\Scripts\python.exe"
$cfg = "$HOME\.secaudit-private\dojo.env"
~~~

Linux shell

~~~sh
ss -ltn '( sport = :8080 or sport = :8090 )'
test ! -e "$HOME/.secaudit-private"
python3.14 -m venv .venv
py=.venv/bin/python
cfg="$HOME/.secaudit-private/dojo.env"
~~~

## 2. Verify and initialize

In PowerShell use the commands below. In the Linux shell omit the leading ampersand on Python lines. Choose a unique password of at least 16 characters. This owner password is the one used in the browser. Keep it in your password manager. Initialization refuses to overwrite an existing private folder.

~~~powershell
& $py -m pip install --no-deps -r requirements.txt
& $py -m pip check
& $py -m unittest
& $py configure.py init
docker compose --env-file "$cfg" config --quiet
docker compose --env-file "$cfg" build
docker compose --env-file "$cfg" up -d --no-build nginx celeryworker celerybeat
docker compose --env-file "$cfg" ps -a
~~~

The initializer should exit with code 0. Wait for uwsgi to become healthy and both celery services to be running. The worker may still be starting. Check for a pong below. If absent, wait 30 seconds and retry. If still unavailable, stop here and check the service status. Never post unfiltered logs or expanded configuration.

~~~text
docker compose --env-file "$cfg" exec -T celeryworker celery -A dojo inspect ping --timeout 4
~~~

## 3. Connect once

On an empty installation the following helper creates one dedicated DefectDojo product and one non-staff, non-administrator service user without a password. It writes the service token directly to the empty private token file. It uses local Docker access and needs no admin API token. Do not use it with an existing product. If interrupted, inspect the product and account before retrying. Never delete the private folder to retry.

~~~powershell
& $py first_product.py --project secaudit
docker compose --env-file "$cfg" up -d --no-build --no-deps app
docker compose --env-file "$cfg" ps -a
~~~

Open [SecAudit](http://127.0.0.1:8090/) and sign in. Check Settings for a connected DefectDojo service. Port 8080 is reserved for DefectDojo. If either port is occupied, stop and identify its owner. Do not change browser origins or expose either service to the network.

Follow [the practice project](FIRST_RUN.md). This Compose installation does not install the Windows desktop shortcuts. The separate dispatcher migration in the historical notes assumes existing shortcuts.

## 4. Stop and resume

In the same terminal and folder, stop only this project with the first command. To reopen later, set cfg again using step 1 and use the second command. Check readiness before signing in.

~~~text
docker compose --env-file "$cfg" stop
docker compose --env-file "$cfg" start
~~~

[Take a full backup and rehearse recovery](RESTORE.md) before changing versions. Do not publish reports or the private folder.
