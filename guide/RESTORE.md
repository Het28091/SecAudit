# Recovery rehearsal before an upgrade

This is a cold copy for the pinned Compose layout on the same architecture and PostgreSQL major version. It does not migrate between database engines. It captures the local settings database including finding decisions and revisions, PostgreSQL, media, Valkey and five private files including the fingerprint key. Keep exported PDFs, original reports, launcher bundles, source commit and pinned images separately. The four volumes alone cannot recover a working installation.

Use a private encrypted disk with enough space for the uncompressed archives and restored volumes. The archives contain readable credentials. Keep them outside Git and cloud sync. The SHA-256 manifest detects accidental damage only. Never restore an untrusted archive. Only the owner should have access to the parent folder. On Windows the new folders inherit that parent's permissions. Do not run competing Docker operations or launchers during these steps.

## Save

Use the same project folder and variables as [installation](INSTALL.md). The examples are for PowerShell and the Compose installation named secaudit. Use a new backup name each time. Record the exact source commit, image IDs, project name, local History counts and a sample decision and finding before shutdown. Check for unresolved imports and wait for activity to finish.

~~~powershell
git rev-parse HEAD
docker compose --env-file "$cfg" images
$private = Split-Path $cfg
$archive = Join-Path $private 'before-update-01'
docker compose --env-file "$cfg" stop
docker compose --env-file "$cfg" ps -a
& $py cold_copy.py save "$archive" secaudit "$private"
~~~

Stop on any failed command, unexpected exit, missing volume or incomplete backup. The helper refuses a running source project and requires the four original named volumes. It needs the pinned Python image locally or access to pull it. Secure an additional copy off-device. Never start an upgrade until the rehearsal below succeeds.

## Restore on a copy

Keep the original offline. Select a new project name and a new private folder. Do not reuse a partially restored destination. Keep the source configuration and volumes intact. Use the original checkout and original image first. Rebuild only from the recorded commit and compare the image inputs.

~~~powershell
$copy = Join-Path $private 'restore-01'
& $py cold_copy.py restore "$archive" rehearsal01 "$copy"
$restored = Join-Path $copy 'dojo.env'
$d = @('compose','-p','rehearsal01','--env-file',$restored,'-f','compose.yaml')
docker @d build app
docker @d up -d --no-deps postgres valkey
docker @d exec -T postgres pg_isready -U defectdojo
~~~

Wait for PostgreSQL to report accepting connections. If it fails to become ready, stop. Never initialize a replacement database over a restore.

~~~powershell
docker @d up -d --no-deps uwsgi
docker @d ps -a
~~~

Wait for healthy uwsgi before continuing. The explicit service list avoids running the initializer.

~~~powershell
docker @d up -d --no-deps nginx celeryworker celerybeat
docker @d up -d --no-deps app
docker @d exec -T celeryworker celery -A dojo inspect ping --timeout 4
~~~

Allow worker startup as in the installation guide. Verify login, Settings connection, History, Results, priority decisions, revisions, coverage and report output. Compare the recorded IDs and counts. Stop the copy with `docker @d stop`. For a candidate with the same infrastructure, repeat from the original archive with a different project name and folder using the candidate checkout. Keep normal writes frozen until acceptance.

## Roll back

Stop the candidate. Use the pre-upgrade commit and pinned images and repeat the restore into another unused destination. Verify the same evidence again before returning to service. Do not point old software at upgraded volumes. A rollback from this snapshot omits later writes. Preserve the failed copy and reconcile any later work before reopening. The restored instance retains its own project name and private path. Continue using its explicit Compose arguments. Default launcher shortcuts will target the original installation.
