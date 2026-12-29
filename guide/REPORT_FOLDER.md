# Local report setup (Phase 6A)

Settings → Report folder stores one local workspace path, an optional name and a timeout in minutes (1–1440, default 120). Use a dedicated folder containing only reports. No files are imported, sent or modified. No background worker runs. Manual uploads work independently.

## Windows launcher

After a release containing this feature is installed, save the folder and run Start SecAudit. The app cannot check host folders before they are shared. The launcher checks the path on the computer, shows the full proposed folder and asks before connecting a new location. Cancel leaves the existing container and mount as they were. Changing the path does not revoke the previous mount until the launcher replaces the container.

The launcher accepts existing directories on fixed local Windows drives. Roots, shared paths, mapped network drives, reparse points (including junctions), system and private application locations are rejected. If the folder is missing or unsafe, the launcher starts without the mount. If Docker Desktop denies sharing, check its permissions and retry. Do not put credentials in a path or display name.

- **Not configured** means no path has been saved.
- **Path saved** means configuration only, including in an isolated branch preview.
- **Restart required** means the saved path is waiting for the launcher.
- **Connected** means the configured inbox is mounted read-only and readable.
- **Unavailable** means the launcher rejected the path or the matching mount failed the access check.

A mount change recreates the app container, reuses the current image for the same revision and retains the settings volume. The launcher checks the backup and restores a separate copy before replacement. A new app release still needs its normal image build.

## Optional Compose deployment

Use the same Compose project, secrets and environment as the existing installation. Set SECAUDIT_REPORT_DIR to the dedicated absolute host directory and use the same path in Settings. For example, use D:/AssessmentReports on Windows. The optional override is compose.reports.yaml alongside compose.yaml. Run docker compose -f compose.yaml -f compose.reports.yaml config --quiet before applying it to the app service. Keep host-specific configuration out of Git.

The override mounts only the selected host path at /reports/inbox and keeps settings at /data. It refuses to create a missing source. Direct Compose administrators control the bind source themselves. Compose does not run the Windows launcher's checks or confirmation dialog. Verify that the source is local, dedicated and safe before applying the override. Do not use direct Compose commands on a launcher-managed installation.

## Authorization record

On a selected project, choose Record authorization. Enter an exact lowercase domain, today's local date and the declaration. SecAudit checks the current project scope including exclusions and records the domain, declaration, date, browser UTC offset, server timestamp and scope revision. A scope change requires a new confirmation and preserves previous records. This is a record of the owner's declaration, not independent proof of ownership. The declaration date is checked at entry. No job, request to the domain or change to the manual upload process is triggered.
