# Local report folder and background previews

Settings → Report folder stores one local workspace path, an optional name and a processing timeout per file in minutes (1–1440, default 120). Use a dedicated folder containing only reports for one project. Saving a path does not start processing. Manual uploads work independently.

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

On a selected project, choose **Record authorization**. Enter one exact lowercase domain or a single IPv4 or IPv6 address, enter today's local date and confirm the declaration. For a local report, include `127.0.0.1` in project scope before entering it here. An allowed range can cover an individual IP. Exclusions always take priority. URLs, ports, network prefixes, wildcards and IPv6 zone identifiers are invalid in this field.

SecAudit records the domain or normalized IP, declaration, date, browser UTC offset, server timestamp and scope revision. The date is checked at entry. A scope change requires a new confirmation and preserves previous records. This records the owner's declaration without independently proving ownership. Saving it starts no job, contacts no target and leaves manual uploads unchanged.

## Prepare previews in the background

1. Check that Home shows **Connected** and **Authorized** for the intended project. Select **Watch for new reports** and confirm. Only one project can watch the folder at once. Reports use that project's full scope. Code reports can lack a domain, so keep unrelated files elsewhere.
2. Place a new report in the top level of the folder. Existing files are skipped when watching starts. A changed file can produce a new job. For reliable delivery write to a temporary .part file, then rename the finished file to a unique name. Two matching observations reduce the chance of reading an unfinished file but cannot prove the writer has finished.
3. Close the tab if you like. Leave the application running. Return to Home → **Report jobs**. The worker checks about every two seconds between files. The visible job list refreshes about every four seconds. A restart resumes an active watch and retries interrupted local processing. The launcher's ordinary branch preview has no host mount.
4. Choose **Review preview**. Compare the accepted, excluded and rejected counts and reasons. Only **Confirm** authorizes sending accepted records to DefectDojo. Inventory stays local. Cancel or a five-minute expiry leaves the saved preview available to reopen. Use History for any unconfirmed import. Use manual Upload for prepared retries or repository-root options.
5. **Stop watching** cancels unfinished jobs and keeps saved previews. An already running parser may finish locally, but its result is ignored. **Discard** invalidates a preview and releases its saved payload. Both actions preserve the original file and job history. Changing scope, replacing authorization or saving folder settings again invalidates previous previews. Restart watching after reviewing the setup and supply a fresh copy if necessary.

**Queued** waits for its turn. **Running** means local processing. **Completed** means a preview was prepared. The linked import status appears separately after confirmation. **Failed** includes unreadable, empty, oversized, unrecognized or entirely excluded reports. Review reasons when available. **Timed out** means the parser exceeded the configured limit. Correct the issue and use a new file name or manual Upload.

The folder is read-only. No scripts are run from it. The worker skips subdirectories, symbolic links, multiply linked files, dotfiles and .tmp, .part and .crdownload endings. Keep the directory at or below 1,000 entries and each report at or below 2,000,000 bytes. If the mount becomes unavailable or exceeds the entry limit, check Home and restart the watch. Jobs store keyed file identifiers, UTC timestamps and sanitized preview data in the local database. Raw files remain under your control. Keep the database and fingerprint key in protected backups. Monitor storage as history accumulates.
