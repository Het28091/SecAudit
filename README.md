# SecAudit · local report workspace

**New here?** Start with [installation](guide/INSTALL.md), then [a practice project](guide/FIRST_RUN.md). See [disaster recovery](guide/RESTORE.md) before upgrading. The dated trial notes below describe earlier stages. This branch is undergoing release checks.

Single-owner, local management of existing reports. Local owner workspace with no target traffic, DNS lookups or AI. See Phase D for evidence-based coverage. An empty result proves nothing about safety.

## Windows 11 trial (live trial completed on 22 December 2026)

Use x86-64 Windows, [Docker Desktop with WSL 2](https://docs.docker.com/desktop/setup/install/windows-install/), Linux containers, Compose v5.8.1 and Python 3.14. Run from this directory in PowerShell. Check available RAM and disk on the Docker data drive before starting. The [upstream sizing guidance](https://docs.defectdojo.com/en/open_source/installation/running-in-production/) assumes a separate database for the 8 GB minimum. This stack includes PostgreSQL and Valkey. Check actual usage with docker stats and docker system df. Stop if the machine cannot handle it.

~~~powershell
wsl --list --verbose
docker info
docker compose version
py -3.14 -m venv .venv
.venv\Scripts\python -m pip install --no-deps -r requirements.txt
.venv\Scripts\python -m pip check
.venv\Scripts\python -m unittest -v
py -3.14 -m venv .audit
.audit\Scripts\python -m pip install pip-audit==2.10.1
.audit\Scripts\pip-audit -r requirements.txt
~~~

Stop on any failed check. Run the following once in a private terminal. Keep the generated directory outside Git and cloud synchronization. Docker administrators can access container secrets and environment settings. Avoid sharing logs or expanded Compose output.

~~~powershell
.venv\Scripts\python configure.py init
$config = "$HOME\.secaudit-private\dojo.env"
docker compose --env-file $config config --quiet
docker compose --env-file $config up -d nginx celeryworker celerybeat
docker compose --env-file $config ps -a
~~~

Verify initializer exited successfully. Open http://127.0.0.1:8080 locally. Sign in as admin using ADMIN_PASSWORD from the private dojo.env file. Create a dedicated product. An existing engagement is needed only for the legacy explicit-ID trial below. Use a restricted account with permission to import and view its tests and findings. Obtain its API token locally and enter it at the hidden prompt. Never paste it in chat. The app fails to start without a token.

~~~powershell
.venv\Scripts\python configure.py token
docker compose --env-file $config up -d --build app
docker compose --env-file $config ps
~~~

Only ports 8080 and 8090 should be published on 127.0.0.1. The backend HTTP API is on 8090. Do not run app.py directly outside its isolated container. Only nginx bridges the internal storage network and the frontend bridge. The frontend disables IP masquerading. This does not prove egress isolation. The API uses a signed, 30-minute owner session, strict SameSite cookies, exact Origin and a custom request header. Use distinct passwords for the two local services.

## Acceptance

This writes a real project and a real test. Use a fresh engagement and one owner-sanitized XML report with known expected records. Replace the example path, engagement number and documentation-only scope with the matching authorized values. Repeat --allow and --exclude as needed.

~~~powershell
.venv\Scripts\python acceptance.py "$HOME\sanitized.xml" --name Trial --engagement 9 --allow 192.0.2.0/24 --allow '*.example.test' --exclude 192.0.2.8
docker stats --no-stream
docker system df
~~~

Compare the returned test ID, expected count, fields and exclusions with the same test in DefectDojo. Check that no old finding closed. Record commit, runtime, resource use and sanitized counts. On failure inspect authenticated GET /uploads and the engagement before any retry. Pending or Unconfirmed may mean the server accepted the import. GET /uploads/{id} retries readback alone. Duplicate uploads are blocked or reused. Engagement reuse is blocked. Manual reconciliation is required for ambiguous failures. Stop with docker compose --env-file $config down and preserve volumes.

On Linux x86-64 use the same Compose file, python3.14 and the bin directory of each virtual environment. Use $HOME/.secaudit-private/dojo.env. Linux runtime verification is pending.

## Scope and format limits

* An exact name matches itself. A leading wildcard matches exactly one label, excluding the apex and deeper names. ASCII names are case-insensitive. Unicode and IDNA labels are rejected. Every listed name and IP must independently match an allow rule. Exclusions override all allows.
* POST /projects accepts name, engagement, allow and exclude. POST /projects/{id}/uploads takes raw application/xml up to 2,000,000 bytes and 1,000 hosts. See acceptance.py for the login and header contract. Use non-sensitive project names.
* The [pinned parser](https://github.com/DefectDojo/django-DefectDojo/blob/3.6.200/dojo/tools/nmap/parser.py) expects IPv4. Stage 1 accepts a numeric start time, one IPv4 per host and open TCP/UDP records. Only the exact empty Nmap DOCTYPE marker is stripped in the prolog. Other declarations and entities are rejected. The literal localhost PTR on 127.0.0.1 is ignored while the IP still requires authorization. Service text, hostnames, scripts, arguments and banners never enter the rebuilt XML. IPv6 rules are supported in policy only. Exclusions include record number, reason and where valid the excluded IP in local metadata.
* DefectDojo owns findings. SQLite holds project rules, engagement mapping, keyed upload identifier, timing, import state, test ID and rejection metadata. The first 50 findings return IDs, severity and Needs review only. Check truncated and total. No automatic closure is requested. Finding counts never establish coverage.

See [verification](VERIFICATION.md) for outstanding work.

## Licence

SecAudit is licensed under the [Apache License, Version 2.0](LICENSE).

## Stage 2 Phase A operating notes

Use a non-staff Dojo account with membership in the intended product only. The pinned version grants product members edit rights as well as import and read access. Use separate products where project-level isolation is needed. Never install the admin token in the application.

For a new account, start Dojo first and stop the app. Create a separate empty control product with no shared membership. Run service_account.py with the assigned product ID, the control product ID and a new dedicated username as positional arguments. Supply the local administrator token only at the hidden prompt. The helper creates the account with an unretained random password, adds membership, checks product access and denial, then replaces the private app token. Run this while no one is editing memberships. If interrupted, check the new account and membership in Dojo before retrying. Recreate the app container to load the token. Replacing a file does not revoke an administrator credential in Dojo.

POST /projects/{pid}/uploads/{source}/reimport accepts supported finding reports. Use the original local upload ID as source. A changed file sent as a new upload creates a new test. Confirmed updates compare keyed record identities and isolate changes in a new test. HTTP 502 requires reconciliation before retrying. See Phase D for evidence-based coverage.

The Python application resolves nginx at startup and limits ordinary Python socket connections to those addresses on the configured port. Restart the app if nginx is assigned a different address. This guard is defense in depth and does not enforce network policy on native code or other containers.

## Stage 2 Phase B · synthetic compatibility checkpoint

POST the report body to the existing authenticated project uploads endpoint. Set X-SecAudit-Format explicitly. Use application/xml for nmap (default) and zap-xml, text/plain for subfinder-txt and application/json for subfinder-jsonl, nuclei-json, nuclei-jsonl, semgrep, gitleaks and trivy. JSONL contains one object per line. Use the explicit reimport endpoint for append-only updates to a baseline. See fixtures_b.py and test_reports.py for synthetic examples.

### ZAP XML only

In ZAP choose **Report → Generate Report** and select **Traditional XML Report**. Generate the report and upload the .xml file as zap-xml. Avoid the template containing requests and responses. JSON is rejected with HTTP 415 before persistence or forwarding. See the [ZAP report templates](https://www.zaproxy.org/docs/desktop/addons/report-generation/templates/).

### Local fingerprint key

Fresh configuration creates a random 32-byte key in the private directory outside the repository. For an existing installation run `.venv\Scripts\python configure.py fingerprint` once before rebuilding the app. Back up fingerprint.key securely with the data. Only the SecAudit container mounts it. Startup rejects a missing, malformed or changed key. Restore the original key if lost. Never commit it.

SecAudit derives a project-specific HMAC-SHA256 key. Upload identifiers use a separate domain from finding identities and field labels. The historical SQLite column sha256 now carries a versioned HMAC. Existing unkeyed report digests are replaced in live rows with keyed legacy labels. This does not scrub old backups or reconstruct original identities. Pre-upgrade Gitleaks tests require a fresh baseline and cannot be reimported in place. Historical findings remain untouched.

Gitleaks requires Secret, File, StartLine and RuleID. The full keyed fingerprint in the finding title distinguishes different secret values at the same location. An identical completed upload returns the existing test. Use the original upload ID and explicit reimport route for changed files. Reordering retains existing finding identities. Missing or already masked values cannot establish identity. Do not upload masked input. Use only synthetic fixtures during this phase.

### Local report fields and migration

Start a **fresh baseline in a new project and engagement** for Phase C record tracking. Readable titles and paths change the identity compared with older opaque findings. Old reimport destinations return HTTP 409. Existing tests remain intact. No historical credentials or file names can be recovered from previous labels.

Send an aligned repository root with the optional X-SecAudit-Repo-Root header for absolute source or package paths. SecAudit strips the matching prefix before storage. The root is not stored. Without a match, SecAudit uses a recognized directory such as src or config, falling back to the basename. Use relative input or the same explicit root every time to avoid ambiguous paths. Windows separators are normalized. Parent traversal is rejected.

The authenticated GET /uploads/{id}/snapshot returns a JSON snapshot of the sanitized local details for that upload, including when Dojo is offline. Records follow the input order. This is an upload snapshot, not a live status list. DefectDojo remains authoritative for finding status. GET /uploads/{id} includes both the snapshot and the current Dojo summary. Use the explicit reimport endpoint with the original upload ID and same format for updates. Identical completed submissions can reuse the original result. A fresh upload of changed content creates a separate test.

| Format | Retained locally and forwarded to Dojo | Redacted or omitted |
|---|---|---|
| Semgrep JSON | Rule ID, relative path, line, sanitized message and suggested fix. Severity and numeric CWE also go to Dojo | User directories, snippets, unsafe code and arbitrary metadata |
| Gitleaks JSON | Rule ID, relative path, line and keyed identity reference | Secret, match, email, author, commit and message. Local reference is shortened |
| Trivy schema 2 JSON | Package name, installed and fixed versions when supplied, CVE, relative target, severity | Free-form vulnerability text, source and remediation snippets. Non-CVE IDs are keyed. Unsupported secret or licence sections are rejected |
| Nuclei HTTP JSON or JSONL | Template name, path and remediation text. Origin, severity and template identifier also go to Dojo | Query, fragment, headers, cookies, requests, responses and extracted evidence |
| ZAP XML | Alert name, instance paths and solution text. Origin, risk, plugin ID and standard methods also go to Dojo | Query, fragment, request and response contents, evidence and attack details |

Subfinder and Nmap continue to use their existing inventory and summary routes. No AI client is enabled. Local report fields are not an AI payload. Any later AI integration must use the separate stricter placeholder and approval rules.

Only synthetic fixtures have been tested. Local labels and solution text are untrusted plain text. The sanitizer handles known Gitleaks values, common credential patterns, sensitive path segments and encoded input. It can over-redact or miss unlabelled secrets in arbitrary text. Do not provide real credentials or sensitive hostnames. The JSON snapshot does not render HTML or PDF.

## Phase C · review before import

Use acceptance.py with an existing project and a report format, or create a project using the earlier trial options. The CLI shows a local preview and waits for the exact word IMPORT. Any other response cancels. No dashboard or AI is needed.

~~~powershell
.venv\Scripts\python acceptance.py "$HOME\synthetic.json" --project 1 --format semgrep
~~~

1. Sign in locally. POST the report to the project upload or reimport route. These routes now return a preview. Existing clients must be updated. No Dojo request or upload row is made at this step. A newly created project remains if the preview is canceled.
2. Review counts, excluded and rejected record numbers and reasons, accepted details, and new versus unchanged counts. The unit is one host for Nmap, one name for inventory, one alert for ZAP and one result for the other formats. A malformed envelope counts as a single report rejection. A preview with no accepted records cannot be confirmed. Semgrep error entries are counted separately as rejected.
3. POST JSON containing the returned preview value and boolean confirm set to true to /imports/confirm in the same signed-in session. To discard, POST just the preview value to /imports/cancel. Use the existing Origin and X-SecAudit headers. Previews expire in five minutes. The single-process server holds at most eight minimized previews in memory. Consumption, cancellation, expiry, logout or restart releases them.
4. For updates, use --source with the original upload ID. Compare new, changed and unchanged counts. Only new identities go to a separate Dojo test. Repeats and revisions alone read the original test. Old tests are never targeted by a write. Readback totals apply to the returned test only. Pre-Phase-C baselines lack record tags and cannot be updated in place.
5. On HTTP 502 check the upload record and the engagement. A missing response cannot establish whether the remote server committed a new test. Pending rows become Unconfirmed after restart. New confirmations for that project are blocked until reconciliation. There is no automatic retry, remote deletion or automated resolution of ambiguous writes. Preserve the project for review and use a separate clean engagement if needed.

Raw bodies stay in application memory. The Dojo web container uses a private 64 MiB tmpfs for Django uploads. Normal request cleanup removes files and container shutdown discards the mount. Do not clear shared temporary directories or delete persistent volumes. The deliberate interruption trial targeted the web container, not the database. Synthetic compatibility testing does not prove atomicity across all external service failures.

### Owner recovery

Run `python recover.py 42` with the local upload ID from HTTP 502 or authenticated GET /uploads. Enter the local owner password at the prompt. Press Enter at the action prompt to leave everything unchanged.

1. GET /uploads/42/reconcile lists the expected new records, candidate test IDs and finding IDs with active flags. Check the engagement, contents and background task completion directly in DefectDojo. The attempt title helps match new imports. Older candidates are unverified. An empty test alone cannot prove processing finished.
2. Choose only a listed action and type its confirmation phrase, for example `RETRY 42`. The session receipt expires after five minutes. The server reads the evidence again before recording the decision locally.
3. Retry reserves the project for the exact original file, format and source. Run e.g. `python acceptance.py report.json --project 7 --source 40 --format semgrep` using your own IDs. Omit --source for a first upload. Review the fresh preview and type IMPORT. Changed evidence blocks the retry. Run recovery again to abandon the reservation if necessary.
4. Discard records abandonment and releases the project for other reports. It preserves the attempt, its digest and all remote data. Link records an already completed identified test without resending. Verify contents yourself before linking. Matching counts alone cannot establish identity. Partial or ambiguous nonempty results stay blocked for manual review. Nmap host counts cannot prove port counts.

### Revisions

Authenticated GET /uploads/40/history returns each identity's latest values and ordered history with local upload IDs and timestamps. GET /uploads/40/snapshot remains the individual snapshot. Use the baseline ID for 40. Changes to severity, solution or fixed version are recorded locally on successful confirmation. DefectDojo retains the original values and remains authoritative for active or closed status. No automatic close or reopen occurs, including when a finding disappears and later returns.

Semgrep uses rule, relative path and line. Trivy package records use target, package, installed version and vulnerability ID. Configuration records use target and rule. Nuclei uses template and sanitized location. ZAP uses site, plugin and sorted locations. Changing these keys creates a new identity. Conflicting versions in one report require review. Preserve older ZAP and Nuclei snapshots without stable identities and use a fresh baseline. Older Phase C Semgrep and Trivy records can use their retained fields, with the first new observation recorded as a revision.

### Current findings and backups

For a tracked finding baseline, use the authenticated GET routes below. These views use the latest confirmed local observation per identity, even when DefectDojo still shows the initial severity and mitigation. A missing record never implies closure.

* `/uploads/{id}/findings` lists the current sanitized values and their source upload IDs.
* `/uploads/{id}/priority` orders the same values by severity. Critical ranks 0, High or ERROR 1, Medium or WARNING 2, Low 3, Info 4 and unknown 5. These are sorting ranks only.
* `/uploads/{id}/report` exports the latest JSON details across the baseline. Clients requiring a single historical upload must switch to `/uploads/{id}/snapshot`. The original test readback at `/uploads/{id}` remains remote evidence.

**Include the local revision history in every backup.** Preserve a consistent copy of the settings volume containing /data/settings.db (including uploads, decisions and local key checks) alongside the matching DefectDojo database, media and configuration. Stop writers for a coordinated backup or use SQLite's online backup API with appropriate consistency controls. Protect the original fingerprint key separately in secure backup storage. Restoring only DefectDojo loses local severity and fix changes. Validate a restore in isolation by comparing history, latest reports and recovery states before allowing imports.

## Phase D · coverage evidence

Phase C accepted. DefectDojo can display outdated severity and remediation because revisions live in SQLite. Use the current local views. Include the attestations table in the settings backup. Stage 5 must exercise a coordinated restore with the original fingerprint key, local history, decisions, attestations and matching Dojo data. Restore remains untested.

Use authenticated GET /projects/{id}/coverage for the latest retained upload per asset and tool in import order. GET /uploads/{id}/coverage shows the underlying report evidence without manual overrides. Both read SQLite only. The finding report's general coverage field makes no project-wide assurance. The project matrix is the authoritative scoped view.

Exact allowed hosts and addresses plus observed assets receive seven rows each. CIDRs and wildcard rules are boundaries and are never expanded. File paths and package targets identify project-local assets. The last upload replaces the displayed scope for its pair. Consult older upload evidence separately. An unconfirmed attempt is Unknown even when a previous upload succeeded. Discarded and retried attempts remain in history. Older uploads with no retained evidence are listed separately as Unknown and do not grant coverage.

| Tool and format | What the export establishes | Completion decision |
|---|---|---|
| Nmap XML | Accepted IPv4 host and individual TCP/UDP port records, including explicit closed and filtered observations on retained hosts. No inferred ranges or scripts. | Tested only with one successful finished marker, ordered start and finish, no error message, matching total/up/down accounting for distinct retained up hosts and no skipped records. |
| Subfinder text or JSONL | Reported names only | Unknown. No provider completion or exhaustive enumeration evidence. Inventory cannot be manually upgraded. |
| Nuclei JSON or JSONL | Keyed template identifier and sanitized matched location | Unknown. A match omits other attempts and completion. A manual claim covers only the listed pairs. |
| ZAP traditional XML | Alert plugin IDs and sanitized instance locations | Unknown. Alerts cannot prove crawl or analysis completion. |
| Semgrep JSON | Relative file, rule and line | Unknown for ordinary results. Analysis errors are counted as rejected. Missing completion time leaves coverage Unknown. No errors alone cannot establish file or rule completeness. |
| Gitleaks JSON | Relative file, rule and line | Unknown. Findings omit completion and revision range. |
| Trivy JSON | Relative target and retained advisory or configuration identifiers | Unknown. Results cannot establish completion of all analyzers. |

A report's completion marker is a claim by its producer. It is not independently authenticated. Tested applies only to the listed observations and never means secure. Partial signals incomplete host accounting or skipped records on a dated run. Failed requires explicit run failure. Missing proof, future or invalid times, evidence over 30 days old, and incomplete imports remain Unknown. A stale success ages out at read time. Not tested means no attributed evidence in this project. A failed import does not prove the tool failed. Previews and empty reports never grant coverage. With no accepted records the app returns a validation response and keeps earlier history intact. Hosts without any supported open port are still outside the importer and receive no positive coverage.

For an imported findings-only report with external evidence of completion, the owner may POST to /uploads/{id}/coverage/confirm using the usual authenticated headers and JSON fields confirm (true), asset, scope (the exact returned list) and finished (UTC Unix seconds). One attestation per asset and upload is allowed. Partial, failed, unconfirmed, inventory and Nmap reports cannot be upgraded. The project row explicitly labels Owner manual confirmation, retains the underlying report status and expires after 30 days. No action writes to DefectDojo.

The earlier HTTP 404 was a DefectDojo endpoint-detail lookup by numeric reference. The pinned API filters endpoint objects by visibility and has a location compatibility route that only exposes URL-backed references when enabled. A finding reference alone cannot establish that the corresponding detail object is retrievable. The 404 did not identify the exact cause. It says nothing about whether a host responded. Evidence comes from sanitized local reports without endpoint requests, DNS or host contact.

## Phase E · existing report import help

Use an existing synthetic file and a dedicated test project. Replace 14 with your project ID. Each example previews an existing file, requires owner sign-in and waits for explicit IMPORT confirmation. Press Enter at the confirmation prompt to cancel. Do not use a new upload for an update to an existing baseline.

~~~powershell
python acceptance.py inventory.txt --project 14 --format subfinder-txt
python acceptance.py ports.xml --project 14 --format nmap
python acceptance.py matches.json --project 14 --format nuclei-json
python acceptance.py alerts.xml --project 14 --format zap-xml
python acceptance.py source.json --project 14 --format semgrep
python acceptance.py secrets.json --project 14 --format gitleaks
python acceptance.py packages.json --project 14 --format trivy
~~~

GET /uploads/{id}/report returns JSON. For Nmap it exports the retained host observations and listed port scope. Only allowlisted service labels from the report are retained locally, with no inference from port numbers. Subfinder exports local inventory. Neither export reconstructs missing historical scope. The five findings formats export the current local revisions plus the requested upload's report evidence. Manual confirmations appear separately in the project coverage matrix.

GET /uploads stores the upload timestamp in UTC, a project-keyed report fingerprint, and minimized metadata including tool, recognized version and scan time when available. No plain file hash is retained. Version fields accept short numeric dotted values in Nmap XML, ZAP XML, Semgrep and Trivy envelopes. Trivy CreatedAt with a time zone records report creation only. A finding or commit timestamp cannot certify a scan ending.

Coverage freshness uses elapsed UTC seconds since reported scan completion, never the time of upload. The cutoff includes exactly 30 days. Missing or invalid completion time gives Unknown even on a new upload. For an owner attestation the owner supplies the actual finish time and the manual source remains visible. Review exclusions and analysis errors separately even when coverage is Unknown.

See the [Stage 2 scorecard](STAGE2.md) and [verification log](VERIFICATION.md).

## Stage 3A · owner workspace

Open http://127.0.0.1:8090/ and sign in with your local SecAudit owner password. Choose New project, enter a name, define the scope and save. The browser requires no engagement ID. Existing explicit-ID API clients remain supported.

The restricted account must see exactly one product and be able to list and create engagements on it. No administrator token is needed. The remote name uses a random reference. Only the local project stores the user-facing name and scope. If the connection fails before sending or Dojo explicitly rejects the request, retry after correcting the problem. For an uncertain response retry with identical project details. The app checks the original reference and never automatically repeats an uncertain write. If no unique match appears, the request remains reserved for manual reconciliation. There is no cross-service atomic transaction.

Home shows the top three issues with retained local revision identities. It cannot determine whether a remote finding is currently open. Older reports lacking tracked observations are omitted from that issue count. Coverage comes from local evidence. Later navigation entries are inactive. Test projects are labelled and remain visible in this phase. Theme preferences are saved in the browser when local storage is available.

Edit scope shows additions and removals before saving. Changes preserve earlier uploads, store both policies in scope_changes and invalidate stale previews. New uploads reference their scope version. Pending, unconfirmed and retry-ready imports block edits until resolved. The initial browser trial used isolated data. A subsequent synthetic creation trial used the existing deployment.

The separate browser check uses an isolated temporary SQLite database, simulated offline and rejected requests, random owner credentials and port 8090. Run checks/browser_3a.py with a screenshot output directory and optionally a Chromium executable, using a test environment with project dependencies and Playwright. No live DefectDojo or owner data is needed.

### Approved requirements reserved for later work

* 3C must let the owner reopen or reverse every finding decision, requiring a reason and retaining the complete history.
* 3E must put the coverage summary and unresolved imports on page one of every report, including explicit zero counts.

## Stage 3B · upload an existing report

Nmap XML may include the literal empty `<!DOCTYPE nmaprun>` marker after the optional XML declaration, followed by a stylesheet instruction and comments. The importer ignores the stylesheet and comments. It rejects internal subsets, external DTD identifiers and entity declarations. Semgrep JSON supports INFO, WARNING, ERROR, LOW, MEDIUM, HIGH and CRITICAL.

Sign in and select the project by name. Choose Upload a report, then drop or select one file up to 2,000,000 bytes. The local server detects report structure instead of relying on file extensions. Confirm the detected tool and project before continuing. This flow starts a new import. Use the existing explicit reimport workflow for baseline updates.

Review accepted, excluded and rejected counts and the paginated record reasons. Nothing is sent to DefectDojo while previewing. Cancel or replace the file to abandon a preview. If no records qualify, confirmation is unavailable. ZAP requires Traditional XML. Some empty or ambiguous files cannot be identified. Subfinder saves local inventory only.

The preview is bound to the signed-in session and scope version and expires after five minutes. After confirmation the browser upload workflow checks the assigned engagement before sending a findings report. If that check fails, reconnect and preview again. If the response is lost after submission, verify what arrived before retrying. A pending import can block later confirmations. An empty result never establishes safety.

Run checks/browser_3b.py with a separate screenshot output folder and optionally a Chromium executable in a Playwright test environment with port 8090 free. This uses a synthetic destination and temporary database. No live deployment credentials are needed.

## Stage 3C · Results and owner decisions

Open Results from Home or choose View results after confirming a report. Hosts accepted counts Nmap host records. Findings returned comes from DefectDojo and may differ from the number of local observations. An open port is informational. Subfinder inventory stays separate. The import link selects the local identities present in that upload and shows their latest recorded values. All projects excludes projects marked as tests. Select a test project explicitly to see its findings.

Search, filter or sort the current list. Each row shows the latest reported severity, fix, location, source, local priority and owner status. Unknown severity means a supported severity was unavailable. Changed indicates multiple distinct local revisions. Local observations are grouped by project and retained finding identity across confirmed uploads. An Open label means no current local disposition. DefectDojo status can differ.

| Owner action | Required input | Stored in SecAudit | Written to DefectDojo |
| --- | --- | --- | --- |
| Mark fixed | Evidence note | Yes | No |
| Accept risk or False positive | Reason | Yes | No |
| Reopen or Undo last decision | Reason | Yes | No |
| Override priority or Reset priority | Reason, and level for an override | Yes | No |

Confirm each action. Use a short note or ticket reference without secrets. Undo restores the preceding state and records a new event. Every decision is retained in finding_events with its upload, time, resulting status and override. Include the SQLite database and original fingerprint key in backups. Earlier scanner evidence and remote findings stay unchanged. Existing Stage 2 JSON exports retain their original semantics and do not include owner decisions.

A later confirmed upload containing the same identity triggers Review needed for Fixed and False positive findings, including unchanged observations. Priority changes leave the flag in place. Reopen or explicitly reassess with a reason. Import order drives this reminder, so a late upload of an older scan can also trigger it. Reusing the identical stored upload is not a new observation. Different paths, rule IDs or tool-specific identities can result in a separate finding. Pending and Unconfirmed uploads never update Results.

New Nmap imports retain the explicitly open port list separately from checked scope. Older reports are shown only when rebuilding the candidate host from retained scope matches the original keyed fingerprint. Historical reports lacking sufficient proof show a warning. Earlier web reports may only retain relative paths. When grouping differs, compare the original report and DefectDojo before acting.

### Reserved work

* 3E includes Settings, hiding and restoring test projects, a documented password reset, and both the coverage summary and unresolved imports on page one of every report, including zero counts.
* Nuclei compatibility remains a separate backlog item. No additional protocols or relaxed scope rules are included in 3C.

## Stage 3D · Windows controls, coverage and history

For an existing configured Windows installation, open PowerShell in the project directory.

~~~powershell
.\Start-SecAudit.ps1
~~~

Open http://127.0.0.1:8090/ after the ready message. The script starts Docker Desktop and the existing Compose services without recreating containers. It does not upgrade a previously built app. Keep the existing private configuration and volumes. If 8080 is blocked, close the conflicting application or resolve the local port reservation before retrying. DefectDojo remains on loopback 8080 and SecAudit on loopback 8090.

Finish imports first and save work in other applications. The stop script stops SecAudit, Docker Desktop and WSL. It checks for unrelated running containers and distributions before shutdown. Close other workloads yourself first. Neither script removes containers, volumes or reports. Both expect Windows PowerShell, a local desktop-linux Docker context, and Docker Desktop with the desktop CLI.

~~~powershell
.\Stop-SecAudit.ps1
~~~

Coverage shows the latest local report per recorded asset and tool. Totals cover the selected project set before filters. Records expire 30 days after completion. A missing completion time, an unresolved import or missing attribution can produce Unknown. Expand a row to see the reason and exact checks. Confirmed by you means the owner supplied the finish time for the displayed checks. This does not replace the original evidence. The connection indicator reads only the local DefectDojo product endpoint. Coverage and History remain usable offline.

History retains older imports. A dash indicates an unavailable count. The accepted record count is distinct from DefectDojo findings. New imports retain the returned count. For a recovered link the count is taken from the verified reconciliation snapshot. The history preview shows up to 20 retained assets or older detail rows, with links to Results where local identities are available. Trivy creation time is labelled separately from scan time.

For an Unconfirmed attempt, expand the History row and choose Check DefectDojo. Wait for processing to finish. SecAudit rechecks the signed evidence before accepting a decision. Link existing test saves the association without resending. Prepare retry requires the original file, a new preview and confirmation. Set aside preserves the local record without changing the destination. Conflicting evidence blocks recovery. Nmap host counts cannot prove a matching finding count. If no action is available, retain the record for manual review.

Service explanations use a small built-in dictionary and make no network requests. Only an allowlisted Nmap service reported as probed with confidence 10 receives a service title. Unknown service includes any uncertain reported label as a suggestion. Loopback results cannot establish network exposure. New Semgrep and Trivy imports retain supported redacted title fields locally. The original rule reference remains in the detail view. Older reports cannot recover discarded titles.

## Stage 3E checkpoint 1 · Windows launcher

For an installation with the existing Stage 3D Docker Desktop stack, double-click **Start SecAudit.cmd**. It checks the main branch of Het28091/SecAudit, verifies the exact push workflow, builds only missing application images and opens http://127.0.0.1:8090/ after readiness. Git, Python 3.14 with the Windows launcher and Tk, and the local desktop-linux Docker context are required. The current installation uses desktop shortcuts pointing to %LOCALAPPDATA%\SecAudit\Launcher. Keep this separate from your development checkout.

* **Test SecAudit Branch.cmd** prompts for a trusted remote branch name, such as codex/stage-3e-launcher. Check the displayed name and commit before confirming. Use the separate preview password shown by the launcher, never your owner password. The address is http://127.0.0.2:8091/. The preview has a fresh retained volume each time. It cannot use live DefectDojo, owner data or owner credentials. Functions requiring a live engagement are unavailable. Use synthetic data only. A branch build executes its Dockerfile, so preview only trusted code.
* **Start SecAudit.cmd** returns to main. Confirm stopping the preview when prompted. Its container and data remain. Main can stay running while a preview is open. Close the old preview tab. Closing a launcher window alone does not stop services.
* **Start SecAudit Offline.cmd** starts or reopens the installed main container without fetching or building. When remote checks cannot be reached the regular launcher can fall back to the installed version. A missing, failing or pending required run blocks an update. Use offline start to explicitly open the installed build.
* **Stop SecAudit.cmd** stops the managed app, previews, local services, Docker Desktop and WSL. Finish work first. Other running containers and distributions block shutdown. Use these launchers in place of the legacy Start-SecAudit.ps1 script, which only starts the original Compose app.

For a separate installation copy the four CMD files, launcher.py, launcher_backup.py, launcher_preview.py, Stop-SecAudit.ps1 and compose.yaml together to a dedicated empty folder outside Git. Create shortcuts there as needed. The launcher updates the app image only. Changes to the installed launcher itself require an explicit refresh of those files. Do not mix multiple active launcher installations or run the original Compose app on the same port.

The launcher fetches a separate bare cache at %LOCALAPPDATA%\SecAudit\releases.git. It never checks out, resets, stashes or switches the development repository. Main upgrades require fast-forward ancestry, the checked infrastructure definition and a completed successful Foundation checks push run. Changes to Compose require review. Existing DefectDojo containers start without their initializer. There is no automated DefectDojo or PostgreSQL upgrade.

Before replacing the main application, the launcher checks for active writes, stops the current app if necessary and backs up SQLite plus its matching fingerprint key to a fresh directory under %USERPROFILE%\.secaudit-private\backups. A network-disabled helper restores the saved database into a private memory-backed filesystem, verifies integrity, key binding and row contents, then rehearses candidate initialization on that copy. Existing row changes block automatic migration. Only a successful rehearsal creates verified.txt. Protect this folder like the original database. It is not a full DefectDojo backup.

If a backup or restore fails the candidate does not start against live data. An active previous version is restarted when safe. If a candidate fails after accessing the live volume, stop and review the verified backup before any manual rollback. Previous containers, images, previews and backups are retained and consume disk space. No automatic pruning.

## Stage 3E · Launcher updates, Settings and Reports

The original shortcut limitation above applies to the standalone copy. For automatic updates keep the installation separate from development. Install-Dispatcher.ps1 is a one-time upgrade for the four desktop links pointing to %LOCALAPPDATA%\SecAudit\Launcher. The original installation stays in place. Backups of the links are in the new Dispatch-* folder under original-links. This computer already has the upgrade.

Start SecAudit verifies the main push checks, ancestry and infrastructure pin, stages launcher files from that Git commit, checks Python syntax and the entry point, then atomically selects the bundle. Previous bundles remain in versions. Preview, offline start and stop use the selected bundle. The small dispatcher itself, Windows shortcut wrappers and changes to the bundle file list require manual review. The application backup and restore checks above still apply.

Double-click Test SecAudit Branch, enter codex/stage-3e-settings-reports and use the temporary password at http://127.0.0.2:8091/. Try Settings, changing the preview password, hiding and restoring Training lab and exporting Example workspace. Check the build in the launcher if the older preview host supplies no build ID. Start SecAudit returns to main at http://127.0.0.1:8090/ after confirmation to stop the preview.

Hiding is a display preference for test projects. Reports read a consistent local snapshot. Full reports include latest details, decision history, previous versions and the import log. Executive reports omit these four sections. The cover lists omissions, limitations, coverage and unresolved counts including zero. All reports include scope, exclusions and gaps. Download HTML or use Print / Save as PDF with your browser's local PDF destination, A4, default scale and all pages. Protect exports like the database.

The preview has synthetic data and no live destination. Connected status, creating real projects and engagements, sending and reading back imports, and checking or resolving remote imports require DefectDojo. Settings and reports work locally. Preview cannot verify the real account, installed reset script or live data.

### Forgotten owner password

Once this version is installed on main, start the app. Open interactive PowerShell on this computer in a trusted copy of the matching release. Run .\Reset-SecAudit.ps1 and enter the new password twice at the hidden prompts. The script targets the installed release in the local Docker Desktop Linux context. Docker access is privileged. There is no web reset or command-line password argument.

Password changes and resets invalidate all sessions on their next request. The mounted hash initializes a fresh database only. Protect SQLite backups and the signing secret. A restored database includes the account state at backup time.

### Report priorities and coverage

Every report starts with up to three open findings ordered by effective priority, including overrides. The short list stays visible even if finding details are omitted. Fixed, risk accepted and false positive items stay out of this list. The separate reappearance count still calls for review. An open port is an observation and its advice is a next step. Unconfirmed means SecAudit could not verify receipt by DefectDojo. Use History before retrying. The limited-detail count counts each log record with detail notes once.

Coverage gaps use retained asset evidence. IP addresses get Nmap and Nuclei, domains also get Subfinder, and every exact allowed domain includes ZAP even before imports. Wildcards and address ranges are not expanded. Imported web URLs also add ZAP. For an IP, an imported Nmap report can establish ZAP applicability when the same open port has a probed HTTP or HTTPS service with confidence 10. Guesses and port numbers alone do not qualify. Only ZAP evidence can establish ZAP coverage. Only code or dependency targets get Semgrep, Gitleaks and Trivy. These categories indicate applicability only. Missing evidence cannot prove completion. Unattributed legacy reports stay Unknown without adding unrelated checks to other asset types. No confirmed code report is indicated once in the coverage summary.

## Stage 3F · First use and grouped reports

[Follow the illustrated walkthrough](guide/FIRST_RUN.md) for project creation, three existing report formats and PDF export. For a disconnected branch preview, select **Report examples** in Reports to compare the same 24 synthetic findings in both layouts.

Grouping is a display option. It uses matching source tool, rule, title, explanation and remediation within a project. Nmap uses the service and port title plus explanation and next step. Local decisions, priorities, severity, timestamps and locations remain separate. Older web reports without a saved rule stay separate. New web imports keep a minimized rule identifier outside the revision comparison. The original files and the identity scheme are unchanged. The local print view has links to each grouped finding. Standalone downloads omit those links.

The browser walkthrough uses simulated destination responses. Run checks/browser_3f.py with a separate output directory and Chromium executable in a Playwright environment on an idle loopback test port. It creates synthetic data, exercises the UI, and exports both large layouts. The separate live acceptance record is in VERIFICATION.md.
