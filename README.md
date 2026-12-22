# SecAudit · Stage 1 foundation

Single-owner, local management of existing reports. No target traffic, DNS lookups, AI or user interface. Coverage remains Unknown. An empty result proves nothing about safety.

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

Verify initializer exited successfully. Open http://127.0.0.1:8080 locally. Sign in as admin using ADMIN_PASSWORD from the private dojo.env file. Create a dedicated product and empty engagement for this project. Use a restricted account with permission to import and view its tests and findings. Obtain its API token locally and enter it at the hidden prompt. Never paste it in chat. The app fails to start without a token.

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

Compare the returned test ID, expected count, fields and exclusions with the same test in DefectDojo. Check that no old finding closed. Record commit, runtime, resource use and sanitized counts. On failure inspect authenticated GET /uploads and the engagement before any retry. Pending or Unconfirmed may mean the server accepted the import. GET /uploads/{id} retries readback alone. Duplicate project/hash pairs and engagement reuse are blocked. Manual reconciliation is required for ambiguous failures. Stop with docker compose --env-file $config down and preserve volumes.

On Linux x86-64 use the same Compose file, python3.14 and the bin directory of each virtual environment. Use $HOME/.secaudit-private/dojo.env. Linux runtime verification is pending.

## Scope and format limits

* An exact name matches itself. A leading wildcard matches exactly one label, excluding the apex and deeper names. ASCII names are case-insensitive. Unicode and IDNA labels are rejected. Every listed name and IP must independently match an allow rule. Exclusions override all allows.
* POST /projects accepts name, engagement, allow and exclude. POST /projects/{id}/uploads takes raw application/xml up to 2,000,000 bytes and 1,000 hosts. See acceptance.py for the login and header contract. Use non-sensitive project names.
* The [pinned parser](https://github.com/DefectDojo/django-DefectDojo/blob/3.6.200/dojo/tools/nmap/parser.py) expects IPv4. Stage 1 accepts a numeric start time, one IPv4 per host and open TCP/UDP records. Only the exact empty Nmap DOCTYPE marker is stripped in the prolog. Other declarations and entities are rejected. The literal localhost PTR on 127.0.0.1 is ignored while the IP still requires authorization. Service text, hostnames, scripts, arguments and banners never enter the rebuilt XML. IPv6 rules are supported in policy only. Exclusions include record number, reason and where valid the excluded IP in local metadata.
* DefectDojo owns findings. SQLite holds project rules, engagement mapping, upload hash, timing, import state, test ID and rejection metadata. The first 50 findings return IDs, severity and Needs review only. Check truncated and total. No automatic closure is requested. No status or coverage conclusions are inferred.

See [verification](VERIFICATION.md) for outstanding work.

## Licence

SecAudit is licensed under the [Apache License, Version 2.0](LICENSE).

## Stage 2 Phase A operating notes

Use a non-staff Dojo account with membership in the intended product only. The pinned version grants product members edit rights as well as import and read access. Use separate products where project-level isolation is needed. Never install the admin token in the application.

For a new account, start Dojo first and stop the app. Create a separate empty control product with no shared membership. Run service_account.py with the assigned product ID, the control product ID and a new dedicated username as positional arguments. Supply the local administrator token only at the hidden prompt. The helper creates the account with an unretained random password, adds membership, checks product access and denial, then replaces the private app token. Run this while no one is editing memberships. If interrupted, check the new account and membership in Dojo before retrying. Recreate the app container to load the token. Replacing a file does not revoke an administrator credential in Dojo.

POST /projects/{pid}/uploads/{source}/reimport takes the existing supported XML format. Use the original local upload ID as source. A fresh upload still creates a new test. Reimports check the source project and remote engagement, explicitly disable closure and retain closed decisions. HTTP 502 requires reconciliation before retrying. Coverage remains Unknown.

The Python application resolves nginx at startup and limits ordinary Python socket connections to those addresses on the configured port. Restart the app if nginx is assigned a different address. This guard is defense in depth and does not enforce network policy on native code or other containers.

## Stage 2 Phase B · synthetic compatibility checkpoint

POST the report body to the existing authenticated project uploads endpoint. Set X-SecAudit-Format explicitly. Use application/xml for nmap (default) and zap-xml, text/plain for subfinder-txt and application/json for subfinder-jsonl, nuclei-json, nuclei-jsonl, semgrep, gitleaks and trivy. JSONL contains one object per line. Reimport remains Nmap-only. See fixtures_b.py and test_reports.py for synthetic examples.

This is a limited compatibility build. Use synthetic data only. Gitleaks supports current array records with File, RuleID and StartLine. File and rule identifiers become opaque labels. Match, message, author, email, snippet and secret contents are omitted. Distinct credentials at the same location can group together. Other adapters minimize free text, paths, version details, query strings and request/response evidence. These losses limit remediation detail. Only approved host identities should appear in host fields. The adapters do not guarantee removal of secrets disguised as hostnames. Subfinder inventory remains in local project metadata.

Nuclei supports the tested HTTP subset. Trivy supports schema 2 Results with dependency and configuration entries. Secret and licence sections are rejected. Semgrep supports the tested results structure. ZAP JSON is rejected before forwarding because the pinned Dojo parser accepts XML only. Proposed follow-up for approval is a field-by-field ZAP JSON to minimized XML adapter with alert and instance reconciliation. No automatic conversion is enabled.
