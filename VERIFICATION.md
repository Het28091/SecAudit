# Stage 1 verification · 22 December 2026

Branch codex/stage-1-foundation, initial foundation commit containing this file. Historical baseline follows. See the live trial below.

- S1-01 Windows 11 Home x64, 20 logical processors, about 15.6 GiB RAM with 6.7 GiB available, about 133 GiB free on C and 85 GiB on E. WSL reported absent. Docker Desktop was not found. No OS changes made.
- S1-02/03 Reviewed upstream 3.6.200 Compose, initialization, XML parser and REST serializers. Pinned image digests. Standalone Docker Compose v5.8.1 validated config --quiet using placeholder environment values, exit 0. No engine or live container verification.
- S1-04 through S1-09 Windows Python 3.14.0, python -m unittest -v passed 16 tests, including temporary private directory ACL setup, authentication, cross-origin rejection, exclusions, wildcard boundaries, invalid XML, upload limits, redaction, duplicate handling, redirect rejection, mismatched results and read-only retry. Synthetic XML and a loopback HTTP stand-in only. python -m py_compile on all six modules passed. python -m pip check passed. pip-audit 2.10.1 -r requirements.txt reported no known vulnerabilities. No advisory exceptions. Remote CI and container image audits have not run.
- S1-10 README and acceptance.py prepared. Help output checked. No live acceptance run.

## Live Windows trial · 22 December 2026 · source 7de935f

Windows 11, WSL 2 docker-desktop, Linux Engine 29.10.2, Compose 5.8.1, DefectDojo 3.6.200. The Docker CLI required adding its installation folder to the process PATH. Used docker compose up with the private env file, then a local authenticated REST harness against the two loopback bindings. No scan was performed. No report, private account data or raw logs are included.

* The supplied XML initially failed validation. The literal empty Nmap declaration and exact loopback PTR now work with numeric IP policy enforced. External and internal DTD subsets remain blocked. python -m unittest passed 17 tests. pip-audit -r requirements.txt found no known advisories. docker compose config --quiet and git diff --check passed.
* The first internal-only network configuration did not publish the host ports. A frontend bridge with masquerading disabled restored both localhost bindings. Storage remains internal. Outbound network isolation was not independently verified.
* Excluded project first, HTTP 422, zero accepted, outside allowed scope. During the request the nginx API access log count stayed at 8, with zero tests and findings before and after. No excluded engagement tests appeared after the positive case.
* Authorized loopback project, HTTP 201. All five protocol and port pairs matched independently parsed XML against the DefectDojo REST records. SecAudit read back the same five IDs, all Info and Needs review. Repeat read after stop and up passed. Coverage remains Unknown.
* docker stats sampled roughly every two seconds across the project. Pre-import idle about 994 MiB, observed maximum 1085.78 MiB. Excludes Docker Desktop and WSL overhead. Short spikes may be missed. Starting with empty Docker storage, docker system df showed 2.124 GB images, 83.63 MB volumes, 421.9 kB writable containers and 208.7 MB build cache with shared layers. No physical VHD measurement.
* First setup took about 142 seconds including downloads, manual fixes and provisioning. Warm docker compose up -d --no-build to Dojo HTTP 200 and protected API HTTP 401 took 18.86 seconds. Celery Beat initially exited 139 during its startup check. Manual restart succeeded and the next stack start worked. During deliberate stops app exited 137 and uWSGI 30. Shutdown behavior and the initial crash remain unresolved.
* Trial used the newly provisioned local administrator API token. Replace with a restricted token before regular use. Services stopped with volumes preserved. Remote CI and Linux host acceptance are separate. No production claim.

## Owner acceptance

The owner accepted Stage 1 after the Windows trial. The startup crash, shutdown codes, restricted service account and partial reimport closure test remain open for Stage 2 planning.

## Stage 2 Phase A · 22 December 2026 · implementation 68dceb3

Windows 11, Docker Desktop Linux engine 29.10.2, pinned Dojo 3.6.200. Live exercises used synthetic records only. No real reports were required. No Phase B imports implemented.

* S2-01: Waitress now receives SIGINT and uWSGI runs its master with termination handling. Four Compose stops reported exit 0 on all services. Three warm starts succeeded, with persistent data. All services stopped at handoff.
* S2-02: The prior exit 139 occurred during the Django startup check. Beat now waits for the HTTP readiness check, enables Python fault traces and disables core dumps. The initial start and three restarts succeeded. The original native crash could not be reproduced and its cause remains unknown. No clean-volume cold install repeated.
* S2-03: Provisioned a non-staff, non-superuser account via local REST. Initial user creation returned 400 for missing email and then password validation. Corrected inputs and resumed after successful creation. The account could read its assigned product and import and reimport. A control product visible to the administrator returned 404 to the service. Replaced the application token and recreated the container. No administrator token revocation performed. Product membership includes edit rights. The final bootstrap helper was not repeated end to end on a second account.
* S2-04: Explicit false closure flags on import and reimport. Five synthetic findings followed by three in the same test returned 201 and retained exactly the same five active IDs. Repeated twice with the socket guard active, including after restart. The guard applies to SecAudit requests only. No global change to independent Dojo clients.
* S2-05: Verified only two loopback publications, internal storage network and app on frontend alone. In-container Python guard allowed the configured Dojo proxy and blocked unrelated lookup, database lookup and a different destination. No whole-host firewall guarantee.
* Local commands included python -m unittest (22 passed), pip check (passed), pip-audit -r requirements.txt (no known advisories), docker compose config --quiet and git diff --check. GitHub CI not run at this local checkpoint.
* Live synthetic load before the socket guard was added: 1,864,176 bytes, 120 records and a large ignored script field. HTTP 201 in 1.144 seconds including first readback, with 120 active records verified separately. Peak sampled memory.current across seven containers was 1,229.05 MiB, including 58.99 MiB peak for app alone. About 100 ms between samples, nearest timestamp alignment. Includes cgroup cache and sampling overhead, excludes host and WSL overhead. A byte-size test, not a high finding-count benchmark.
* Random synthetic marker absent from seven service logs, returned findings and upload history. Unit tests checked sanitized multipart content and local database bytes. Unsupported JSON carrying a fake secret returned 415 with no persistence or outbound calls. Actual Gitleaks redaction remains a later format-specific gate. Report unsupported formats and propose an explicit adapter before proceeding. Never silently drop data.
