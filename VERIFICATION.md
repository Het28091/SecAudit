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

## Stage 2 Phase B · 22 December 2026 · source a93bc81

The owner accepted Phase A with the Celery Beat risk open. GitHub Actions run 51098032556 passed all nine steps for 3bc349e before any token change. The local administrator token returned 200 before deletion, 403 after deletion and zero corresponding token records remained. Restricted account read returned 200, five prior synthetic findings were accessible through SecAudit and the unrelated product returned 404. Beat ran with no restart in this trial. All containers exited 0 on stop.

The following are individual synthetic upload results through SecAudit into DefectDojo 3.6.200. Repeated direct parser checks are excluded from these counts.

| Format | Input | Observed |
|---|---:|---|
| Gitleaks JSON | 3 | 3 findings with redaction |
| Subfinder text and JSONL | 2 each | 2 inventory hosts each, no Dojo submission |
| Nmap XML | 1 host, 2 ports | 2 findings |
| Nuclei JSON array and JSONL | 2 each | 2 findings each |
| ZAP XML | 2 alerts | 2 findings |
| ZAP JSON | 2 alerts | 0 findings. Native HTTP 400 left an empty Dojo test. SecAudit returns 415 before submission. |
| Semgrep JSON | 2 | 2 findings |
| Trivy JSON | 1 dependency, 1 configuration | 2 findings |

A separate two-record Gitleaks collision test produced one finding with two occurrences and a count warning. Original secret distinctions cannot be recovered. No unexplained count losses in these samples. These checks do not establish compatibility with all vendor versions, optional sections or field fidelity.

Gitleaks minimization tests ran first. A fake marker was checked against serialized multipart output, local SQLite bytes, captured debug logs, live upload metadata, findings readback and seven service logs. An initial new test prohibited even ordinary HTTP debug lines. Corrected it to check captured lines for the marker. Final python -m unittest passed 28 tests. pip check, pip-audit -r requirements.txt, Compose validation and git diff --check passed.

Live benchmark used fake_leaks(3000, marker) with a fresh 25-character synthetic marker. Timed authenticated project POST through first readback with time.monotonic. Input 1,131,783 bytes, HTTP 201 in 15.77 seconds. Independently paged 30 batches of 100 and verified 3,000 distinct IDs in the same test. Full pagination excluded from timing. Peak sampled sum of seven cgroup memory.current values was 1,542.38 MiB, including cache and measurement processes, excluding Windows and WSL overhead. Samples approximately every 200 ms with nearest timestamp alignment. Short peaks may be missed. Earlier adapter-only run with a shorter marker took 15.24 seconds and peaked at 1,427.90 MiB.

No real report was used. Synthetic tests and volumes were retained. No Phase C work started.

## Phase B revision · 22 December 2026 · source e40192c

Pending owner review. This supersedes the earlier Gitleaks grouping limitation for new keyed imports. ZAP XML is the only supported ZAP format. No JSON conversion.

* Windows Docker Desktop with pinned DefectDojo 3.6.200 and restricted account. Generated reports only. Two different fake values shared the same file, rule and line. Live HTTP 201 returned two active findings, two distinct titles and no duplicates. Exact replay returned 200 with the same IDs. Reversed order on the explicit reimport route returned 201 against the original test with both IDs unchanged, two active and zero duplicates.
* Checked fake values and unkeyed SHA-256 representations against test database bytes, request bodies and readback. Inspected returned records, upload history and seven container logs for markers. No markers detected. Tested wrong-key startup rejection and legacy upload migration. Prior backups and pre-upgrade remote findings were not rewritten.
* Subfinder text and JSONL returned two inventory hosts each. Nmap returned two port records from one host. Nuclei JSON and JSONL, ZAP XML, Semgrep and Trivy each returned two findings from two inputs. ZAP JSON returned 415 with XML export help. Checked representative retained fields including CVE IDs, ZAP plugin ID, Semgrep CWE and file extension, and Trivy fixed version. See README for omitted fields.
* 3,000 synthetic Gitleaks findings (1,131,783 bytes) through the app returned HTTP 201 in 15.36 s through initial readback. Same seven-container sampling method as above, peak 1,461.71 MiB. All 3,000 unique finding IDs verified by subsequent pagination. Celery Beat had zero restarts during this trial. All services stopped with exit 0.
* python -m unittest passed 32 tests after fixing a Windows cleanup error from an open SQLite test connection. pip check, pip-audit -r requirements.txt, docker compose config --quiet and git diff --check passed. No Phase C work or merge.

## Phase B local field revision · source 72fec63 · 22 December 2026

Pending owner acceptance. Synthetic cases only on Windows Docker Desktop, DefectDojo 3.6.200, restricted account. Start a fresh baseline in a separate project and engagement for the five changed tools. Older identities cannot safely be reconciled by reimport. No changes to old findings.

* Tested Gitleaks (two different credentials at one location), Semgrep, Trivy, Nuclei JSON and JSONL and ZAP XML (one record each). All six imports and six explicit reimports with changed serialization returned 201. Finding ID sets were unchanged for every repeat. The separate Gitleaks replay and reorder check also preserved two IDs with zero duplicate flags.
* Compared synthetic fields against Dojo findings, SQLite and authenticated JSON reports. Dojo adjusted title capitalization, so the sanitized names also appear in the Nuclei and ZAP descriptions. The final comparison reported no missing expected values or tested private markers in readback. The query marker was absent from container logs. All six local reports returned HTTP 200 with Dojo stopped.
* python -m unittest passed 36 tests. Earlier local runs exposed an extension lost during masking and a malformed pattern during development. Both were corrected. pip check, pip-audit -r requirements.txt, docker compose config --quiet and git diff --check passed. Every container exited 0. No provider requests, Phase C or merge.
* The tested cases do not prove detection of every arbitrary embedded credential. Relative paths without an explicit root may be shortened. Reports are authenticated local JSON snapshots, separate from provider input. See the README for field and migration details.

## Phase C · implementation a4f54d7 · 22 December 2026

The owner accepted Phase B and the fresh baseline requirement. Phase C remains pending review. Branch codex/stage-2-imports. Windows 11, Docker Desktop Linux containers and pinned DefectDojo 3.6.200. Used only generated data with two explicitly confirmed batches in separate empty engagements. No previous engagement or volume was deleted.

* Both Semgrep baseline previews reported one accepted, zero excluded, zero rejected. Dojo had zero tests before confirmation. The confirmed request returned 201 and one active record. The sanitized message and fix reached the Dojo description and mitigation. Both repeat previews reported one unchanged and zero new. Both repeats reused the original test and preserved the full finding response. No fake marker was detected in the inspected service logs.
* Both disruption previews reported 3,000 accepted, zero excluded and zero rejected. Each time we waited for a second test to appear while the client request was still pending, then stopped the Dojo web container with a zero-second grace period. SecAudit returned 502 and recorded Unconfirmed. After restart the full serialized original finding matched the pre-interruption digest and remained active. Both new tests were empty. The tests, upload history and uncertainty flags were preserved. No automatic rollback of a remote test is claimed.
* The first interruption left one 696,796-byte temporary Django upload. Verified an exact match to regenerated sanitized synthetic content before removing only that file. Moved the Dojo temporary upload directory to a dedicated tmpfs. The second run observed zero files after success, one during the interrupted transfer and zero after container restart. SecAudit restart invalidated an outstanding preview (404). Cancellation returned 204 and did not change the remote test count. Celery Beat had zero restarts. All containers stopped with exit 0.
* The disruption trials preceded final preview timer, CLI and validation refinements. Rebuilt the final app and verified live cancellation. The local suite passed 44 tests via python -m unittest -v. pip check, pip-audit -r requirements.txt, docker compose config --quiet and git diff --check passed. Mixed preview, session binding, expiry, single use, no pre-confirmation writes, redaction, append-only failure and retry blocking have local regression coverage.
* No Phase D work or merge. A remote interruption may leave a new test with partial records. Unconfirmed projects remain blocked for manual review. The previous baseline is never a write destination.
## Stage 2 Phase C follow-up, owner review pending

Implementation 772b172 on Windows, Python 3.14.0, Docker Desktop Compose. Synthetic records only.

* 51 tests passed with python -m unittest. pip check, pip-audit -r requirements.txt, docker compose config --quiet and git diff --cached --check passed.
* Live rebuilt app returned HTTP 200 for the mixed Nmap preview. One accepted, one explicitly excluded, one rejected as an invalid host. Dedicated engagement test count stayed at zero. No import confirmation or remote submission.
* Live read-only reconciliation returned HTTP 200 on both interrupted imports. Each showed one unverified candidate test with zero findings against 3,000 expected records. Both remain Unconfirmed. No retry, discard, link or deletion on the live data. Beat reported zero restarts. All eight containers showed exit 0 after stop.
* Isolated HTTP fixture tests covered retry with one original and one added identity, discard followed by another update, linking without resending, missing confirmation, abandoning a retry, stale evidence and late inactive findings. Revision tests changed and reverted Semgrep and Nuclei severity, ZAP solution and Trivy fixed version. Each retained three local versions under one identity with no subsequent remote write.
* No live mutation test of recovery or revision history. A worker can still finish after inspection. Verify processing has ended before deciding. Historical candidates require manual verification. The local history is separate from the initial DefectDojo field values. Phase C remains open.

## Phase C live recovery and revisions, 23 December 2026

Windows Docker Desktop with synthetic data only. Mixed confirmation and retry ran on c1087c6. Current views, change and revert used the rebuilt app with 512c60e. Owner confirmed each batch separately.

* Mixed preview 1 accepted / 1 excluded / 1 rejected. Sanitized XML had one host. HTTP 201, one test and one active 443/TCP finding for the expected synthetic address. Endpoint lookup returned 404. Confirmed host and port from the finding description and checked the excluded address was absent. No network capture was used.
* One interrupted attempt had a prior stopped web process, no active worker task and an empty candidate. Rechecked the evidence and confirmed retry with 3,000 / 0 / 0. HTTP 201. All 30 pages yielded 3,000 unique active IDs, 3,000 expected rule and line pairs and zero duplicate flags. Original finding unchanged, empty test preserved. The other attempt remains Unconfirmed.
* Repeat preview initially timed out after 100 seconds. Waitress tried to spill a large response to the read-only filesystem. Bounded response chunks and reduced the output buffer watermark. Live repeat succeeded with 3,000 unchanged and zero new. No second batch submitted.
* Change and revert each previewed 1 / 0 / 0 with one changed and zero new. Both returned 201. Local list, priority and JSON report each had 3,001 identities. ERROR ranked first with revised fix, then WARNING with original fix. The original legacy snapshot has no stored severity. Both new versions remain in history. The original remote ID, active flag, Medium severity, mitigation and engagement test count stayed unchanged.
* Python 3.14.0 on Windows passed 53 tests, pip check, pip-audit, Compose validation and diff checks. Beat had zero restarts. All containers stopped with exit 0, including the separately started rebuilt app. No removal or merge. Backup requirements documented, restore exercise not performed.

## Stage 2 Phase D · scoped coverage

Phase C accepted by the owner. DefectDojo retains original field values. Stage 5 must verify backup restoration of local history and associated data. This remains NOT TESTED.

Implementation 1415d3e on Windows with Python 3.14.0. Local python -m unittest passed 59 tests after isolating the expiry test clock from session expiry and explicitly closing its temporary SQLite connection on Windows. pip check, pip-audit -r requirements.txt, Docker Compose config, Docker app image build and staged diff checks passed. Synthetic HTTP fixture and isolated SQLite tests only. The real stack stayed stopped. Existing uploads including 83 were not modified.

* Verified evidence rules for all seven tools, empty results, failed and partial runs, future and stale times, unconfirmed imports, legacy evidence, exact manual scope and explicit labels.
* Synthetic report for documentation address 192.0.2.1 produced Tested for 443/tcp and 80/tcp only. The returned project matrix left the other six tools Not tested. No safety conclusion follows.
* Coverage reads made zero HTTP requests with an endpoint 404 queued. The earlier endpoint-detail failure remains unexplained beyond the documented lookup limitations. No live coverage migration or restore test was performed.
* Phase D pending owner review. No Phase E work or merge.

## Stage 2 Phase E · Windows live acceptance, 23 December 2026

See [Stage 2 scorecard](STAGE2.md). Started from 849be0d. Windows Python 3.14.0, Docker Desktop Linux containers, DefectDojo 3.6.200. Before startup, archived the four stopped volumes with read-only mounts, copied private configuration including fingerprint key and captured SQLite separately outside Git. Verified private files against originals, checked the archive database against the independent copy, ran SQLite integrity checks and verified the checksum manifest. No restore attempted.

The migration created the attestations table. All 87 original upload rows compared equal, including upload 83 Unconfirmed. Compared the complete retrievable local revision maps (3,015 identities and 3,017 versions, identified by upload and finding) and 12,215 PostgreSQL finding IDs, test associations and active flags before and after migration. No differences. Untracked older records were compared as upload rows, not counted as reconstructed history.

A new synthetic project and engagement had zero tests before and after preview. The owner confirmed all seven matching previews. Each was rechecked before submission. All returned HTTP 201. Counts are records, except Nmap uses hosts.

| Format | Accepted / excluded / rejected | Dojo active findings | Coverage | JSON rows |
|---|---|---|---|---|
| Nmap XML | 1 / 0 / 0 | 1 | Tested for two listed TCP ports | 1 |
| Subfinder text | 1 / 0 / 0 | Local inventory | Unknown | 1 |
| Gitleaks JSON | 2 / 0 / 0 | 2 | Unknown | 2 |
| Semgrep JSON | 1 / 0 / 0 | 1 | Unknown | 1 |
| Trivy JSON | 1 / 0 / 0 | 1 | Unknown | 1 |
| Nuclei JSON | 1 / 0 / 0 | 1 | Unknown | 1 |
| ZAP XML | 1 / 0 / 0 | 1 | Unknown | 1 |

The live import preceded the final metadata and service-label refinements. The rebuilt 6a91d93 app rechecked all seven JSON exports for equality, coverage and readback without a second send. The private snapshots showed 94 uploads and 12,222 findings after the approved batch. All original rows and revision maps still matched. Beat showed zero restarts. All Compose containers exited 0 and were retained.

Final local checks passed with 63 tests via python -m unittest, pip check, pip-audit -r requirements.txt, Compose validation, Docker app build and staged diff check. Live test exports and backup files remain outside Git.

## Stage 3A · owner workspace, 23 December 2026

Source ccd12e6 based on main d42d321. Windows, Python 3.14.0. 66 unittest cases passed. pip check, pip-audit -r requirements.txt, Compose config validation, final Docker build, offline image module import and packaged asset presence checks passed. Unit coverage includes stale previews and editors, blocked edits, unchanged prior uploads and authentication.

Ran checks/browser_3a.py via Playwright 1.66.1 and Chromium 160.0.8195.19 against a temporary Flask server with a separate SQLite fixture. Verified failed and successful login, two-step test project creation, project switching, scope review and persistence, rejection of invalid input, light/dark/system theme changes, mobile width, logout and protected access after logout. No page script errors. Screenshots were saved outside Git. The three Home examples are synthetic local rows. Live volumes were never mounted in the trial. Live DefectDojo integration and other browser engines were not tested.

3B is pending approval. No merge.

## Stage 3A follow-up · automatic engagement creation

Source b943634 on the same workspace branch. On Windows with Docker Desktop and DefectDojo 3.6.200 the restricted account could see one product and already had engagement creation rights. No permission change or administrator token was used. Chromium submitted one new synthetic project with no engagement ID. The response returned 201. The first browser harness lost access to the response body during navigation. Independent readback confirmed the project link, zero tests and counts increasing from 14 to 15 in both systems. An identical retry returned 200 with the same project and no duplicate. The existing 94 uploads remained present and upload 83 was Unconfirmed. Containers stopped with exit 0. No cleanup of deployment data.

Fixture tests initially needed a missing test helper and a JavaScript async handler fix. After correction Chromium 160.0.8195.19 passed simulated offline, explicit rejection and retry, checking no projects appeared before success. HTTP tests cover a lost response and ambiguous matches. An uncertain request without a visible match remains reserved and needs manual review. No live failure was deliberately induced.

70 unittest cases passed. pip check, pip-audit, Node syntax, Docker build, Compose validation and staged diff checks passed. Browser automation was run separately from CI. No 3B work or merge.

## Stage 3B · synthetic browser acceptance

Accepted Stage 3A merged into main at d2b3085 with both parents preserved. GitHub Actions 51401037220 passed all nine steps. Stage 3B source e2c0531 runs on a separate branch.

Windows Python 3.14.0, Chromium 160.0.8195.19 via Playwright. Both browser_3a.py and browser_3b.py passed against isolated local apps. The Stage 3B check used a synthetic project, real browser file selection and a scripted drop event. A local adapter simulated DefectDojo including an offline preflight. No actual project or engagement ID was entered in the UI.

* Nuclei mixed preview 1 accepted / 1 excluded / 1 rejected. Only the accepted record reached the adapter on successful confirmation. No write on preview, server expiry (clock advanced in test) or offline check. Re-preview after reconnect succeeded.
* Invalid report and excluded-only inventory had no confirmation. ZAP JSON returned XML instructions. Nmap XML with a JSON filename was correctly identified and confirmed. Subfinder inventory worked offline in dark mobile layout. Browser also previewed and canceled all five findings formats with redacted fixtures.
* 73 unittest cases passed, Python dependency consistency and audit passed, Compose validation and both JavaScript syntax checks passed. The initial packaging check ran before the image existed. After the build, the read-only offline image check verified upload assets and application imports.
* No live report submission, no production volumes mounted and no other browser engines tested. Stage 3C pending approval.

## Stage 3B · XML compatibility retest

Source 79c15df on codex/stage-3b-upload. All 77 unit tests passed. Both JavaScript syntax checks, pip check, pip-audit, Compose validation and Docker build passed. Both browser scripts initially failed to bind occupied port 8090. Chromium 160.0.8195.19 passed both in an isolated copy with the application and browser scripts using loopback port 38491 instead. The running service was left alone.

Synthetic NMAP_FULL passed auto detection under a JSON filename, preview (1 accepted / 0 excluded / 0 rejected), confirmation and sanitized delivery to a fake destination. Tests checked that the open port remained while comments, arguments, scripts, banner, stylesheet and DTD marker did not. Negative tests rejected subsets, entity declarations and external identifiers through detection, preview and sanitization. No private report or live DefectDojo submission.

### Published report checks

Parsed upstream samples in memory using detect and review with test-only scope derived from valid reported hosts. No reported assets contacted. Counts are preview records, not verified findings or DefectDojo readback. No scanners were run. Source snapshots and issue excerpts represent specific versions only. No external report contents are included in Git.

| Source and input | Accepted | Excluded | Rejected |
| --- | ---: | ---: | ---: |
| projectdiscovery/subfinder issue 245, first three output JSON lines | 3 | 0 | 0 |
| gitleaks/gitleaks 5f6ec56cfa testdata/expected/report/json_simple.json | 1 | 0 | 0 |
| semgrep/semgrep 1ddf67633d test_join/test_basic user-input-with-unescaped-extension results.json | 1 | 0 | 0 |
| aquasecurity/trivy b2f6600b80 integration/testdata alpine-39-high-critical and almalinux-8 JSON golden files | 3 | 0 | 0 |
| projectdiscovery/nuclei issues 1915 and 3524, complete HTTP JSON lines | 2 | 0 | 1 |
| zaproxy/zap-extensions d6c1d581a9 basic-traditional-xml.xml | 1 | 0 | 0 |

Additional compatibility corpus from DefectDojo/django-DefectDojo 3.6.200 under unittests/scans. These are upstream parser fixtures with no independent guarantee of how they were produced.

| Files by tool | Accepted | Excluded | Rejected |
| --- | ---: | ---: | ---: |
| Gitleaks gitleaks8_many | 4 | 0 | 0 |
| Semgrep semgrep_version_1_30_0_line_26 and high-medium-low-severities | 8 | 0 | 0 |
| Trivy scheme_2_many_vulns and issue_14136 | 5 | 0 | 1 |
| Nuclei multiple_matches, issue_14071, issue_9201, many_findings_third, multiple_v3 and many_findings_new | 4 | 0 | 36 |
| ZAP zap_2.16.1_with_req_resp and dvwa_baseline_dojo | 23 | 0 | 0 |

Semgrep's LOW records now pass. Trivy issue_14136 contains parent traversal in a target path. Nuclei issue 3524 fails hostname validation. Additional Nuclei fixtures include non-HTTP records and hostnames outside the supported syntax. These limits remain in force. Detection alone does not establish record compatibility. Stage 3B remains pending owner review.

## Stage 3C · Results and local owner decisions

Source 7b5a887 on codex/stage-3c-results. Stage 3B was accepted and merged at 1b2d1c0. Stage 3C awaits owner review.

* Windows Python 3.14, 82 unit tests passed. Initial new tests exposed unclosed test connections and an invalid assertion in the negative case. Both test issues were fixed. Tests cover confirmation, input restrictions, stale decisions, reversal, priorities, repeated observations, incomplete legacy evidence, project separation, pagination and filtering.
* All three Chromium suites passed (160.0.8195.19). An isolated test copy used port 38491 for the application and scripts while 8090 remained in use. browser_3c.py uses synthetic data and a simulated destination. Screenshots 01-success, 02-results, 03-review and 04-mobile were retained locally. One accepted host and five returned findings linked to five rows. A changed finding retained Fixed with a review flag and was reopened explicitly.
* Live integration used a restricted GET-only adapter against real DefectDojo and an isolated temporary SecAudit database with one existing synthetic Semgrep observation. Open → Fixed → Undo → Open. Two events retained in the test database during the check. Each run used nine GETs, zero remote writes. Count, finding ID, active, verified, false positive, risk accepted, severity and mitigation fields matched at all three points. Repeated on the final build. No live workspace mutation or additional privileges.
* A network-disabled Docker check used a read-only source volume and an in-memory filesystem copy for schema initialization. Home and Results rendered across all existing projects and the aggregate. The latest historical Nmap import displayed five local observations. An older mixed-port synthetic report could not establish open ports from its stored proof and was flagged.
* pip check, pip-audit, node --check for all three scripts, Docker build, Compose configuration and diff checks passed. No deployment, 3D work or merge. Back up the local database including finding_events and the original fingerprint key. Restore testing remains in Stage 5.

## Stage 3D · Coverage, History and recovery

Source 93b0ce3 on codex/stage-3d-coverage. Stage 3C was merged at 55db020. Stage 3D awaits owner review.

* 87 unit tests passed. All four JavaScript syntax checks, pip check, pip-audit, Compose validation, Docker build and staged diff checks passed. An initial test exposed a display-only field in the existing coverage API. It is now restricted to HTML rendering. An offline compatibility run caught a missing Subfinder label. The corrected Docker image rendered Home, Results, Coverage and History across all existing projects and each historical import using a private temporary database copy without network access.
* Chromium 160.0.8195.19 passed browser_3a through browser_3d. The isolated browser copy used loopback 38491 to avoid the running app. Synthetic fixtures exercised the five coverage states, exact scope, manual confirmation, offline warning, project chooser, uncertain local service explanation, empty decision selection, limited history, recovery and mobile layout. Initial browser expectations misclassified two unmatched assets with legacy evidence as Not tested. Corrected the assertion to Unknown. Browser adapter simulated the destination. Screenshots retained locally.
* Separate live recovery test used a new synthetic project in a separate Docker volume and a new empty engagement via the restricted account. Preview 1 accepted, 0 excluded, 0 rejected. A test adapter simulated readback failure after a real Semgrep import returned one finding. SecAudit recorded Unconfirmed. Inspection matched one test and offered only Link. Confirming linked the existing test, unblocked the project and left one test and one finding. The only remote writes were creating the engagement and importing once. No existing upload was used for live recovery. Retry and set-aside actions used synthetic automated tests only.
* Windows PowerShell 5.1 tested both scripts. Seven services stopped, Docker Desktop stopped and no running WSL distribution remained. A temporary listener blocked 8080. Start exited 1 with the port message. After releasing the listener, startup exited 0, both local endpoints responded and the existing app container ID matched. Before and after comparisons matched for projects, uploads (including 83), recovery decisions, attestations and owner events. No production app replacement, data removal, merge or 3E work.

## Stage 3E · Windows launcher only

Implementation 0702305 on codex/stage-3e-launcher. Main remained at 04ae6be. Tested on Windows with Python 3.14, Git, Docker Desktop Linux containers and WSL 2.

* Start SecAudit.cmd selected the accepted main build. The app image was built during the initial rehearsal. The launcher reused it, verified the restore, started a new app container on 8090 and retained the prior one. The workspace comparison matched all 16 projects, 95 uploads, decision records and the separately checked upload 83. The first probe during cold startup was too early. Both endpoints passed after service readiness.
* The branch picker selected the unmerged launcher commit after successful GitHub checks. A distinct preview volume, password and isolated address returned HTTP 200 with a preview banner. The mounted resources included no main data or service credentials. Confirmed return to main with the offline launcher. Verified the preview stopped and the main app stayed available.
* Stop SecAudit.cmd stopped the managed app and existing stack, Docker Desktop and WSL. Start SecAudit.cmd restarted them and reused the installed main container. Verified HTTP 200 and unchanged records again. Development checkout stayed on the feature branch throughout.
* 94 unit tests passed, including synthetic corrupt restore, wrong key, pending import, blocked update, commit checks and unchanged version reuse. All four Chromium regression suites passed using isolated synthetic fixtures on loopback port 38491. pip check, pip-audit, all four JavaScript syntax checks, Compose validation, Docker build and diff checks passed. Windows screenshots remain outside Git.
* This tested backup and rehearsal of the app database, not a live destructive migration or full disaster recovery. The preview is disconnected from DefectDojo. No reporting, settings or reset implementation and no merge.

## Stage 3E · Settings and reporting candidate

Main merge 463c8e1 retained both parents. Foundation checks run 51989497384 passed. Windows desktop links now use the separate dispatcher with original links retained. Verified all nine staged launcher files against the Git object. Installed main went from 04ae6be to 463c8e1 after successful backup and restored-copy checks. All nine existing SQLite table digests and the separate upload 83 digest matched. A synthetic dispatcher test selected a changed main entry point, ignored a preview branch and kept the previous selection on invalid Python.

Windows Python 3.14.0 passed 99 unit tests including password revocation on two clients, interactive reset with simulated prompts, hiding, local report revisions and omissions. Dependency consistency, audit, six JavaScript syntax checks, Compose validation and Docker build passed. The candidate initialized a private restored copy of the backup without changing original rows. No live credential reset or branch database rollout.

Chromium 160 ran browser_3a through browser_3e on synthetic databases on an alternate loopback port. Fixed an initialization indentation error and a print stylesheet nonce directive before rerunning. All five suites passed. Export checks used the browser print engine and offline HTML. Full, executive and large PDFs had 4, 3 and 503 pages. First pages were rendered and checked, including zero unresolved imports. The large fixture contained all 3,000 numbered examples plus a separate service finding. No PDF server dependency added. Installed Windows password reset and live connected behavior of the new screens remain untested pending owner review.

### Stage 3E report revision after dae9a56

Synthetic checks on Windows passed all 103 unit tests and five Chromium suites. An earlier assertion rejected any title in an executive report. The revised test checks for the mandatory title on page one and verifies the omitted details stay absent. Decision tests cover all three excluded statuses, open priority ordering and the empty action list. Coverage tests distinguish IP, domain, web and file evidence. The mixed browser fixture now has seven applicable Not tested rows instead of 28. History and the report count limited-detail log entries once.

Chromium A4 full, executive and large PDFs were 3, 2 and 502 pages. The large detail section retained all 3,000 numbered examples exactly once alongside a service observation. Checked page-one headings and finding order through PDF text extraction and rendered the first pages and full report detail page. A layout stress check used an 80-character heading and three long items. Coverage and unresolved counts stayed on page one. These checks used synthetic data and local browser printing only.

### Stage 3E · ZAP applicability correction

Windows ran 105 unit tests and all five Chromium suites using synthetic data. The domain test covers two exact domains before import, exclusions, wildcards, IPv4 and IPv6, legacy evidence and an attributed ZAP report without completion proof. Six synthetic hosts exercise probed HTTP and HTTPS on alternate ports, table-based and lower-confidence guesses, a different service, bare port 443 and a closed web port. Only the two confident open web services add ZAP gaps. The browser checks the two applicable rows in the full report. PDF text extraction confirmed two ZAP gaps there and just the domain gap in the empty project's executive report. The large report retained all 3,000 numbered detail entries. No live import or database change.

## Stage 3F · Integration candidate

Base a3d6f81, Windows Docker Desktop and Python 3.14. No branch deployment to the owner database. The approved main launcher verified the snapshot, backed up SQLite and the matching key, rehearsed a restore, and started the new release. The original nine table digests and upload 83 matched before and after. The two new tables were present. The Windows stop script exited 0, stopped Docker Desktop and WSL and retained volumes. Offline start reused the same main container. All eleven table digests and the separate upload 83 digest matched again. Celery Beat was running with zero restarts when checked. Longer-term stability remains open.

### Live destination and recovery

The accepted main image used a separate settings volume, a new synthetic test project, restricted service account and one fresh real engagement. The API previews produced no remote tests. Owner confirmed the matching previews. All excluded and rejected counts were zero.

| Existing report | Accepted | Remote findings |
| --- | ---: | ---: |
| Nmap XML | 1 | 1 |
| Subfinder text | 1 | Local inventory only |
| Gitleaks JSON | 2 | 2 |
| Semgrep JSON | 1 | 1 |
| Trivy JSON | 1 | 1 |
| Nuclei JSON | 1 | 1 |
| ZAP XML | 1 | 1 |

All seven local exports returned 200. The first helper invocation failed while counting a generator after project creation. It resumed on the same empty engagement without repeating creation. Semgrep deliberately raised a client readback error after a successful real submission. The 502 left one Unconfirmed entry. Reconciliation identified exactly one test with one finding and linked it locally. A repeat returned reused. A revision changed one severity and fix with zero new records, two history entries and no further remote write. Six remote tests and seven findings remained. Simulated loss of the client connection left local coverage and reports intact. The real connection recovered. A subsequent branch-image read-only check of all six remote results, seven local exports, grouped HTML, latest fix and synthetic private markers passed after offline restart. Both live and synthetic data retained.

The unmodified Windows reset script ran interactively against an isolated Docker volume, main image and separate installed-state directory. The new synthetic password verified and both prior signed session epochs were invalidated. The real owner account was untouched. Automated tests exercised denial of old sessions and session expiry.

### User journey and report checks

109 unit tests and the six Chromium 160 suites passed on a separate loopback port. Also passed dependency consistency, dependency audit, six JavaScript syntax checks, Compose configuration and image build. The first-run test used synthetic destination responses and a clean database. It created the project from the keyboard, corrected a full URL, reviewed Nmap, ZAP and Nuclei, confirmed only after checking counts, made a priority decision, reviewed coverage and exercised the print button. The browser print engine produced a four-page PDF. The operating system save dialog was not driven. A timing issue during direct file assignment led to waiting for the visible chooser and disabling it until ready. Browser regression also covers narrow layouts, themes, interrupted imports and local decisions. These are automated checks, not independent usability or accessibility certification.

| 3,004 findings, same database | Pages | Bytes | Browser load | Through PDF | Peak traced Python allocations |
| --- | ---: | ---: | ---: | ---: | ---: |
| Individual | 503 | 786687 | 0.68 s | 1.78 s | 16.87 MiB |
| Grouped | 78 | 250604 | 1.04 s | 1.96 s | 16.38 MiB |

One local run including the test harness. Traced allocations exclude browser, native and Docker memory. The fixture adds 3,000 repeated local observations to four walkthrough findings. PDF text extraction verified every numbered location once in each detail section, three source tools, the two web paths, cover headings and absence of synthetic private markers. Page two rendered for visual inspection. Size savings depend on repetition. Grouping took slightly longer. The synthetic illustrations and first-use help are in guide/FIRST_RUN.md.

Follow-up limitations include obtaining supported report files without specialist help, choosing scope, interpreting incomplete evidence and navigating the browser save dialog. No independent novice session yet. DefectDojo can show original values. Full coordinated disaster recovery remains a Stage 5 task.

### Stage 3F follow-ups

The PDF walkthrough showed one open item outside the three recommendations. The two large PDFs each showed 3,001 open items outside the list, retained all 3,000 numbered detail rows once, and kept the required page-one headings. The 24-item preview test checks 23 unlisted items when grouped and 21 when individual or executive. Tests also cover zero open items.

Fresh local import of an owner-supplied Nmap XML file passed automatic detection, preview, confirmation, local Results and both report layouts with a simulated destination. No original file or identifying values are included here. Synthetic tests cover MSRPC on TCP 135, low-confidence and table guesses, and a repeated label losing confidence. Only a supported service explicitly reported as probed with confidence 10 receives a named title. Legacy imports that did not retain the service cannot reconstruct it from a port number.

## Nuclei compatibility replay after Stage 3F

Baseline 98895aa and candidate processed the same 43 historical records in memory. No reported hosts contacted, no live imports. The scope included reported valid hosts and literal addresses including canonical forms of the two dotted IPv4 values on both runs. Counts are record previews, not unique findings or accuracy. Fixtures from DefectDojo/django-DefectDojo a1d2157e100a88719f1f7f29319449094a9b4928 under unittests/scans/nuclei and complete HTTP JSON records from ProjectDiscovery/nuclei issue bodies. No raw upstream reports in Git.

| Input | Accepted before | Rejected before | Accepted after | Rejected after |
| --- | ---: | ---: | ---: | ---: |
| issue_14071 | 0 | 27 | 0 | 27 |
| issue_9201 | 0 | 1 | 0 | 1 |
| many_findings_new | 1 | 1 | 1 | 1 |
| many_findings_third | 1 | 1 | 2 | 0 |
| multiple_matches | 2 | 0 | 2 | 0 |
| multiple_v3 | 0 | 6 | 0 | 6 |
| Issue 1915 | 2 | 0 | 2 | 0 |
| Issue 3524 | 0 | 1 | 0 | 1 |
| Total | 6 | 37 | 7 | 36 |

Zero excluded both times. One additional HTTP record passes after strict IPv4 validation strips one terminal dot and checks the normalized address against scope. The other dotted address also has invalid URL path UTF-8. Remaining rejects are 25 unsupported hostnames (24 single labels containing underscores and one other single label), 10 unsupported types (4 SSL, 3 DNS, 2 JavaScript, 1 network), and that one invalid encoding. Preserve the restrictions. Synthetic equivalents in test_compatibility.py cover both JSON encodings, excluded and malformed IPs, and marker removal. Chromium checks/browser_3b.py verifies the owner sees distinct rejection reasons.

## Stage 5 rehearsal

See the [clean container, restore, guide and background-service record](guide/REHEARSAL.md). The independent participant and native OS checks were replaced by container testing and self-review at owner request. Release approval is outstanding.
