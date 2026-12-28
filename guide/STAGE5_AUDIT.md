# Stage 5 dependency and stability review

Release held. The reviewed code is d13e232 on codex/stage-5-release. The first table records the baseline before remediation. No merge or tag was made. The findings below are package advisory matches from a local inventory. They do not establish whether affected code runs in SecAudit.

## Dependency evidence

27 December 2026 UTC. The blocking pip-audit 2.10.1 check reported no known advisories for the 14 exact requirements. Both the running SecAudit and DefectDojo Python environments passed pip check. Neither result covers the entire container supply chain.

The review used Trivy 0.77.0 at digest sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 with database version 2 updated at 13:24 UTC. The five Linux x86-64 runtime images and the pinned Python base were exported locally. Package matching ran without networking, with the advisory database already downloaded. No Docker socket, report data or mounted application volumes were supplied to the review container. The review covered detected OS and language packages. It cannot establish completeness for arbitrary embedded libraries, Java archives or custom builds.

| Image | Critical | High | Medium | Low | Unknown | Critical or High with a listed fix |
|---|---:|---:|---:|---:|---:|---:|
| SecAudit | 0 | 54 | 84 | 69 | 29 | 1 |
| Python base for comparison | 0 | 54 | 84 | 69 | 29 | 1 |
| DefectDojo Django | 1 | 79 | 153 | 100 | 30 | 5 |
| DefectDojo nginx | 0 | 1 | 0 | 0 | 0 | 1 |
| PostgreSQL | 1 | 70 | 64 | 20 | 1 | 71 |
| Valkey | 0 | 18 | 22 | 18 | 0 | 18 |

Cells count package and advisory pairs. There were 303 distinct advisory IDs across runtime images. The separate Python base row duplicates the app's matches. The Django image is shared by uwsgi, the initializer, Beat and the worker and is counted once.

## Owner-directed remediation

The table separates baseline pairs with and without an available fix. The final column comes from rechecking the affected images against the same database and includes only Critical and High. All residual matches have no listed fix for the installed distribution. Lower severities were recorded only. The baseline unfixed Medium / Low pairs were 83 / 68 for SecAudit, 151 / 99 for Django and zero for the other three runtime images.

| Runtime image | Critical fix / none | High fix / none | Final Critical / High |
|---|---:|---:|---:|
| SecAudit | 0 / 0 | 1 / 53 | 0 / 53 |
| DefectDojo Django | 0 / 1 | 5 / 74 | 1 / 74 |
| DefectDojo nginx | 0 / 0 | 1 / 0 | 0 / 0 |
| PostgreSQL | 1 / 0 | 70 / 0 | 0 / 0 |
| Valkey | 0 / 0 | 18 / 0 | 0 / 0 |

* All 96 fixable Critical or High pairs cleared. The remaining 127 High pairs represent 25 distinct IDs. Reachability is unproven. The normal installation has loopback services and accepts externally produced reports, so the release decision must account for input handling.
* **Owner-accepted risk for v1.0 only, 27 December 2026**. DefectDojo uses Debian Trixie libxml2 2.12.7+dfsg+really2.9.14-2.1+deb13u3. The [Debian package record](https://security-tracker.debian.org/tracker/CVE-2026-6653) still lists it as vulnerable. Affected XML handling can disrupt service. Use the SecAudit preview and sanitization path and avoid direct imports from untrusted sources. Revisit at the next authorized dependency update. No audit suppression was added.
* [Go published a fix](https://pkg.go.dev/vuln/GO-2026-4337) for CVE-2025-68121. The PostgreSQL entry point now drops privileges with pinned Alpine su-exec instead of the affected gosu binary. The database process was observed running as postgres. The affected Alpine libraries were updated in the database and Valkey images. Valkey required a second build with zlib 1.4-r0 because the repository no longer served the minimum fixed version.
* Removed pip and its bootstrap wheel after validation in the Python runtime images. The reported old setuptools, urllib3 and msgpack copies were vendored by pip. nginx static files use checksum-verified parse5 8.1.1 and its required entities dependency. No changes were made to the running owner's installation.
* The final Valkey image was rechecked after the second build. The other four images had identical filesystem layer lists to their checked builds. A clean stack started with a restricted account. Using the Flask test client inside the app image with a temporary database and real isolated DefectDojo, previews accepted 1 Nmap, 1 ZAP and 2 Nuclei records with zero excluded or rejected. Readbacks returned 1, 1 and 2. All 120 local unit tests passed.
* The GitHub requirements audit stays blocking. Image review is separate. No automated exception or future audit has been scheduled.

## Existing installations

Keep the existing launcher and data in place. The previous launcher blocks this Compose change by design. The updated launcher checks the Compose and service build Git objects and blocks an online update if the existing service containers differ from the local Compose image IDs. A launcher update alone cannot upgrade the service images. Rehearse the [cold restore](RESTORE.md) with the old and candidate builds on separate projects before any live migration. Keep the original images and the offline start option. The earlier rollback rehearsal predated these service changes.
