# Stage 5 rehearsal record

Source changes through f948aa7 on codex/stage-5-release, based on f6a4de4. Previous application image built from main at 98895aa. No release tag. Run date 27 December 2026 on the test host.

## Evidence boundaries

| Check | Result | What was actually exercised |
|---|---|---|
| Fresh container install | Passed | Two empty Linux Compose stacks under existing Docker Desktop, separate Git clone, project names, networks, volumes, ports, restricted accounts and private folders. One started with the old app and a control product. One started with the candidate and first_product.py. |
| Native Windows and Linux provisioning | Not tested | Existing Windows host and Docker Desktop with Compose 5.8.1. A separate clean Python 3.14.11 Linux container installed all 14 pinned Python packages, passed pip check and ran 118 tests. Hosted Ubuntu checks do not establish native install usability. |
| Automated first use | Passed with harness adjustments | Chromium used the app's required loopback Host and Origin routed solely to the isolated port. Real pinned DefectDojo 3.6.200. A separate test project was selected explicitly. The browser harness needed a role-based selector for Decision and an explicit installed Chromium path. |
| Written instructions alone | Defects found | Self-review below. No independent participant. No claim of a clean OS or unaided installation. |
| Recovery and rollback | Passed within tested layout | Cold copy of four volumes and five private files. Restores into new projects for original image, candidate and rollback to original. Separate later restore included a revision. No changes to production data. |
| Audit | Passed for Python requirements | pip-audit 2.10.1 returned no known advisories. Blocking CI retained. [Implementation checks](https://github.com/Het28091/SecAudit/actions/runs/52142545236). Container OS package and full upstream dependency review remain open. |
| Privacy | Passed sampled checks | Reviewed fixed Dojo origin, proxy and redirect restrictions, strict session and upload limits. Checked synthetic markers against local rows, Dojo finding rows, stack logs and rendered report. No marker matches in sampled data. No full network capture or independent privacy review. |

## Installation and first-use dry run

The original written path stopped where the reader needed an existing restricted account or installed launcher. The test harness supplied isolated port mappings, temporary owner input and a bootstrap outside the written path. These were engineering checks. They cannot count as a verbatim installation. New [installation steps](INSTALL.md) and [practice guide](FIRST_RUN.md) address the following points.

| Step | Where prior knowledge or backtracking was needed | Change or remaining gap |
|---|---|---|
| Find the entry point | README began at an older trial and mixed manual deployment, shortcuts and an explicit-ID test. | Link directly to a dedicated Compose installation. No existing shortcut or engagement ID required. |
| Avoid a second installation | No early checks for prior configuration, volumes or occupied ports. | Check project, ports and private directory first. Isolation in this rehearsal required test-only overrides. |
| Connect the services | The reader had to know how to get a product and token and which password opened SecAudit. | Provide a fresh-only helper and distinguish the owner password. First engineering setup needed a correction to the Dojo user relationship. The helper passed with a new product and non-staff user. |
| Wait for readiness | A running worker failed the first ping with exit 69. | Explicit readiness and retry instructions. The next ping succeeded. |
| Start the walkthrough | Shortcut was assumed and the practice scope was in an image. | Direct URL and exact scope in text. Explain the test checkbox and project selector. |
| Choose reports | Three files were assumed but absent. | Bundle synthetic examples and expected preview counts. Explain stale dates and placeholder values. |
| Review one result | The choice of finding, priority, reason and checkbox was left to the reader. | Provide a concrete local decision and the Save decision label. |
| Save PDF | A browser print dialog depends on the local OS. | A4 generated in Chromium. Manual printer selection and the native save dialog remain unverified. |

In the revised exercise a distinct practice name avoided collision with an earlier synthetic project. The visible controls led through Settings, project creation, file selection, preview and confirmation, View results, a priority change, an Unknown coverage row and grouped report generation. The practice file inputs were synthetic. Nmap returned 1 observation, ZAP XML 1 finding and Nuclei JSON 2 findings. Each preview showed zero excluded and zero rejected. The four-page PDF had High priority, What to do first, coverage and unresolved imports on page one. The earlier four-item example showed 3 Unknown and 8 Not tested. A clean container does not make the reviewer independent.

## Recovery observations

The old app stored one project, three imports and one priority event. The old-image restore, upgrade and subsequent rollback each matched a digest of project, upload, event and key rows and all four remote finding-to-test pairs. Login, Results, Coverage, grouped PDF and worker ping passed on each copy. A deliberately mismatched private folder stopped before an archive was created. The automated corruption and existing-destination tests passed.

A second snapshot held two projects, eight uploads and nine remote findings in seven tests. An initial synthetic Semgrep API request used the wrong media type and was refused with 415. Correct JSON produced one new record and then one changed record, both with zero excluded or rejected. After restore, the two separate snapshots retained the original and revised fixes. The baseline report returned ERROR and only the revised fix. The remote IDs and local digest matched. A stop and resume on the source trial also preserved history. Both full source shutdowns returned zero on all eight services including the initializer.

This rehearsal exercised same-host offline volume recovery with unchanged infrastructure and no database version migration. It did not simulate loss of the Docker host, restoring installer binaries from offline media or changing PostgreSQL versions. Private archives contain sensitive material and were confined to the disposable trial. No production backup was taken.

## Background services

Beat and the worker ran for 905 seconds on the original-image restore. Twenty-three status samples from second 243 through second 905 showed both processes and uwsgi running with zero restarts. Beat logged 30 dispatches, the worker logged 30 successes and both logs had zero traceback, segmentation fault, error or critical matches. Final worker ping returned pong and uwsgi was healthy. Both Python images passed pip check with cache permission warnings. This bounded check does not establish overnight stability.

## Release decision

Keep the release untagged pending owner review. The self-review and container runs replace unavailable participants and equipment only for this checkpoint. Longer monitoring, broader image audit and a future human walkthrough remain useful. The guide points at the review branch until an approved release ref exists.
