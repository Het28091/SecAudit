# Stage 2 import acceptance scorecard

Owner accepted Phases A through D. Phase E awaits review. Scope follows the original import brief and subsequent owner changes, including ZAP XML only and keyed identifiers. Results reference [VERIFICATION.md](VERIFICATION.md) by phase. Historical exercises are identified separately from current checks.

| Criterion | Result | Evidence |
|---|---|---|
| Valid imports across seven tools | PASS | E live matrix, all seven HTTP 201. Six Dojo tests plus local inventory. B also exercised Subfinder and Nuclei JSONL. |
| Broken, ambiguous and unsupported reports | PASS | test_app bad XML, unsupported input and ZAP JSON rejection, test_reports ambiguous input, test_preview mixed records. ZAP JSON remains deliberately unsupported with XML export guidance. |
| Malicious samples handled safely | PASS | test_app rejects external declarations and entities, checks script stripping, size limits and redirect refusal. test_local_fields and test_reports exercise fake credentials. Limited to exercised fixtures. |
| Partial imports and record reasons | PASS | C live mixed 1/1/1, one remote finding. test_preview mixed inventory, web and source records. |
| Scope enforcement and project attribution | PASS | test_app exact names, single-label wildcard, lookalikes, IP exclusions and engagement mismatch. C live excluded record absent. E synthetic source reports assigned to a separate project. |
| Redaction and keyed identity | PASS | B live redaction and repeated Gitleaks imports, E two separate synthetic findings at one location. test_recovery and test_app cover retained fields and repeat handling. |
| Tool metadata and import help | PASS | README Phase E gives existing-file examples. Local upload ledger records upload time, keyed digest and minimized metadata. test_evidence tests numeric versions and scan metadata. Unsupported or ambiguous metadata remains unknown. |
| Automatic closure disabled and no silent reopening | PASS | A S2-04 partial reimport, C live revisions and E comparison of existing active states. |
| Restricted account and local network boundaries | PASS | A S2-03/05 and B historical token rejection. E restricted readback, only loopback app and proxy published. |
| Startup and shutdown monitoring | PASS | A warm starts, E Beat zero restarts and exit 0. Original crash cause unresolved. |
| Preview, confirmation, interruption and recovery | PASS | C stopped web process, cleanup retest and confirmed live retry without duplicate IDs. E zero Dojo tests before confirmations. Upload 83 retained unresolved by request. |
| Revisions, list, priority and JSON | PASS | C live change/revert, test_recovery current views, E seven JSON readbacks. DefectDojo can retain outdated fields. |
| Large import | PASS | B revision benchmark on e40192c, 3,000 records in 15.36 seconds, 1,461.71 MiB sampled peak. C live retry. No fresh performance benchmark in E. |
| Per-asset, per-tool evidence and scope | PASS | test_evidence, E live matrix and JSON. Relative source targets are grouped within the assigned project. Inventory and findings without completion evidence stay Unknown. |
| Scan freshness and manual attribution | PASS | test_evidence checks 30 days inclusive, one second beyond, newly uploaded stale data, missing times and labelled manual confirmation. |
| Backup and live coverage migration | PASS | E offline volume archive checks and exact pre/post comparisons. Legacy observations remain Unknown. |
| Full backup restore | NOT TESTED | Deferred to Stage 5 by owner. Backup verification alone does not prove restoration. |
| Fresh-volume cold start and native Linux deployment | NOT TESTED | Existing Windows Docker Desktop volumes used. Stage 5 release exercises outstanding. |

## Limits and open risks

The app manages existing files. It does not validate scanner truth or guarantee that all sensitive text is recognized. Nmap exports retained scope and allowlisted service labels only. No raw service banners, scripts or arbitrary product names are retained. Original report timestamps, when present, may be inaccurate. Earlier unsupported snapshots cannot be reconstructed.

Backup files and keys are sensitive. The local backup is account-restricted on the same computer. It is not an independent disaster recovery copy. Include the local database in future backups. DefectDojo remains authoritative for status, while current severity and remediation may exist only locally. The earlier endpoint-detail 404 remains unresolved. Recovery assumes remote processing has ended, and partial remote imports can require manual review. No Stage 3 work or merge is authorized.
