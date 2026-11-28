# Evidence-Grounded Cybersecurity Vulnerability Knowledge Graph
Author: Huang Danyang. Task 1 uses the frozen official CISA KEV snapshot, not the archived examples.

## Quick start (PowerShell, Python 3.14 tested)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-ui.txt
python src/kevkg.py build
python src/kevkg.py query --vendor Cisco
python src/kevkg.py validate
python -m pytest -q --junitxml=results/task1_full/tests.xml
python scripts/audit_run.py
python -m streamlit run src/app.py
```
If Windows `python` points to the Store alias, use the installed interpreter's absolute path to create the venv. Current machine: `C:\Users\asus\AppData\Local\Programs\Python\Python314\python.exe`. Existing project-local dependencies can be used via `$env:PYTHONPATH="$PWD/.deps"`.

## Actual results
1,781 accepted records; 295 Vendors, 741 Products, 1,781 Vulnerabilities, 202 Weaknesses. Relations: 741 LISTS, 1,781 AFFECTED_BY, 1,738 HAS_CWE. Missing CWE: 175. Conflicting/rejected/duplicate records: 0 in this snapshot. Controlled tests exercise those cases. Cisco Q1: 104 rows; Q2: 101 shared categories; Q3: 361 Known CVEs.

## Files and reproduction
`data/raw/snapshot_manifest.json` identifies frozen bytes, retrieval time, source URLs and SHA-256. `src/kevkg.py` implements import, validation, queries and exports. `results/task1_full/` contains graph JSON/GraphML, tables, evidence, queries, statistics and actual logs. `scripts/audit_run.py` independently rebuilds twice and compares content hashes. `data/examples` and old sample outputs are historical examples only.

The JSON and CSV are compared field by field in pytest. Rebuild uses frozen local files without network calls. `scripts/freeze_official.py` downloads the current feed and overwrites raw files; do not run it to reproduce this version. Archive a new snapshot separately for future work. The source URL is a mutable develop URL; local hashes freeze the downloaded content, but no upstream commit was pinned.

UI: five tabs, bounded neighborhoods (100 nodes), search, node properties, query path display, CSV/JSON download, original record and evidence ID lookup. Missing CWE and Unknown status must not be interpreted as absence of exploitation. Shared CWE does not establish identical vulnerabilities or direct product links. No Impact extraction is performed.

## Submission status
Huang Danyang confirmed all ten human source checks on 2026-11-17 in `docs/manual_source_check_Huang_Danyang_CONFIRMED.csv`. The original candidate worksheet is retained for reproducibility. Public repository publication has not been performed. See acceptance matrix for final status. LLM assistance: OpenAI Codex implemented and tested code; no LLM output is a graph fact. Exact model identifier was not exposed in this run.

## Data attribution and publication
CISA KEV: https://github.com/cisagov/kev-data (official repository; CC0 data). Preserve original attribution and manifest. MITRE CWE identifiers are retained as source identifiers; no CWE descriptions have been copied. No credentials are needed. Exclude .deps, .venv, caches and temporary browser files. Review files before publishing; do not publish signed human-review personal details without consent.

## Trilingual interface upgrade
Choose 中文 / English / Русский in the sidebar. All five views use centralized translations in src/i18n.py. Graph controls support drag, zoom, pan, selected-node evidence, pin/unpin, pause/resume and reset. Default 45 nodes; hard cap 150; above 80 nodes starts static. Widget state is session-persistent; graph positions and selection use browser session storage scoped to the session and subgraph. Original evidence is never translated. See docs/UI_GUIDE_RU.md and results/task1_full/ui_upgrade for actual screenshots. Automated suite: 31 passed in tests_upgrade.log. Browser checks are recorded separately; do not infer unrecorded interactions passed.
See docs/GRAPH_CONTROLS.md for the trilingual controls and local spring layout behavior.
Final UI acceptance and live coordinate samples are in results/task1_full/ui_final. The local spring renderer batches redraws and defaults to stable mode above 100 nodes.
Final submission materials are indexed in FINAL_TASK1_ACCEPTANCE.md. See docs/MANUAL_SOURCE_REVIEW_CN.md and docs/GITHUB_SUBMISSION.md for the remaining student steps.
