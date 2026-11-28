# Requirement compliance matrix

Scope: Teacher_Task.pdf, pp. 2–3, Task 1 items 1–5 and shared submission/defense instructions. Pass means checked automatically or supported by reviewed artifacts. Pending requires a reviewer, publication, defense, or completion of a declared check. Failed means a completed check found a mismatch.

| Professor requirement | Status | Source / instructions | Result and verification |
|---|---|---|---|
| 1. Typed schema, direction, properties, stable IDs, node versus property rationale | Pass | docs/schema.md, src/kevkg.py | results/task1_full/graph.json and validation.json; ID and schema tests |
| 2. Rebuild from structured or semistructured source | Pass | README.md, requirements.txt, scripts/freeze_official.py, src/kevkg.py | data/raw/snapshot_manifest.json and three frozen originals; build.log and final_submission_audit.py |
| 2. Missing values, duplicate conflicts and incompatible records | Pass | src/kevkg.py, tests/test_kevkg.py | statistics.json, rejected_records.json, final_submission_tests.xml |
| 2. Repeated import safety | Pass | scripts/audit_run.py, tests/test_kevkg.py | reimport_check.json contains matching independent graph hashes |
| 3. Source of each fact | Pass | src/kevkg.py, src/app.py | data/evidence/evidence_ledger.csv, validation.json and manual_machine_audit.json |
| 3. Unique IDs, required properties, legal relationship endpoints and statistics | Pass | src/kevkg.py, tests/test_kevkg.py | validation.json, statistics.json, final_submission_tests.xml |
| 3. Human spot-check against original sources | Pass | docs/MANUAL_SOURCE_REVIEW_CN.md | Ten machine matches in manual_machine_audit.json; Huang Danyang reported 10/10 Pass on 2026-11-17 in docs/manual_source_check_Huang_Danyang_CONFIRMED.csv |
| 4. Three planned runnable questions, including multi-hop traversal | Pass | README.md, docs/schema.md, src/kevkg.py | Q1/Q2/Q3 JSON and CSV, coverage tests, report limitations |
| 5. Preserve a reusable Task 1 graph and submission materials | Pass | README.md, docs/GITHUB_SUBMISSION.md | graph.json, graph.graphml, nodes.csv, edges.csv, manifest, query outputs and report |
| 5. Public GitHub submission | Pending | docs/GITHUB_SUBMISSION.md | Publication requires author approval and submission |
| 5. Individual defense | Pending | docs/Defense_QA_CN_EN.md | Student demonstrates source tracing, entity identity, queries and error handling |
| Shared LLM disclosure and reproducibility | Pass | docs/LLM_USE.md, README.md, frozen raw data | Graph rebuild executes without model calls; tool/model identifiers are listed when available |
