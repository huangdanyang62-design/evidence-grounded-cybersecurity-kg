# Evidence-Grounded Cybersecurity Vulnerability Knowledge Graph

**Author — Huang Danyang**

A CISA Known Exploited Vulnerabilities (KEV) knowledge graph with field-level provenance, text-supported Impact extraction and Chinese, English and Russian exploration interfaces.

## Submission status

| Stage | Current status |
|---|---|
| Task 1 | Structured graph built and tested. Frozen inputs, exports and Q1-Q3 results are preserved. |
| Task 2 | Text extraction, graph extension and Q4-Q5 implemented. Thirty held-out passages are prepared. Human annotations, teacher approval and final P/R/F1 evaluation are Pending. |
| Verification | Saved local run has 60 passing tests and 28 recorded browser checks. |

Ten Task 1 source reviews were confirmed by the author. The revised Proposal additionally specifies CVE-2022-41082 for human checking. That CVE is machine-checked and demonstrated but absent from the ten signed rows, so its additional human confirmation remains Pending. Individual defense and final Task 2 evaluation are outstanding.

## Frozen inputs and measured results

Catalog version **2026.11.13**, with **1,781** records. Original bytes, source URLs, download time and SHA-256 are retained in [the snapshot manifest](data/raw/snapshot_manifest.json).

| Result | Task 1 | Task 2 |
|---|---:|---:|
| Nodes | 3,019 | 3,028 |
| Directed relationships | 4,260 | 5,550 |
| Impact concepts | 0 | 9 |
| REPORTS_IMPACT edges | 0 | 1,290 |

Task 1 models Vendor → LISTS → Product → AFFECTED_BY → Vulnerability → HAS_CWE → Weakness. Task 2 adds Vulnerability → REPORTS_IMPACT → Impact to the same CVEs.

The baseline produced 1,436 mention candidates. Context eligibility accepted 1,403, rejected 6 and left 27 unresolved. Machine acceptance remains distinct from human review. Lexical rules have limited coverage and syntactic understanding.

## Install

Python 3.14 was used for recorded experiments.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt -r requirements-ui.txt
```

Graph construction and extraction use frozen local data and require no model calls.

## Task 1

```powershell
python src/kevkg.py validate
python src/kevkg.py build --out results/task1_reproduced
python src/kevkg.py query --vendor Cisco --out results/task1_reproduced
python -m streamlit run src/app.py --server.port 8501
```

Open http://localhost:8501. Saved queries have 104 Cisco Q1 paths, 101 Q2 shared-CWE categories and 361 Q3 Known records. Unknown ransomware status remains unconfirmed. Shared CWE establishes a category association.

## Task 2

```powershell
python -m streamlit run task2/app.py --server.port 8772
```

Open http://localhost:8772. The app loads the experiment named in task2/latest_run.txt. It displays original highlighted evidence, method outputs, Q1-Q5, JSON/CSV downloads and bounded interactive graph paths.

The saved run is **20261128T172900Z**. Q4 has 1,293 path rows, including separate authentication conditions where present. Q5 has 83 result rows joining the original Known status and explicit RCE evidence for the same CVE. Q1-Q3 match the Task 1 results exactly.

To create an independent run while retaining archived results:

```powershell
python -m task2.run prepare --new-run
python -m task2.run sample
python -m task2.run baseline
python -m task2.run context
python -m task2.run build
python -m task2.run evaluate
```

Evaluation stays Pending until the actual human reference and teacher approval are supplied. Sampling refuses to overwrite an existing frozen reference. To reopen the archived run, restore task2/latest_run.txt to 20261128T172900Z.

## Verify

```powershell
python -m pytest tests task2/tests -q
python -m task2.audit
```

The recorded local log and JUnit XML are in results/task2/20261128T172900Z/tests/. Browser checks and actual drag coordinates are in browser_checks.json. The 60-test result describes the saved local execution. No GitHub Actions execution is claimed.

Browser scripts require Node.js, Playwright and Chrome. Configure TASK2_PLAYWRIGHT for your installation before running task2/browser_test.cjs. Historical scripts may contain the author's local runtime paths. The Python application does not require Node.js.

## Assessment materials

- [Task 1 acceptance](FINAL_TASK1_ACCEPTANCE.md) and [original Task 1 README](docs/TASK1_README.md).
- [Task 2 acceptance](FINAL_TASK2_ACCEPTANCE.md), [requirements matrix](task2/REQUIREMENT_COMPLIANCE_MATRIX.md) and [methods](task2/docs/PROTOCOL.md).
- [Task 1 graph and query results](results/task1_full/).
- [Task 2 graph, raw predictions and results](results/task2/20261128T172900Z/).
- [Screenshot index](results/task2/20261128T172900Z/screenshot_index.csv) and [report materials](results/task2/20261128T172900Z/report_assets/).
- [Task 1 report](docs/Task1_Report_Huang_Danyang.pdf) with LaTeX source in the same directory.
- [Human annotation instructions](task2/docs/ANNOTATION_GUIDE_CN.md) and [trilingual UI guide](task2/docs/UI_GUIDE_ZH_EN_RU.md).

Tag **task1-v1** preserves the initial structured graph stage. Tag **task2-development-v1** records the implemented text extension with human evaluation Pending. Historical logs retain their original dates and stage states. Root acceptance files and the current reference status describe remaining work.

## Attribution and assistance

CISA data retains its original CC0 dedication. Software is MIT licensed. The Impact vocabulary is project-defined impact-v1. Every added assertion retains an exact supporting passage, character offsets, source record location and snapshot hash.

OpenAI Codex assisted implementation, debugging, tests and documentation. Extraction uses deterministic local rules. Human reference annotations are currently blank. Method versions, rules and raw outputs are retained for offline reproduction.
