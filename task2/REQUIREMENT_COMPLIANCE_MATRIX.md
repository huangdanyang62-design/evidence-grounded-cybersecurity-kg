# Task 2 requirement compliance matrix

Teacher_Task.pdf Task 2 items 1–6, Evaluation and shared submission requirements.

| Requirement | Status | Implementation | Evidence |
|---|---|---|---|
| Frozen source and original Task 1 files | Pass | task2/run.py; audit.py; existing src/kevkg.py | metadata/input_check.json; metadata/task1_preservation_verified.json |
| Impact protocol and normalization | Pass | task2/ontology.json; extraction.py; docs/PROTOCOL.md | task2/docs/PROTOCOL.md; task2/ontology.json; extraction/matching_examples.json |
| Thirty isolated source passages | Pass | task2/sampling.py | evaluation/reference_template.json; evaluation/split_manifest.json |
| Teacher approval | Pending | Author and teacher — task2/docs/ANNOTATION_GUIDE_CN.md | evaluation/approval.json |
| Human reference annotations | Pending | Author — task2/docs/ANNOTATION_GUIDE_CN.md | evaluation/reference_completed.json required |
| Baseline and context extraction | Pass | task2/extraction.py | extraction/baseline.json; extraction/context.json |
| Connected graph, evidence, repeat import and reload | Pass | task2/pipeline.py | graph/validation.json; graph/reimport_check.json |
| Q1-Q5, structured regression and saved results | Pass | task2/pipeline.py; audit.py | queries/Q1.json through Q5.json; queries/comparison.json |
| Final entity/relation metrics and reference-based error analysis | Pending | task2/evaluate.py | evaluation/evaluation_status.json |
| Automated regression | Pass | task2/tests/; task2/check.py; existing tests/ | tests/pytest.xml; 60 tests, 0 failures |
| Trilingual real browser checks | Pass | task2/app.py; i18n.py; render.py; browser_test.cjs | tests/browser_checks.json; 28 recorded checks |
| Experiment screenshots and report assets | Pass | task2/capture.cjs; package.py | screenshot_index.csv; report_assets/ |
| Public GitHub submission and individual defense | Pending | Author publication and defense | Author approval, publication and defense required |
