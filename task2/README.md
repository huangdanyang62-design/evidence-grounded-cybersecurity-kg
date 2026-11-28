# Task 2 — Text-supported Impact extension

Author Huang Danyang.

Run from the Task1 project root with the existing environment.

    python -m task2.run prepare
    python -m task2.run sample
    python -m task2.run baseline
    python -m task2.run context
    python -m task2.run build
    python -m task2.run evaluate
    python -m pytest tests task2/tests -q
    python -m streamlit run task2/app.py --server.port 8772

The current experiment directory is selected by task2/latest_run.txt. Sampling deliberately refuses to overwrite a frozen sample. Reuse the sample on repeat extraction runs. For an independent experiment create a new results directory and pointer, preserving the original one.

To create that directory and pointer automatically, start with python -m task2.run prepare --new-run, then run sample, baseline, context, build and evaluate in that order. Each stage logs command and source hashes. Preserve completed human annotations in their original run.

On the current Windows machine use C:/Users/asus/AppData/Local/Programs/Python/Python314/python.exe if python resolves to the Store alias. Set $env:PYTHONPATH="$PWD/.deps" to reuse installed project dependencies. Otherwise install requirements.txt and requirements-ui.txt in a virtual environment.

The baseline matches the controlled dictionary. The context variant changes eligibility using negation, explicit uncertainty, authentication ambiguity and other-CVE/chain context. Both preserve original text and record exact offsets and qualifiers. Possible capability statements such as "could allow" remain eligible with their modality. Pattern coverage and syntactic interpretation are limited.

The expanded graph contains the Task 1 subgraph and text-supported machine assertions. Impact IDs use impact:<TYPE>. Each extraction mention has a separate evidence entry, and repeated support can share one CVE-to-Impact edge. Q4 can have multiple rows per edge for distinct authentication conditions. Q5 joins Known and RCE on the same exact CVE. Original Q1-Q3 execute on the typed structured projection and must equal saved Task 1 results.

Final quality metrics require a completed human reference and real teacher approval. See docs/ANNOTATION_GUIDE_CN.md. Candidate counts and extraction acceptance are not accuracy estimates. Historical Task 1 manual reviews are separate.

The read-only app reuses the Task 1 interactive graph renderer and translation vocabulary. Its own entry point provides experiment stages, method outputs, Q1-Q5, original highlighted passages and matching examples. Select 中文, English or Русский. Search the CVE selector and choose an Impact filter. Full JSON/CSV exports preserve original evidence.

Browser capture scripts require Node.js, Playwright and local Chrome. Set TASK2_PLAYWRIGHT to the installed Playwright package path. task2/capture.cjs captures an executed stage. task2/browser_test.cjs checks the three-language UI, downloads and actual graph interactions. The screenshots index records times, conditions, captions and source files.

LLM use — OpenAI Codex assisted implementation and documentation. Extraction uses deterministic local rules with no model calls. Method versions, rules and raw outputs are retained. No assistant-generated labels are used as human reference answers. Manual corrections, if later performed, must be recorded separately.

Public repository release and individual defense remain author actions. The public repository has not been published by this workflow.
