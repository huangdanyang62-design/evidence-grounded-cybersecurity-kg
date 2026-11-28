import hashlib,json,re,zipfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];out=R/'results/task1_full'
files=set()
def add(*patterns):
 for pattern in patterns:
  files.update(p for p in R.glob(pattern) if p.is_file())
add('README*.md','LICENSE','.gitignore','.streamlit/config.toml','requirements*.txt','run_task1.ps1','FINAL_TASK1_ACCEPTANCE.md','codex/TASK1_ACCEPTANCE_MATRIX.md','src/*.py','tests/*.py','scripts/*.py','scripts/test_cwe502.cjs','scripts/test_ui_final.cjs','data/raw/*.json','data/raw/*.csv','data/evidence/evidence_ledger.csv')
add(*('docs/'+n for n in ('schema.md','MANUAL_SOURCE_REVIEW_CN.md','manual_source_check.csv','manual_source_check_Huang_Danyang_CONFIRMED.csv','OFFICIAL_SOURCES.md','LLM_USE.md','GITHUB_SUBMISSION.md','REPORT_BUILD.md','GRAPH_CONTROLS.md','Defense_QA_CN_EN.md','UI_GUIDE_RU.md','PHASE3_UI_ACCEPTANCE.md','report_content.json','Task1_Report_Huang_Danyang.tex','Task1_Report_Huang_Danyang.pdf')))
add(*('results/task1_full/'+n for n in ('graph.json','graph.graphml','nodes.csv','edges.csv','evidence_ledger.csv','snapshot_manifest.json','statistics.json','validation.json','rejected_records.json','reimport_check.json','manual_machine_audit.json','build.log','final_submission_tests.log','final_submission_tests.xml','latex_attempt.txt','latex_final.log','queries.json','Q[123].json','Q[123].csv','report_audit.json','ui_final/*.png','ui_final/*.json')))
secret=re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b|\bAKIA[A-Z0-9]{16}\b')
manifest=[]
for p in sorted(files):
 if p.suffix.lower() in {'.json','.csv','.py','.md','.txt','.log','.xml','.tex','.toml','.ps1'}:
  assert not secret.search(p.read_bytes()),f'Credential-shaped text in {p.relative_to(R)}'
 assert p.stat().st_size<100*1024*1024,p
 manifest.append({'path':p.relative_to(R).as_posix(),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
package=out/'Task1_GitHub_Ready.zip'
with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED) as z:
 for p in sorted(files):z.write(p,p.relative_to(R))
 z.writestr('SUBMISSION_MANIFEST.json',json.dumps(manifest,indent=2))
with zipfile.ZipFile(package) as z:assert not z.testzip()
print(f'{len(files)} files, {package.stat().st_size:,} bytes. Credential-shaped text scan passed; CRC checked.')

