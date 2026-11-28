import json,sys
from pathlib import Path
sys.path.insert(0,'src')
from kevkg import save
p=Path('results/task1_full/run_metadata.json');m=json.loads(p.read_text(encoding='utf-8'));m['ui_smoke']=json.loads(Path('results/task1_full/ui_smoke.json').read_text());m['report_pdf_renderer']='ReportLab; LaTeX compilation not performed';m['human_source_checks']='10 Pending';save(p,m)
