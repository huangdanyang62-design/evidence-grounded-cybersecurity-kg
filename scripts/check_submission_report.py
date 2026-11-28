import hashlib,json,re
from pathlib import Path
from pypdf import PdfReader
r=Path(__file__).resolve().parents[1];out=r/'results/task1_full'
tex=r/'docs/Task1_Report_Huang_Danyang.tex';pdf=tex.with_suffix('.pdf')
text=' '.join(' '.join(p.extract_text() or '' for p in PdfReader(pdf).pages).split())
source=tex.read_text(encoding='utf-8-sig')
checks=['1781','295','741','202','3019','4260','33753','1738','175','104','101','361','31 passing tests']
for token in checks:
 assert re.search(r'(?<!\d)'+re.escape(token)+r'(?!\d)',source),token
 assert re.search(r'(?<!\d)'+re.escape(token)+r'(?!\d)',text.replace(',','')),token
screens=[]
for name in ('en_dashboard','zh_graph','ru_Q1','cwe502_before','cwe502_dragging','cwe502_settled'):
 p=out/'ui_final'/f'{name}.png';gray=p.with_name(name+'_grayscale.png')
 for f in (p,gray):assert f.read_bytes().startswith(b'\x89PNG')
 screens.append({'source':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'grayscale':gray.name})
assert all(k in text for k in ['17 November 2026','author-reported','CVE-2022-41082','CVE-2026-20320'])
(out/'report_audit.json').write_text(json.dumps({'report_tokens_checked':checks,'pdf_pages':len(PdfReader(pdf).pages),'tex_sha256':hashlib.sha256(tex.read_bytes()).hexdigest(),'pdf_sha256':hashlib.sha256(pdf.read_bytes()).hexdigest(),'screenshot_inputs':screens},indent=2),encoding='utf-8')
print('Report text, source, and screenshot input files verified.')
