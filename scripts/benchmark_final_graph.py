import sys,time,json
from pathlib import Path
sys.path.insert(0,'src')
from kevkg import build,ROOT,uid
from graph_ui import neighborhood,graph_html
g,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
out=ROOT/'results/task1_full/ui_final';out.mkdir(exist_ok=True)
rows=[]
for cap in (20,50,100):
    ids=neighborhood(g,uid('vendor','Microsoft'),2,cap)
    start=time.perf_counter()
    markup=graph_html(g,ids,'en',f'benchmark-{cap}')
    rows.append(dict(nodes=len(ids),edges=g.subgraph(ids).number_of_edges(),python_seconds=time.perf_counter()-start))
    (out/f'benchmark_{cap}.html').write_text(markup,encoding='utf-8')
(out/'performance.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')
print(rows)
