import sys,time,json
sys.path.insert(0,'src')
from kevkg import *
from graph_ui import *
g,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json');ids=neighborhood(g,uid('vendor','Microsoft'),2,150);start=time.perf_counter();markup=graph_html(g,ids,'en','performance');elapsed=time.perf_counter()-start
(ROOT/'results/task1_full/ui_upgrade/large_graph.html').write_text(markup,encoding='utf-8');save(ROOT/'results/task1_full/ui_upgrade/performance.json',{'nodes':len(ids),'edges':g.subgraph(ids).number_of_edges(),'render_seconds':elapsed,'initial_physics':False,'hard_cap':150})

