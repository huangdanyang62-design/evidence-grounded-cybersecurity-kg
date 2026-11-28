from pathlib import Path
p=Path('src/graph_ui.py');s=p.read_text(encoding='utf-8').replace('import json,hashlib,html','import json,hashlib,html\nimport networkx as nx')
s=s.replace("selected_edges={tuple(x) for x in highlight}; payload={}","selected_edges={tuple(x) for x in highlight}; payload={}\n    positions=nx.spring_layout(sg,seed=17,iterations=35,scale=300) if ids else {}")
s=s.replace("x=(j%10)*180,y=(j//10)*140","x=float(positions[n][0]),y=float(positions[n][1])")
s=s.replace("'physics':{'enabled':len(ids)<=80", "'physics':{'enabled':False")
s=s.replace(".replace('__RUN__','true' if len(ids)<=80 else 'false')",".replace('__RUN__','false')")
p.write_text(s,encoding='utf-8')
