"""Generate self-contained offline KG explorer HTML (no server/CDN)."""
from __future__ import annotations
import json
from pathlib import Path
import networkx as nx


def render(graph, output, focus='CWE-79', limit=60):
    focus_id = 'cwe:' + focus.upper()
    chosen = set()
    if focus_id in graph:
        vulnerabilities = sorted(graph.predecessors(focus_id))[:limit]
    else:
        vulnerabilities = [n for n, d in graph.nodes(data=True) if d.get('type') == 'Vulnerability']
        vulnerabilities.sort(key=lambda n: (graph.nodes[n].get('date_added') or '', n), reverse=True)
        vulnerabilities = vulnerabilities[:limit]
    for c in vulnerabilities:
        chosen.add(c)
        chosen.update(graph.successors(c))
        for p in graph.predecessors(c):
            chosen.add(p)
            chosen.update(graph.predecessors(p))
    sg = graph.subgraph(chosen).copy()
    if sg.number_of_nodes() == 0:
        raise ValueError('Nothing available to visualize.')
    pos = nx.spring_layout(sg, seed=25, iterations=180, scale=420, k=1.7/(sg.number_of_nodes()**.5))
    nodes = []
    for n, d in sg.nodes(data=True):
        x, y = pos[n]
        nodes.append({'id': n, 'x': round(600+x, 1), 'y': round(400-y, 1),
                      'type': d['type'], 'label': d['name'],
                      'summary': d.get('title') or d.get('name'),
                      'description': d.get('description') or '',
                      'source_url': d.get('evidence_url') or '',
                      'ransomware': d.get('ransomware_status') or ''})
    edges = [{'a': u, 'b': v, 'type': attrs['type']} for u, v, attrs in sg.edges(data=True)]
    js_data = json.dumps({'nodes': nodes, 'edges': edges}, ensure_ascii=False).replace('<', '\\u003c')
    page = r'''<!doctype html><html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CISA KEV Knowledge Graph Explorer</title>
<style>
:root{font:14px/1.5 'Segoe UI',Arial,sans-serif;color:#dceafa;background:#101b2b}
*{box-sizing:border-box}body{margin:0;overflow:hidden}
header{height:70px;padding:12px 20px;background:#15263b;border-bottom:1px solid #30485f;display:flex;align-items:center;gap:24px;justify-content:space-between}
h1{font-size:19px;margin:0;color:white}.muted{font-size:12px;color:#98b1c8}
#search{padding:10px 12px;border:1px solid #3a5974;background:#0d1c2b;color:white;border-radius:8px;min-width:220px}
main{display:grid;grid-template-columns:minmax(0,1fr) 300px;height:calc(100vh - 70px)}
#canvas{width:100%;height:100%;background:#0b1523;cursor:grab;touch-action:none}
#canvas.dragging{cursor:grabbing}aside{border-left:1px solid #30485f;background:#142235;padding:17px;overflow-y:auto}
h2{font-size:15px;margin:0 0 11px}.stat{font-size:12px;color:#aac4de;margin-bottom:10px}
.legend{display:flex;flex-wrap:wrap;gap:7px;margin:12px 0}.chip{display:inline-flex;gap:5px;align-items:center;border:1px solid #38526e;padding:3px 8px;border-radius:30px;font-size:11px}
.dot{width:9px;height:9px;border-radius:50%}.value{overflow-wrap:anywhere;white-space:pre-line;line-height:1.65}
a{color:#96d5ff}.small{color:#9bb2c5;font-size:12px}
.node circle{stroke:#d7e5f3;stroke-width:1.3;cursor:pointer}.node text{fill:#f2f7fb;font:11px 'Segoe UI',Arial,sans-serif;paint-order:stroke;stroke:#0b1523;stroke-width:3px;pointer-events:none}
.edge{stroke:#46617c;stroke-width:1.3;opacity:.58}.dim{opacity:.10!important}.selected circle{stroke:#fff;stroke-width:4}
@media(max-width:750px){main{grid-template-columns:minmax(0,1fr) 210px}aside{padding:9px}#search{min-width:120px;width:150px}h1{font-size:14px}}
</style></head><body>
<header><div><h1>KEV Knowledge Graph Explorer</h1><div class="muted">Offline demo · click nodes · drag to pan · mouse wheel to zoom</div></div>
<input id="search" placeholder="Search CVE, vendor, product..." aria-label="Search nodes"/></header>
<main><svg id="canvas" viewBox="0 0 1200 800" xmlns="http://www.w3.org/2000/svg"><g id="scene"><g id="edges"></g><g id="nodes"></g></g></svg>
<aside><h2>Graph evidence</h2><div class="stat" id="stats"></div><div class="legend" id="legend"></div>
<div id="detail" class="value small">Select a node to view its details and neighboring relationships. Open the CISA source link for verification.</div></aside></main>
<script>
const graph = /*DATA*/;
const types={Vendor:'#42b7e9',Product:'#65c99f',Vulnerability:'#f3b355',Weakness:'#bc94f7'};
const ns='http://www.w3.org/2000/svg';
const byId=new Map(graph.nodes.map(n=>[n.id,n]));
const $=x=>document.getElementById(x);
$('stats').textContent=`${graph.nodes.length} displayed nodes · ${graph.edges.length} displayed relations`;
Object.entries(types).forEach(([t,c])=>{
  const el=document.createElement('span');el.className='chip';const dot=document.createElement('span');dot.className='dot';dot.style.background=c;
  el.append(dot,document.createTextNode(' '+t));$('legend').append(el);
});
function svg(tag,attrs){const e=document.createElementNS(ns,tag);Object.entries(attrs||{}).forEach(([k,v])=>e.setAttribute(k,v));return e;}
const edgeEls=[],nodeEls=[];
graph.edges.forEach(e=>{const a=byId.get(e.a),b=byId.get(e.b);const line=svg('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge'});
  line.append(svg('title',{}));line.lastChild.textContent=e.type;$('edges').append(line);edgeEls.push({element:line,edge:e});});
graph.nodes.forEach(n=>{const g=svg('g',{class:'node',transform:`translate(${n.x} ${n.y})`});g.append(svg('circle',{r:n.type==='Vulnerability'?7:10,fill:types[n.type]||'#eee'}));
  const t=svg('text',{x:13,y:4});t.textContent=n.label.length>24?n.label.slice(0,22)+'…':n.label;g.append(t);
  g.addEventListener('click',evt=>{evt.stopPropagation();selectNode(n.id);});$('nodes').append(g);nodeEls.push({element:g,node:n});});
function selectNode(id){const n=byId.get(id);if(!n)return;
  const neighbors=new Set([id]);graph.edges.forEach(e=>{if(e.a===id)neighbors.add(e.b);if(e.b===id)neighbors.add(e.a);});
  nodeEls.forEach(({element,node})=>{element.classList.toggle('dim',!neighbors.has(node.id));element.classList.toggle('selected',node.id===id);});
  edgeEls.forEach(({element,edge})=>element.classList.toggle('dim',edge.a!==id && edge.b!==id));
  const detail=$('detail');detail.replaceChildren();
  function row(label,value){const p=document.createElement('p');const b=document.createElement('b');b.textContent=label+': ';p.append(b,document.createTextNode(value||'—'));detail.append(p);}
  row('Type',n.type);row('Name',n.label);if(n.summary!==n.label)row('Title',n.summary);
  if(n.ransomware)row('Ransomware status',n.ransomware);
  if(n.description)row('Source description',n.description);
  row('Adjacent entities',String(neighbors.size-1));
  if(n.source_url.startsWith('https://www.cisa.gov/')){const a=document.createElement('a');a.href=n.source_url;a.target='_blank';a.rel='noopener noreferrer';a.textContent='Verify in CISA catalog';detail.append(a);}
}
$('search').addEventListener('input',e=>{const s=e.target.value.toLowerCase().trim();
  if(!s){nodeEls.forEach(x=>x.element.classList.remove('dim','selected'));edgeEls.forEach(x=>x.element.classList.remove('dim'));return;}
  const hits=graph.nodes.filter(n=>n.label.toLowerCase().includes(s)||n.id.toLowerCase().includes(s));
  const ids=new Set(hits.map(n=>n.id));nodeEls.forEach(({element,node})=>element.classList.toggle('dim',!ids.has(node.id)));
  edgeEls.forEach(({element,edge})=>element.classList.toggle('dim',!ids.has(edge.a)&&!ids.has(edge.b)));
  if(hits.length===1)selectNode(hits[0].id);
});
// Use SVG viewBox for zoom and pan, so the HTML works offline without libraries.
const viewport=$('canvas');let vx=0,vy=0,vw=1200,vh=800,drag=null;
function update(){viewport.setAttribute('viewBox',`${vx} ${vy} ${vw} ${vh}`);}
viewport.addEventListener('wheel',e=>{e.preventDefault();const rect=viewport.getBoundingClientRect();const px=(e.clientX-rect.left)/rect.width,py=(e.clientY-rect.top)/rect.height;
  const scale=e.deltaY>0?1.12:0.89;const nw=Math.min(4000,Math.max(160,vw*scale)),nh=Math.min(2800,Math.max(110,vh*scale));
  vx+=px*(vw-nw);vy+=py*(vh-nh);vw=nw;vh=nh;update();},{passive:false});
viewport.addEventListener('pointerdown',e=>{if(e.target.closest('.node'))return;drag={x:e.clientX,y:e.clientY,vx,vy};viewport.classList.add('dragging');viewport.setPointerCapture(e.pointerId);});
viewport.addEventListener('pointermove',e=>{if(!drag)return;const rect=viewport.getBoundingClientRect();vx=drag.vx-(e.clientX-drag.x)*vw/rect.width;vy=drag.vy-(e.clientY-drag.y)*vh/rect.height;update();});
viewport.addEventListener('pointerup',()=>{drag=null;viewport.classList.remove('dragging');});
</script></body></html>'''
    Path(output).write_text(page.replace('/*DATA*/', js_data), encoding='utf8')
    return {'shown_nodes': sg.number_of_nodes(), 'shown_edges': sg.number_of_edges(), 'focus': focus}
