"""Bounded graph rendering; no mutation of the source graph."""
import json,hashlib,html
import networkx as nx
from pyvis.network import Network
from i18n import TEXT
COLORS={'Vendor':'#6689ad','Product':'#69a196','Vulnerability':'#bd8c7d','Weakness':'#9c91b5'}
SHAPES={'Vendor':'diamond','Product':'box','Vulnerability':'dot','Weakness':'hexagon'}
def neighborhood(g,center,hops=1,limit=45):
    limit=max(1,min(int(limit),150)); hops=max(1,min(int(hops),2))
    if center not in g:return []
    ids={center}; frontier={center}
    for _ in range(hops):
        candidates={x for n in frontier for x in list(g.predecessors(n))+list(g.successors(n))}-ids
        frontier=set(sorted(candidates)[:max(0,limit-len(ids))]);ids|=frontier
    return sorted(ids)
def graph_html(g,ids,lang,namespace,highlight=(),focus=None):
    ids=list(dict.fromkeys(n for n in ids if n in g))[:150]; sg=g.subgraph(ids); t=TEXT[lang]
    net=Network(height='520px',width='100%',directed=True,cdn_resources='in_line',bgcolor='#f8fafc',font_color='#24364b')
    selected_edges={tuple(x) for x in highlight}; payload={}
    positions=nx.spring_layout(sg.to_undirected(),seed=17,iterations=65,scale=max(300,68*len(ids)**0.5)) if ids else {}
    ledger={e['evidence_id']:e for e in g.graph['ledger']}
    for j,(n,d) in enumerate(sg.nodes(data=True)):
        net.add_node(n,label=d['name'],shape=SHAPES[d['type']],color=COLORS[d['type']],size=22 if d['type']=='Vulnerability' else 26,title=html.escape(t[d['type']]+': '+d['name']),x=float(positions[n][0]),y=float(positions[n][1]))
        evidence=[ledger[e] for e in d['evidence_ids'][:12]]
        payload[n]={'name':d['name'],'type':t[d['type']],'properties':d.get('properties',{'id':n,'original_label':d['name'],'ambiguous_group':d.get('ambiguous_group')}),'neighbors':[g.nodes[x]['name'] for x in sorted(set(g.predecessors(n))|set(g.successors(n)))],'evidence':evidence,'source_url':g.graph['source_url'],'snapshot_sha256':g.graph['source_sha256']}
    for a,b,d in sg.edges(data=True):
        lit=(a,b) in selected_edges
        net.add_edge(a,b,id=a+'|'+b,label=t[d['type']] if lit or len(ids)<=12 else '',title=t[d['type']]+' · '+d['type'],arrows='to',color='#305d8a' if lit else '#a6b5c5',width=4 if lit else 1.3)
    net.set_options(json.dumps({'interaction':{'hover':True,'tooltipDelay':120,'navigationButtons':False,'keyboard':True},'physics':{'enabled':False,'solver':'barnesHut','barnesHut':{'gravitationalConstant':-5000,'centralGravity':0.15,'springLength':180,'springConstant':0.025,'damping':0.4,'avoidOverlap':0.8},'stabilization':{'iterations':160,'fit':False}},'nodes':{'font':{'size':13,'face':'Segoe UI, Microsoft YaHei, Arial, sans-serif'},'borderWidth':1.5},'edges':{'smooth':False,'font':{'size':10,'align':'top'},'arrows':{'to':{'scaleFactor':0.55}}},'layout':{'randomSeed':17}}))
    page=net.generate_html(); key=namespace+':'+hashlib.sha256(json.dumps(sorted(ids)).encode()).hexdigest()[:16]
    labels={k:t[k] for k in ['reset','restore','physics_on','physics_off','pause','resume','pin','unpin','stable','moving','select_node','selected','neighbors','facts','source_note','original','source_url','source_sha256']}
    script=r'''
<style>body{margin:0;font:14px/1.5 'Segoe UI','Microsoft YaHei','Noto Sans',sans-serif;color:#24364b;background:#f8fafc}.card{border:0!important}#controls{display:flex;flex-wrap:wrap;gap:8px;padding:12px}button{font:inherit;padding:7px 13px;border:1px solid #cbd5e1;border-radius:8px;background:white;color:#244b70;cursor:pointer}button:hover{background:#e8eff6}#detail{padding:16px;border-top:1px solid #dbe3eb;max-height:270px;overflow:auto;word-break:break-word}pre{white-space:pre-wrap;font:12px/1.5 monospace}#status{padding:6px;color:#60758b}#mynetwork{border:0!important}</style>
<script>
const target=__FOCUS__;
const texts=__LABELS__, facts=__FACTS__, storageKey=__KEY__;
const toolbar=document.createElement('div');toolbar.id='controls';
for(const name of ['reset','restore','physics','pause','pin','unpin']){let b=document.createElement('button');b.id=name;b.textContent=texts[name]||texts.physics_off;toolbar.appendChild(b)}
const status=document.createElement('span');status.id='status';toolbar.appendChild(status);
const canvas=document.getElementById('mynetwork');canvas.before(toolbar);
const detail=document.createElement('div');detail.id='detail';detail.textContent=texts.select_node;canvas.after(detail);
let selected=null,running=__RUN__,saved=null,timer;
try{saved=JSON.parse(sessionStorage.getItem(storageKey))}catch(e){}
let ready=false; const hadSaved=!!saved;
function persist(){if(!ready)return;sessionStorage.setItem(storageKey,JSON.stringify({positions:network.getPositions(),fixed:Object.fromEntries(nodes.get().map(n=>[n.id,n.fixed||false])),selected,elastic,paused,scale:network.getScale(),view:network.getViewPosition(),running}));}
// Local damped springs act only on the dragged node's two-hop neighborhood.
const initial=Object.fromEntries(nodes.get().map(n=>[n.id,{x:n.x,y:n.y}]));
let elastic=saved?.elastic ?? nodes.length<=100, paused=saved?.paused ?? false;
let gesture=null, frame=0;
function fixed(id){const f=nodes.get(id).fixed;return f===true||Boolean(f?.x||f?.y);}
function controls(){
  document.getElementById('physics').textContent=elastic?texts.physics_off:texts.physics_on;
  document.getElementById('pause').textContent=paused?texts.resume:texts.pause;
  status.textContent=running?texts.moving:texts.stable;
}
function advance(){
  frame=0;
  if(!gesture||paused||!elastic){running=false;controls();return;}
  const {id, origin, followers}=gesture;
  const point=network.getPositions([id])[id];
  let motion=0;
  for(const [other,p] of followers){
    if(fixed(other))continue;
    const restX=p.x0+(point.x-origin.x)*p.weight;
    const restY=p.y0+(point.y-origin.y)*p.weight;
    // Keep a minimum separation from the dragged node and other moving nodes.
    let repelX=0,repelY=0;
    for(const q of [{x:point.x,y:point.y},...followers.values()]){
      if(q===p)continue;
      const dx=p.x-q.x,dy=p.y-q.y,d=Math.hypot(dx,dy);
      if(d>0.01&&d<65){repelX+=dx/d*(65-d)*0.045;repelY+=dy/d*(65-d)*0.045;}
    }
    p.vx=Math.max(-22,Math.min(22,(p.vx+(restX-p.x)*0.16+repelX)*0.76));
    p.vy=Math.max(-22,Math.min(22,(p.vy+(restY-p.y)*0.16+repelY)*0.76));
    p.x+=p.vx;p.y+=p.vy;
    const visual=network.body.nodes[other]; visual.x=p.x; visual.y=p.y;
    motion=Math.max(motion,Math.abs(p.vx)+Math.abs(p.vy));
  }
  network.redraw();
  if(gesture.dragging||motion>0.035&&performance.now()<gesture.until){
    frame=requestAnimationFrame(advance);
  }else{gesture=null;running=false;controls();persist();}
}
function resume(){
  paused=false;
  if(gesture&&elastic&&!frame){gesture.until=performance.now()+2500;running=true;frame=requestAnimationFrame(advance);}
  controls();persist();
}
function show(id){selected=id;const f=facts[id];if(!f)return;detail.replaceChildren();const h=document.createElement('h3');h.textContent=texts.selected+': '+f.name+' · '+f.type;detail.appendChild(h);
const note=document.createElement('p');note.textContent=texts.source_note;detail.appendChild(note);
for(const [label,value] of [[texts.neighbors,f.neighbors],[texts.original,f.properties],[texts.facts,f.evidence]]){const section=document.createElement('details');section.open=label===texts.neighbors;const summary=document.createElement('summary');summary.textContent=label;section.appendChild(summary);const pre=document.createElement('pre');pre.textContent=JSON.stringify(value,null,2);section.appendChild(pre);detail.appendChild(section)}
const a=document.createElement('a');a.href=f.source_url;a.target='_blank';a.rel='noopener';a.textContent=texts.source_url;detail.appendChild(a);const hash=document.createElement('p');hash.textContent=texts.source_sha256+': '+f.snapshot_sha256;detail.appendChild(hash);network.selectNodes([id]);}
if(saved){nodes.update(Object.entries(saved.positions||{}).filter(([id])=>facts[id]).map(([id,p])=>({id,...p,fixed:saved.fixed[id]||false})));Object.entries(saved.positions||{}).forEach(([id,p])=>{if(facts[id])network.moveNode(id,p.x,p.y)});if(saved.selected&&facts[saved.selected])show(saved.selected);}
controls();
network.on('click',p=>{if(p.nodes.length){show(p.nodes[0]);persist()}});
network.on('dragStart',p=>{
  if(!p.nodes.length||!elastic||paused)return;
  const id=p.nodes[0], positions=network.getPositions(), weights=new Map();
  for(const neighbor of network.getConnectedNodes(id)){
    weights.set(neighbor,0.70);
    for(const second of network.getConnectedNodes(neighbor))
      if(second!==id&&!weights.has(second))weights.set(second,0.27);
  }
  const followers=new Map([...weights].filter(([n])=>!fixed(n)) .sort((a,b)=>b[1]-a[1]).slice(0,100).map(([n,weight])=>{
    const {x,y}=positions[n];return [n,{x,y,x0:x,y0:y,vx:0,vy:0,weight}];
  }));
  gesture={id,origin:positions[id],followers,dragging:true,until:Infinity};
  network.selectNodes([id]);
  resume();
});
network.on('dragEnd',()=>{if(gesture){gesture.dragging=false;gesture.until=performance.now()+2500;}persist();});
network.on('zoom',persist);
const originalEdges=edges.get().map(e=>({...e}));
if(!selected&&target&&facts[target])show(target);
network.on('hoverNode',p=>{const adjacent=new Set(network.getConnectedEdges(p.node));edges.update(originalEdges.map(e=>({id:e.id,width:adjacent.has(e.id)?3:e.width,color:adjacent.has(e.id)?'#315f88':'#dfe6ed'})))});
network.on('blurNode',()=>edges.update(originalEdges));
document.getElementById('reset').onclick=()=>{network.fit({animation:false});persist()};
document.getElementById('restore').onclick=()=>{
  gesture=null;running=false;controls();
  for(const [id,p] of Object.entries(initial))if(!fixed(id))network.moveNode(id,p.x,p.y);
  network.fit({animation:false});persist();
};
document.getElementById('physics').onclick=()=>{elastic=!elastic;if(!elastic){gesture=null;running=false;}controls();persist();};
document.getElementById('pause').onclick=()=>{if(!paused){paused=true;running=false;controls();persist();}else resume();};
document.getElementById('pin').onclick=()=>{if(selected){nodes.update({id:selected,fixed:{x:true,y:true}});persist()}};
document.getElementById('unpin').onclick=()=>{if(selected){nodes.update({id:selected,fixed:false});persist()}};
// The bounded timer freezes simulation, including cases that never emit stabilized.
let previousWidth=0;setInterval(()=>{const width=canvas.clientWidth;if(width>0&&width!==previousWidth){previousWidth=width;network.redraw();if(saved){network.moveTo({position:saved.view,scale:saved.scale,animation:false});saved=null;ready=true;const bounds=network.getPositions();const visible=Object.values(bounds).some(p=>{const d=network.canvasToDOM(p);return d.x>=0&&d.x<=width&&d.y>=0&&d.y<=canvas.clientHeight});if(!visible)network.fit({animation:false})}else if(!ready){network.fit({animation:false});ready=true;}}},300);
// Persist only on explicit interactions, before iframe teardown changes dimensions.
</script>
'''
    def safe(x):return json.dumps(x,ensure_ascii=False).replace('<','\\u003c')
    script=script.replace('__LABELS__',safe(labels)).replace('__FACTS__',safe(payload)).replace('__KEY__',safe(key)).replace('__RUN__','false').replace('__FOCUS__',safe(focus))
    return page.replace('</body>',script+'</body>')

