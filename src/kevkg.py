"""Evidence-grounded, deterministic CISA KEV graph pipeline."""
import argparse, csv, hashlib, io, json, re, sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / '.deps'))
import networkx as nx

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {('Vendor','Product','LISTS'),('Product','Vulnerability','AFFECTED_BY'),('Vulnerability','Weakness','HAS_CWE')}
def canonical(x): return json.dumps(x, ensure_ascii=False, sort_keys=True, separators=(',',':'))
def digest(x): return hashlib.sha256(x).hexdigest()
def clean(x): return ' '.join(x.split()) if isinstance(x,str) else ''
def uid(kind,*parts): return 'cisa:'+kind+':'+digest(canonical([clean(p).casefold() for p in parts]).encode())[:24]
def save(path,obj): Path(path).write_text(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True),encoding='utf-8')
def table(path,rows):
    keys=list(dict.fromkeys(k for r in rows for k in r)) or ['empty']
    with Path(path).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=keys); w.writeheader()
        w.writerows({k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows)
def load_records(path):
    p=Path(path)
    if p.suffix=='.json':
        obj=json.loads(p.read_bytes()); rows=obj['vulnerabilities']
        if obj.get('count',len(rows))!=len(rows): raise ValueError('Declared count mismatch')
        return rows
    rows=list(csv.DictReader(io.StringIO(p.read_text(encoding='utf-8-sig'))))
    for r in rows: r['cwes']=[x.strip() for x in r.get('cwes','').split(',') if x.strip()]
    return rows

def build(path):
    path=Path(path); rows=load_records(path); sha=digest(path.read_bytes()); manifest={}
    mp=path.parent/'snapshot_manifest.json'
    if mp.exists(): manifest=json.loads(mp.read_text(encoding='utf-8-sig'))
    meta=manifest.get('files',{}).get(path.name,{})
    if meta and meta['sha256']!=sha: raise ValueError('Snapshot SHA-256 mismatch')
    url=meta.get('url',path.resolve().as_uri()); g=nx.DiGraph(); ledger=[]; issues=[]; groups=defaultdict(list)
    for i,r in enumerate(rows): groups[r.get('cveID',f'invalid:{i}')].append((i,r))
    duplicates=accepted=missing=0
    def fact(i,r,s,p,o,fields):
        e={'snapshot_sha256':sha,'source_url':url,'cve':r.get('cveID'),'pointer':f'/vulnerabilities/{i}' if path.suffix=='.json' else f'CSV row {i+2}', 'source_fields':fields,'original_values':{f:r.get(f) for f in fields},'subject':s,'predicate':p,'object':o,'transformation':'whitespace/casefold for scoped identity; original values retained'}
        eid='e:'+digest(canonical(e).encode()); e['evidence_id']=eid; ledger.append(e); return eid
    for cve,entries in sorted(groups.items()):
        if len({canonical(r) for _,r in entries})>1:
            issues.extend({'index':i,'cve':cve,'reason':'conflicting duplicate: all records quarantined'} for i,r in entries); continue
        i,r=entries[0]; duplicates+=len(entries)-1
        issues.extend({'index':j,'cve':cve,'reason':'identical duplicate deduplicated'} for j,_ in entries[1:])
        errors=[]
        if not isinstance(cve,str) or not re.fullmatch(r'CVE-\d{4}-\d{4,}',cve): errors.append('invalid CVE')
        for f in ['vendorProject','product','dateAdded','dueDate']:
            if not clean(r.get(f)): errors.append('missing '+f)
        for f in ['dateAdded','dueDate']:
            try:
                if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',r.get(f,'')): raise ValueError()
                date.fromisoformat(r[f])
            except (ValueError,TypeError): errors.append('invalid '+f)
        if r.get('knownRansomwareCampaignUse') not in ('Known','Unknown',None,''): errors.append('invalid ransomware status')
        cwes=r.get('cwes')
        if cwes is None: cwes=[]
        if not isinstance(cwes,list) or any(not isinstance(c,str) or not re.fullmatch(r'CWE-[1-9]\d*',c) for c in cwes): errors.append('invalid CWE list')
        if errors:
            issues.append({'index':i,'cve':cve,'reason':'; '.join(errors)}); continue
        accepted+=1; missing+=not bool(cwes)
        v=uid('vendor',r['vendorProject']); p=uid('product',v,r['product'])
        entities=[(v,'Vendor',r['vendorProject'],['vendorProject']),(p,'Product',r['product'],['vendorProject','product']),(cve,'Vulnerability',cve,['cveID'])]+[(w,'Weakness',w,['cwes']) for w in sorted(set(cwes))]
        for n,kind,label,fields in entities:
            if n not in g: g.add_node(n,type=kind,name=label,evidence_ids=[])
            g.nodes[n]['evidence_ids'].append(fact(i,r,n,'entity',kind,fields))
        g.nodes[p]['ambiguous_group']=clean(r['product']).casefold() in ('multiple products','multiple')
        g.nodes[cve]['properties']=r.copy(); g.nodes[cve]['record_index']=i
        for f,value in sorted(r.items()): g.nodes[cve]['evidence_ids'].append(fact(i,r,cve,'property:'+f,value,[f]))
        for a,b,rel,fields in [(v,p,'LISTS',['vendorProject','product']),(p,cve,'AFFECTED_BY',['product','cveID'])]+[(cve,w,'HAS_CWE',['cveID','cwes']) for w in sorted(set(cwes))]:
            eid=fact(i,r,a,rel,b,fields)
            if not g.has_edge(a,b): g.add_edge(a,b,type=rel,evidence_ids=[])
            g[a][b]['evidence_ids'].append(eid)
    g.graph.update(ledger=ledger,source_sha256=sha,source_url=url)
    stats={'raw_records':len(rows),'accepted_records':accepted,'duplicate_records':duplicates,'rejected_records':len(rows)-accepted-duplicates,'missing_cwe_records':missing,'missing_fields':{f:sum(r.get(f) in (None,'',[]) for r in rows) for f in sorted(set().union(*(r.keys() for r in rows)))},'entity_counts':dict(Counter(d['type'] for _,d in g.nodes(data=True))),'relationship_counts':dict(Counter(d['type'] for _,_,d in g.edges(data=True))),'ambiguous_products':sum(d.get('ambiguous_group',False) for _,d in g.nodes(data=True)),'weak_components':nx.number_weakly_connected_components(g),'source_sha256':sha,'official_manifest_matched':bool(meta)}
    return g,issues,stats

def check(g):
    errors=[]; ledger={e['evidence_id']:e for e in g.graph['ledger']}
    for e in ledger.values():
        if e.get('snapshot_sha256')!=g.graph['source_sha256'] or not e.get('source_url') or not e.get('pointer'): errors.append('incomplete evidence '+e['evidence_id'])
        c=e.get('cve')
        if c not in g: errors.append('missing source CVE '+str(c)); continue
        original=g.nodes[c]['properties']
        if e['original_values']!={f:original.get(f) for f in e['source_fields']}: errors.append('source value mismatch '+e['evidence_id'])
    for n,d in g.nodes(data=True):
        if d.get('type')=='Vulnerability':
            for field,value in d['properties'].items():
                if not any(ledger.get(e,{}).get('predicate')=='property:'+field and ledger[e]['object']==value for e in d['evidence_ids']): errors.append('missing property evidence '+n+':'+field)
        if not d.get('evidence_ids') or any(e not in ledger for e in d['evidence_ids']): errors.append('node evidence '+n)
    for a,b,d in g.edges(data=True):
        if (g.nodes[a]['type'],g.nodes[b]['type'],d['type']) not in ALLOWED: errors.append('illegal edge '+a)
        if not d.get('evidence_ids') or any(e not in ledger or (ledger[e]['subject'],ledger[e]['predicate'],ledger[e]['object'])!=(a,d['type'],b) for e in d['evidence_ids']): errors.append('edge evidence '+a)
    return {'passed':not errors,'errors':errors,'checked_nodes':len(g),'checked_edges':g.number_of_edges(),'evidence_records':len(ledger)}
def paths(g):
    result=[]
    lookup={e['evidence_id']:e for e in g.graph['ledger']}
    for v,vd in g.nodes(data=True):
        if vd['type']!='Vendor': continue
        for p in g.successors(v):
            for c in g.successors(p):
                props=g.nodes[c]['properties']
                base={'vendor':vd['name'],'vendor_id':v,'product':g.nodes[p]['name'],'cve':c,'dateAdded':props['dateAdded'],'dueDate':props['dueDate'],'status':props.get('knownRansomwareCampaignUse'),'record_index':g.nodes[c]['record_index']}
                for w in list(g.successors(c)) or [None]:
                    ids=[v,p,c]+([w] if w else [])
                    result.append({**base,'cwe':w,'path':ids,'evidence_ids':[e for a,b in zip(ids,ids[1:]) for e in g[a][b]['evidence_ids'] if lookup[e]['cve']==c]})
    return sorted(result,key=lambda r:(r['vendor'],r['product'],r['cve'],r['cwe'] or ''))
def answer_queries(g,vendor='Cisco',vendor2=None):
    rows=paths(g); by=defaultdict(list)
    for r in rows:
        if r['cwe']: by[r['cwe']].append(r)
    q2=[]
    for w,rs in sorted(by.items()):
        selected=[r for r in rs if vendor2 is None or r['vendor'] in (vendor,vendor2)]
        if len({r['vendor_id'] for r in selected})>1: q2.append({'cwe':w,'vendor_count':len({r['vendor_id'] for r in selected}),'paths':selected})
    q3={r['cve']:{**r,'path':r['path'][:3],'evidence_ids':g.nodes[r['cve']]['evidence_ids']+r['evidence_ids']} for r in rows if r['status']=='Known'}
    return {'Q1':[r for r in rows if r['vendor'].casefold()==vendor.casefold()],'Q2':q2,'Q3':[q3[k] for k in sorted(q3)]}
def export(g,issues,stats,out,vendor='Cisco'):
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    q=answer_queries(g,vendor); validation=check(g)
    for name,obj in [('graph',nx.node_link_data(g)),('statistics',stats),('validation',validation),('rejected_records',issues),('queries',q)]: save(out/(name+'.json'),obj)
    table(out/'nodes.csv',[{'id':n,**d} for n,d in g.nodes(data=True)])
    table(out/'edges.csv',[{'source':a,'target':b,**d} for a,b,d in g.edges(data=True)])
    table(out/'evidence_ledger.csv',g.graph['ledger'])
    for k,rs in q.items(): save(out/(k+'.json'),rs); table(out/(k+'.csv'),rs)
    h=nx.DiGraph()
    for n,d in g.nodes(data=True): h.add_node(n,**{k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in d.items()})
    for a,b,d in g.edges(data=True): h.add_edge(a,b,**{k:canonical(v) if isinstance(v,list) else v for k,v in d.items()})
    nx.write_graphml(h,out/'graph.graphml')
    return validation

def main():
    p=argparse.ArgumentParser(); p.add_argument('command',choices=['build','query','validate']); p.add_argument('--input',default='data/raw/known_exploited_vulnerabilities.json'); p.add_argument('--out',default='results/task1_full'); p.add_argument('--vendor',default='Cisco'); a=p.parse_args()
    g,issues,stats=build(a.input)
    result=export(g,issues,stats,a.out,a.vendor) if a.command in ('build','query') else check(g)
    print(json.dumps({'statistics':stats,'validation':result},indent=2)); sys.exit(0 if result['passed'] else 1)
if __name__=='__main__': main()


