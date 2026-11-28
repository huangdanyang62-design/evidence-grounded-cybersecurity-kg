import csv,json,hashlib,math
from pathlib import Path
R=Path(__file__).resolve().parents[1]
out=R/'results/task1_full'
def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def write(p,d):p.write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding='utf-8')
raw=R/'data/raw'; manifest=read(raw/'snapshot_manifest.json')
for name,m in manifest['files'].items():assert hashlib.sha256((raw/name).read_bytes()).hexdigest()==m['sha256'],name
source=raw/'known_exploited_vulnerabilities.json'; rows=read(source)['vulnerabilities']
g=read(out/'graph.json'); nodes={n['id']:n for n in g['nodes']}; links=g.get('edges',g.get('links'))
ledger={e['evidence_id']:e for e in g['graph']['ledger']}
checks=[]
for c in csv.DictReader((R/'docs/manual_source_check.csv').open(encoding='utf-8-sig')):
 i=int(c['pointer'].rsplit('/',1)[1]); r=rows[i]; expected=json.loads(c['expected_value']); actual={k:r.get(k) for k in expected}
 evidence=[ledger[e] for e in nodes[c['cve']]['evidence_ids']]
 assert r['cveID']==c['cve'] and expected==actual and r==nodes[c['cve']]['properties']
 assert c['snapshot_sha256']==manifest['files'][source.name]['sha256'] and c['source_url']==manifest['files'][source.name]['url']
 assert all(any(e['predicate']=='property:'+k and e['pointer']==c['pointer'] and e['original_values'][k]==v for e in evidence) for k,v in actual.items())
 checks.append(dict(cve=c['cve'],pointer=c['pointer'],expected=expected,observed=actual,source_url=c['source_url'],snapshot_sha256=c['snapshot_sha256'],machine='Pass',human=c['status']))
assert len(checks)==10 and all(c['human']=='Pending' for c in checks)
write(out/'manual_machine_audit.json',checks)
q=read(out/'queries.json')
for k,v in q.items():
 assert read(out/(k+'.json'))==v
 with (out/(k+'.csv')).open(encoding='utf-8-sig',newline='') as f:
  csv_rows=list(csv.DictReader(f))
 assert len(csv_rows)==len(v)
 for table_row,json_row in zip(csv_rows,v):
  for field,value in json_row.items():
   observed=table_row.get(field)
   if isinstance(value,(dict,list)):
    assert json.loads(observed)==value,(k,field)
   else:
    assert observed==('' if value is None else str(value)),(k,field)
assert len(rows)==1781 and len(nodes)==3019 and len(links)==4260 and len(ledger)==33753
assert {k:len(v) for k,v in q.items()}=={'Q1':104,'Q2':101,'Q3':361}
m=read(out/'ui_final/cwe502_motion.json')
start=m['start']['pos']; samples=[start,*m['samples'],m['during'],m['after']]
distance=lambda a,b:math.hypot(a['x']-b['x'],a['y']-b['y'])
center='CWE-502'; one={e['source'] for e in links if e['target']==center}&start.keys()
def audit(ids):
 data=[]
 for n in sorted(ids):
  track=[s[n] for s in samples]; direct=distance(track[0],track[-1]); cumulative=sum(distance(a,b) for a,b in zip(track,track[1:]))
  peak=max(distance(track[0],p) for p in track)
  data.append(dict(node=n,final=direct,observed_path=cumulative,radial_overshoot=max(0,peak-direct)))
 return data
motion=audit(one);scale=m['start']['scale']
write(out/'ui_final/trajectory_audit.json',dict(scale=scale,first_hop_count=len(one),during_mean_graph_units=m['mean_first_hop'],during_mean_screen_px=m['mean_first_hop']*scale,max_observed_overshoot_px=max(r['radial_overshoot'] for r in motion)*scale,mean_observed_path_px=sum(r['observed_path'] for r in motion)*scale/len(motion),per_node=motion))
print('Verified snapshot hashes, 10 candidates, exact frozen counts, and Q1-Q3 exports.')
print(read(out/'ui_final/trajectory_audit.json') | {'per_node':'see JSON'})
