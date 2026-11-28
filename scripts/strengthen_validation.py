from pathlib import Path
p=Path('src/kevkg.py')
s=p.read_text(encoding='utf-8-sig')
s=s.replace("errors=[]; ledger={e['evidence_id']:e for e in g.graph['ledger']}","""errors=[]; ledger={e['evidence_id']:e for e in g.graph['ledger']}
    for e in ledger.values():
        if e.get('snapshot_sha256')!=g.graph['source_sha256'] or not e.get('source_url') or not e.get('pointer'): errors.append('incomplete evidence '+e['evidence_id'])
        c=e.get('cve')
        if c not in g: errors.append('missing source CVE '+str(c)); continue
        original=g.nodes[c]['properties']
        if e['original_values']!={f:original.get(f) for f in e['source_fields']}: errors.append('source value mismatch '+e['evidence_id'])""")
s=s.replace("for n,d in g.nodes(data=True):\n        if not d.get('evidence_ids')", """for n,d in g.nodes(data=True):
        if d.get('type')=='Vulnerability':
            for field,value in d['properties'].items():
                if not any(ledger.get(e,{}).get('predicate')=='property:'+field and ledger[e]['object']==value for e in d['evidence_ids']): errors.append('missing property evidence '+n+':'+field)
        if not d.get('evidence_ids')""")
p.write_text(s,encoding='utf-8')
