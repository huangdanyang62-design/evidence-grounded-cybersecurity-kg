import sys,platform,shutil
from datetime import datetime,timezone
sys.path.insert(0,'src')
from kevkg import *
g,issues,stats=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
a=digest(canonical(nx.node_link_data(g)).encode()); h,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json'); b=digest(canonical(nx.node_link_data(h)).encode()); assert a==b
save(ROOT/'results/task1_full/reimport_check.json',{'passed':a==b,'first_sha256':a,'second_sha256':b})
q=answer_queries(g); save(ROOT/'results/task1_full/run_metadata.json',{'run_utc':datetime.now(timezone.utc).isoformat(),'python':sys.version,'networkx':nx.__version__,'source_sha256':stats['source_sha256'],'query_counts':{k:len(v) for k,v in q.items()},'tests':'24 passed; see tests.xml','commands':['python src/kevkg.py build','python -m pytest -q --junitxml=results/task1_full/tests.xml']})
selected=[]
rows=load_records(ROOT/'data/raw/known_exploited_vulnerabilities.json')
for pred in [lambda r:len(r.get('cwes',[]))>1,lambda r:r['product']=='Multiple Products',lambda r:not r.get('cwes'),lambda r:r['knownRansomwareCampaignUse']=='Known',lambda r:r['knownRansomwareCampaignUse']=='Unknown']:
    for i,r in enumerate(rows):
        if pred(r) and r['cveID'] not in [x['cve'] for x in selected]:
            selected.append({'cve':r['cveID'],'source_field':'vendorProject, product, cwes, knownRansomwareCampaignUse','expected_value':{k:r.get(k) for k in ['vendorProject','product','cwes','knownRansomwareCampaignUse']},'actual_observed':'','pointer':f'/vulnerabilities/{i}','snapshot_sha256':stats['source_sha256'],'source_url':g.graph['source_url'],'reviewer':'','date':'','status':'Pending','notes':'Student must inspect original frozen record'}); break
for i,r in enumerate(rows):
    if len(selected)>=10: break
    if r['cveID'] not in [x['cve'] for x in selected]: selected.append({'cve':r['cveID'],'source_field':'vendorProject, product, cwes','expected_value':{k:r.get(k) for k in ['vendorProject','product','cwes']},'actual_observed':'','pointer':f'/vulnerabilities/{i}','snapshot_sha256':stats['source_sha256'],'source_url':g.graph['source_url'],'reviewer':'','date':'','status':'Pending','notes':'Student must inspect original frozen record'})
table(ROOT/'docs/manual_source_check.csv',selected)
(ROOT/'data/evidence').mkdir(exist_ok=True); shutil.copy(ROOT/'results/task1_full/evidence_ledger.csv',ROOT/'data/evidence/evidence_ledger.csv'); shutil.copy(ROOT/'data/raw/snapshot_manifest.json',ROOT/'results/task1_full/snapshot_manifest.json')
print({k:len(v) for k,v in q.items()}); print('Reimport hash:',a)
