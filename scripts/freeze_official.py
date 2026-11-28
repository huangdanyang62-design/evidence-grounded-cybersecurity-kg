"""Download CISA KEV and schema, verify fields, keep byte-identical snapshots.
Run locally with Python 3.10+ and Internet access. Does NOT require API keys.
The code is provided for reproducibility; it was not executed successfully in
this authoring environment because outbound HTTP requests are blocked.
"""
import csv
import hashlib
import io
import json
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'data'/'raw'
OUT.mkdir(parents=True,exist_ok=True)
URLS={
  'known_exploited_vulnerabilities.json': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json',
  'known_exploited_vulnerabilities.csv': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv',
  'known_exploited_vulnerabilities_schema.json': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities_schema.json',
}
manifest={'retrieved_at_utc':datetime.now(timezone.utc).isoformat(),'files':{}}
for filename,url in URLS.items():
    request=Request(url,headers={'User-Agent':'Academic-KEV-KG-Proposal/1.0'})
    with urlopen(request,timeout=90) as response:
        content=response.read()
    (OUT/filename).write_bytes(content)
    manifest['files'][filename]={'url':url,'bytes':len(content),'sha256':hashlib.sha256(content).hexdigest()}
    print(filename,len(content),'bytes')
feed=json.loads((OUT/'known_exploited_vulnerabilities.json').read_text(encoding='utf-8'))
schema=json.loads((OUT/'known_exploited_vulnerabilities_schema.json').read_text(encoding='utf-8'))
with open(OUT/'known_exploited_vulnerabilities.csv',newline='',encoding='utf-8-sig') as f:
    reader=csv.DictReader(f)
    records=list(reader)
    fields=reader.fieldnames or []
required=['cveID','vendorProject','product','dateAdded','shortDescription','cwes','knownRansomwareCampaignUse']
assert all(k in fields for k in required),f'Missing: {[k for k in required if k not in fields]}'
assert feed['count']==len(feed['vulnerabilities'])==len(records),'CSV/JSON count mismatch'
assert len({r['cveID'] for r in records})==len(records),'Duplicate CVE IDs'
assert schema.get('title')=='CISA Catalog of Known Exploited Vulnerabilities'
manifest['catalogVersion']=feed['catalogVersion']
manifest['dateReleased']=feed['dateReleased']
manifest['json_count']=feed['count']
manifest['csv_rows']=len(records)
manifest['checks']={'required_fields':True,'count_consistency':True,'unique_cve_ids':True,'schema_title':True}
(OUT/'snapshot_manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
print('CISA KEV version:',feed['catalogVersion'],'rows:',len(records))
print('Manifest:',OUT/'snapshot_manifest.json')

