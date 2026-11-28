"""Field-by-field machine audit of saved text extraction and query artifacts."""
from task2.common import ROOT,read,run_dir,save,sha256,canonical
from task2.extraction import METHODS
import csv
import hashlib


def main():
    out=run_dir()
    records=read(ROOT/'data/raw/known_exploited_vulnerabilities.json')['vulnerabilities']
    by_cve={r['cveID']:(i,r) for i,r in enumerate(records)}
    source_hash=sha256(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    checked=0
    for method in METHODS:
        data=read(out/f'extraction/{method}.json')
        for c in data['candidates']:
            index,r=by_cve[c['cve']]
            text=r['shortDescription']
            assert c['original_text']==text
            assert text[c['start']:c['end']]==c['mention']
            assert text[c['passage_start']:c['passage_end']]==c['passage']
            assert c['snapshot_sha256']==source_hash
            assert c['pointer']==f'/vulnerabilities/{index}/shortDescription'
            for field in ('authentication_evidence','modality','conditions'):
                for q in c['qualifiers'][field]:
                    assert text[q['start']:q['end']]==q['text']
            payload={k:v for k,v in c.items() if k!='evidence_id'}
            assert c['evidence_id']=='t2e:'+hashlib.sha256(canonical(payload).encode()).hexdigest()
            checked+=1
        assert data['statistics']['candidate_mentions']==len(data['candidates'])
        assert sum(data['statistics'][k] for k in ('accepted','rejected','unresolved'))==len(data['candidates'])
    for name in ('Q1','Q2','Q3','Q4','Q5'):
        rows=read(out/f'queries/{name}.json')
        with (out/f'queries/{name}.csv').open(encoding='utf-8-sig',newline='') as f:
            exported=list(csv.DictReader(f))
        assert len(rows)==len(exported)
        for row,raw in zip(rows,exported):
            for key,value in row.items():
                expected=canonical(value) if isinstance(value,(dict,list)) else '' if value is None else str(value)
                assert raw[key]==expected,(name,key)
    for name in ('Q1','Q2','Q3'):
        assert read(out/f'queries/{name}.json')==read(ROOT/f'results/task1_full/{name}.json')
    save(out/'metadata/field_audit.json',{'passed':True,'candidate_evidence_checked':checked,
         'qualifier_offsets_checked':True,'evidence_ids_recomputed':True,'query_csv_json_field_equality':True,
         'task1_query_identity':True,'source_sha256':source_hash})
    print('Audited',checked,'candidate evidence records and all Q1-Q5 CSV/JSON values.')


if __name__=='__main__':
    main()
