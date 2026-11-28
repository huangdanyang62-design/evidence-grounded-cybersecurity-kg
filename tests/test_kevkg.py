import sys,json,csv
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from kevkg import *
import pytest
@pytest.fixture
def rows():
    return [dict(cveID='CVE-2022-10001',vendorProject='Alpha',product='Multiple Products',dateAdded='2022-01-01',dueDate='2022-02-01',knownRansomwareCampaignUse='Known',cwes=['CWE-79','CWE-20']),dict(cveID='CVE-2022-10002',vendorProject='Beta',product='Multiple Products',dateAdded='2022-01-01',dueDate='2022-02-01',knownRansomwareCampaignUse='Unknown',cwes=['CWE-79'])]
def make(tmp_path,rows):
    p=tmp_path/'input.json'; save(p,{'count':len(rows),'vulnerabilities':rows}); return build(p)
def test_scoped_ids(): assert uid('product','a','x')!=uid('product','b','x')
def test_normalization(): assert uid('vendor',' A  B ')==uid('vendor','a b')
def test_types(tmp_path,rows):
    g,_,s=make(tmp_path,rows); assert s['entity_counts']=={'Vendor':2,'Product':2,'Vulnerability':2,'Weakness':2}; assert check(g)['passed']
def test_multi_cwe(tmp_path,rows): assert make(tmp_path,rows)[0].out_degree('CVE-2022-10001')==2
def test_group(tmp_path,rows): assert all(d['ambiguous_group'] for _,d in make(tmp_path,rows)[0].nodes(data=True) if d['type']=='Product')
def test_duplicate(tmp_path,rows):
    g,i,s=make(tmp_path,rows+[rows[0]]); assert s['duplicate_records']==1; assert s['accepted_records']==2
def test_conflict(tmp_path,rows):
    g,i,s=make(tmp_path,rows+[{**rows[0],'product':'changed'}]); assert 'CVE-2022-10001' not in g; assert s['rejected_records']==2
def test_idempotence(tmp_path,rows): assert canonical(nx.node_link_data(make(tmp_path,rows)[0]))==canonical(nx.node_link_data(make(tmp_path,rows)[0]))
@pytest.mark.parametrize('field,value',[('cveID','BAD'),('dueDate','2022-02-30'),('vendorProject',None),('cwes',['CWE-0']),('cwes','CWE-79'),('knownRansomwareCampaignUse','No')])
def test_invalid(tmp_path,rows,field,value):
    rows[0][field]=value; assert make(tmp_path,rows)[2]['rejected_records']==1
def test_missing_cwe(tmp_path,rows):
    rows[0]['cwes']=None; assert make(tmp_path,rows)[2]['missing_cwe_records']==1
def test_null_status(tmp_path,rows):
    rows[0]['knownRansomwareCampaignUse']=None; assert not answer_queries(make(tmp_path,rows)[0])['Q3']
def test_evidence(tmp_path,rows):
    g,_,_=make(tmp_path,rows); assert all(d['evidence_ids'] for _,d in g.nodes(data=True)); assert all(e['source_fields'] and e['snapshot_sha256'] and e['pointer'] for e in g.graph['ledger'])
def test_bad_relation(tmp_path,rows):
    g,_,_=make(tmp_path,rows); a,b=next(iter(g.edges)); g[a][b]['type']='WRONG'; assert not check(g)['passed']
def test_q1(tmp_path,rows):
    q=answer_queries(make(tmp_path,rows)[0],'Alpha'); assert len(q['Q1'])==2; assert all(len(r['path'])==4 for r in q['Q1'])
def test_q2(tmp_path,rows):
    q=answer_queries(make(tmp_path,rows)[0]); assert [x['cwe'] for x in q['Q2']]==['CWE-79']; assert q['Q2'][0]['vendor_count']==2
def test_q3(tmp_path,rows):
    q=answer_queries(make(tmp_path,rows)[0]); assert len(q['Q3'])==1; assert q['Q3'][0]['dueDate']=='2022-02-01'
def test_export_reload(tmp_path,rows):
    g,i,s=make(tmp_path,rows); export(g,i,s,tmp_path/'out'); h=nx.read_graphml(tmp_path/'out/graph.graphml'); assert set(g.edges)==set(h.edges); assert len(nx.node_link_graph(json.loads((tmp_path/'out/graph.json').read_text())))==len(g)
def test_fixture_not_official(tmp_path,rows): assert not make(tmp_path,rows)[2]['official_manifest_matched']
def test_official_csv_json():
    a=load_records(ROOT/'data/raw/known_exploited_vulnerabilities.json'); b=load_records(ROOT/'data/raw/known_exploited_vulnerabilities.csv'); assert {r['cveID']:r for r in a}=={r['cveID']:r for r in b}
