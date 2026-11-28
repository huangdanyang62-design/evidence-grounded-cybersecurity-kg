"""Controlled regression fixtures; these are not human evaluation observations."""
import copy
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from task2.common import ROOT, read, run_dir, canonical
from task2.extraction import extract_record, passages
from task2.pipeline import add_impacts, validate_extension, impact_queries, structured_projection
from task2.evaluate import score, score_method, validate_reference
from task2.i18n import validate
from task2.sampling import near_duplicate, fingerprint
from kevkg import build, save, answer_queries
import networkx as nx
import pytest


def extract(text,method='context',cve='CVE-2022-41082'):
    return extract_record({'cveID':cve,'shortDescription':text},0,'f'*64,'https://example.test/frozen',method)[0]


def test_unicode_offsets_and_passages():
    text='原文. A flaw allows remote code execution. Next sentence.'
    for start,end,p in passages(text):
        assert text[start:end]==p
    candidate=extract(text)[0]
    assert text[candidate['start']:candidate['end']]=='remote code execution'


def test_specific_remote_does_not_duplicate_generic():
    assert [c['impact_type'] for c in extract('It allows remote code execution.')]==['RCE']


@pytest.mark.parametrize('text,kind',[('It allows command injection.','COMMAND_EXECUTION'),
    ('It allows arbitrary code execution.','CODE_EXECUTION'),('It enables network spoofing.','SPOOFING'),
    ('It allows access sensitive information.','INFORMATION_DISCLOSURE')])
def test_normalization(text,kind):
    c=extract(text)[0]
    assert c['impact_id']=='impact:'+kind


@pytest.mark.parametrize('text,expected',[('This does not allow remote code execution.','rejected'),
    ('It is unclear whether remote code execution is possible.','unresolved'),
    ('It could allow remote code execution.','accepted'),
    ('Combined with CVE-2022-99999, remote code execution is possible.','unresolved')])
def test_context_eligibility(text,expected):
    assert extract(text)[0]['decision']==expected
    assert extract(text,'baseline')[0]['decision']=='accepted'


@pytest.mark.parametrize('word,expected',[('authenticated','authenticated'),('unauthenticated','unauthenticated')])
def test_authentication_boundary(word,expected):
    candidate=extract('It allows '+word+' remote code execution.')[0]
    assert candidate['qualifiers']['authentication']==expected
    assert candidate['decision']=='accepted'


def test_ambiguous_authentication_is_unresolved():
    c=extract('Authenticated and unauthenticated attackers could cause code execution.')[0]
    assert c['decision']=='unresolved' and c['canonical_match'] is None


def test_missing_and_no_impact():
    candidates,issues=extract_record({'cveID':'CVE-2022-10001'},0,'a'*64,'https://example.test')
    assert not candidates and issues
    assert extract('A flaw affects a product.')==[]


def test_same_input_stable_evidence():
    assert extract('Remote code execution.')==extract('Remote code execution.')


def test_small_scoring_fixture():
    result=score({1,2,3},{2,3,4,5})
    assert (result['TP'],result['FP'],result['FN'])==(2,1,2)
    assert result['precision']==pytest.approx(2/3)
    assert result['recall']==.5 and result['F1']==pytest.approx(4/7)
    assert score(set(),set())['F1']==0


def test_matching_and_relation_qualifier_scoring():
    candidate=extract('It allows authenticated remote code execution.')[0]
    s={'sample_id':'controlled','cve':candidate['cve'],
       'entities':[{'type':'RCE','start':candidate['start'],'end':candidate['end']}],
       'relations':[{'subject':candidate['cve'],'relation':'REPORTS_IMPACT','object':'impact:RCE',
                     'start':candidate['start'],'end':candidate['end'],'authentication':'unauthenticated'}],
       'matches':[{'start':candidate['start'],'end':candidate['end'],'impact_id':'impact:RCE'}]}
    metrics,errors,_=score_method([candidate],[s])
    assert metrics['entities']['TP']==1
    assert metrics['relations']['FP']==metrics['relations']['FN']==1
    assert metrics['matching']['correct']==1
    assert errors['relation_false_positive']


def test_unapproved_reference_rejected():
    with pytest.raises(ValueError,match='Teacher approval'):
        validate_reference({}, {}, {'status':'Pending'})


def test_reference_is_blank_and_separate():
    out=run_dir()
    reference=read(out/'evaluation/reference_template.json')
    split=read(out/'evaluation/split_manifest.json')
    assert len(reference['samples'])==30
    assert not set(split['evaluation_cves'])&set(split['development_cves'])
    assert all(s['status']=='Pending' and not s['entities'] for s in reference['samples'])
    prints=[fingerprint(s['original_text']) for s in reference['samples']]
    assert not any(near_duplicate(a,b) for i,a in enumerate(prints) for b in prints[i+1:])


def test_translation_keys():
    assert validate()


@pytest.fixture(scope='module')
def extension():
    out=run_dir()
    base,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    candidates=read(out/'extraction/context.json')['candidates']
    return base,add_impacts(base,candidates),candidates


def test_full_graph_integrity(extension):
    base,graph,candidates=extension
    assert validate_extension(base,graph)['passed']
    for c in candidates:
        assert c['original_text'][c['start']:c['end']]==c['mention']


def test_idempotent_and_task1_unchanged(extension):
    base,graph,candidates=extension
    assert canonical(nx.node_link_data(add_impacts(graph,candidates)))==canonical(nx.node_link_data(graph))
    assert answer_queries(base)==answer_queries(structured_projection(graph))
    assert answer_queries(base)==read(ROOT/'results/task1_full/queries.json')


def test_q4_q5_evidence_join(extension):
    _,graph,_=extension
    result=impact_queries(graph)
    row=next(r for r in result['Q5'] if r['cve']=='CVE-2022-41082')
    assert row['status']=='Known' and row['impact_type']=='RCE'
    assert row['authentication']=='authenticated'
    assert row['status_evidence'][0]['original_values']['knownRansomwareCampaignUse']=='Known'
    assert row['text_evidence'][0]['cve']==row['cve']
    assert all(graph[a][b]['type'] in ('LISTS','AFFECTED_BY','REPORTS_IMPACT') for a,b in zip(row['path'],row['path'][1:]))


def test_snapshot_evidence_mismatch_rejected(extension):
    base,_,candidates=extension
    bad=copy.deepcopy(next(c for c in candidates if c['decision']=='accepted'))
    bad['mention']='fabricated'
    with pytest.raises(ValueError,match='Text evidence mismatch'):
        add_impacts(base,[bad])


def test_reload_exports(extension):
    _,graph,_=extension
    out=run_dir()
    reloaded=nx.node_link_graph(read(out/'graph/graph.json'))
    assert canonical(nx.node_link_data(reloaded))==canonical(nx.node_link_data(graph))
    xml=nx.read_graphml(out/'graph/graph.graphml')
    assert set(xml.nodes)==set(graph.nodes) and set(xml.edges)==set(graph.edges)
