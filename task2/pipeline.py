"""Extend a copy of Task 1 and traverse typed domain relations."""
import copy
from collections import Counter
import networkx as nx

from task2.common import ROOT, canonical, read, save, sha256, table
from task2.extraction import ONTOLOGY
from kevkg import build, check, answer_queries


def add_impacts(base, candidates):
    graph=copy.deepcopy(base)
    ledger={e['evidence_id']:e for e in graph.graph['ledger']}
    for c in candidates:
        if c['decision']!='accepted':
            continue
        cve, impact=c['cve'],c['impact_id']
        if cve not in graph or graph.nodes[cve]['type']!='Vulnerability':
            raise ValueError('Missing source CVE')
        text=graph.nodes[cve]['properties'].get('shortDescription')
        if text!=c['original_text'] or text[c['start']:c['end']]!=c['mention']:
            raise ValueError('Text evidence mismatch')
        eid=c['evidence_id']
        ledger[eid]={**c,'subject':cve,'predicate':'REPORTS_IMPACT','object':impact,
                     'source_fields':['shortDescription'],'original_values':{'shortDescription':text},
                     'transformation':'impact-v1 controlled vocabulary; context eligibility',
                     'evidence_id':eid}
        if impact not in graph:
            graph.add_node(impact,type='Impact',name=ONTOLOGY['types'][c['impact_type']]['name'],
                           impact_type=c['impact_type'],evidence_ids=[])
        if eid not in graph.nodes[impact]['evidence_ids']:
            graph.nodes[impact]['evidence_ids'].append(eid)
        if not graph.has_edge(cve,impact):
            graph.add_edge(cve,impact,type='REPORTS_IMPACT',evidence_ids=[],human_review='Pending')
        if eid not in graph[cve][impact]['evidence_ids']:
            graph[cve][impact]['evidence_ids'].append(eid)
    graph.graph['ledger']=list(ledger.values())
    graph.graph['task2_schema']='impact-v1'
    graph.graph['task2_status']='machine-extracted; human reference pending'
    return graph


def structured_projection(graph):
    """Keep Task 1 traversal semantics when Impact successors exist."""
    projected=graph.copy()
    projected.remove_nodes_from([n for n,d in graph.nodes(data=True) if d['type']=='Impact'])
    return projected


def impact_queries(graph):
    lookup={e['evidence_id']:e for e in graph.graph['ledger']}
    q4=[]
    for cve,impact,data in sorted(graph.edges(data=True)):
        if data['type']!='REPORTS_IMPACT':
            continue
        properties=graph.nodes[cve]['properties']
        for product in graph.predecessors(cve):
            if graph[product][cve]['type']!='AFFECTED_BY':
                continue
            for vendor in graph.predecessors(product):
                if graph[vendor][product]['type']!='LISTS':
                    continue
                texts=[lookup[e] for e in data['evidence_ids']]
                for authentication in sorted({e['qualifiers']['authentication'] for e in texts}):
                    ev=[e for e in texts if e['qualifiers']['authentication']==authentication]
                    ids=[vendor,product,cve,impact]
                    structured=[e for e in graph[vendor][product]['evidence_ids']+graph[product][cve]['evidence_ids']
                                if lookup[e]['cve']==cve]
                    status_evidence=[e for e in graph.nodes[cve]['evidence_ids']
                                     if lookup[e]['predicate']=='property:knownRansomwareCampaignUse']
                    q4.append({'cve':cve,'vendor':graph.nodes[vendor]['name'],'product':graph.nodes[product]['name'],
                               'impact_type':graph.nodes[impact]['impact_type'],'authentication':authentication,
                               'dateAdded':properties['dateAdded'],'dueDate':properties['dueDate'],
                               'status':properties.get('knownRansomwareCampaignUse'),
                               'path':ids,'path_label':' → '.join(graph.nodes[n]['name'] for n in ids),
                               'evidence_ids':structured+[e['evidence_id'] for e in ev],
                               'status_evidence':[lookup[e] for e in status_evidence], 'text_evidence':ev,
                               'qualifiers':[e['qualifiers'] for e in ev]})
    q5=[row for row in q4 if row['status']=='Known' and row['impact_type']=='RCE']
    return {'Q4':q4,'Q5':q5}


def validate_extension(base,graph):
    errors=[]
    if not check(base)['passed']:
        errors.append('Task 1 validation failed')
    for n,d in base.nodes(data=True):
        if graph.nodes[n]!=d:
            errors.append('Task 1 node changed '+n)
    for a,b,d in base.edges(data=True):
        if graph[a][b]!=d:
            errors.append('Task 1 edge changed '+a)
    ledger={e['evidence_id']:e for e in graph.graph['ledger']}
    for a,b,d in graph.edges(data=True):
        if d['type']!='REPORTS_IMPACT':
            continue
        if (graph.nodes[a]['type'],graph.nodes[b]['type'])!=('Vulnerability','Impact'):
            errors.append('Illegal Impact endpoints')
        for eid in d['evidence_ids']:
            e=ledger[eid]
            text=base.nodes[a]['properties']['shortDescription']
            if (e['subject'],e['predicate'],e['object'])!=(a,'REPORTS_IMPACT',b):
                errors.append('Evidence assertion mismatch')
            if e['original_text']!=text or text[e['start']:e['end']]!=e['mention']:
                errors.append('Evidence span mismatch')
            if e['snapshot_sha256']!=base.graph['source_sha256'] or not e['source_url'] or not e['pointer']:
                errors.append('Incomplete text provenance')
    return {'passed':not errors,'errors':errors,'nodes':len(graph),'edges':graph.number_of_edges(),
            'impact_edges':sum(d['type']=='REPORTS_IMPACT' for _,_,d in graph.edges(data=True)),
            'human_validation':'Pending'}


def export_graph(graph,out):
    out.mkdir(parents=True,exist_ok=True)
    save(out/'graph.json',nx.node_link_data(graph))
    table(out/'nodes.csv',[{'id':n,**d} for n,d in graph.nodes(data=True)])
    table(out/'edges.csv',[{'source':a,'target':b,**d} for a,b,d in graph.edges(data=True)])
    table(out/'evidence_ledger.csv',graph.graph['ledger'])
    plain=nx.DiGraph()
    for n,d in graph.nodes(data=True):
        plain.add_node(n,**{k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in d.items()})
    for a,b,d in graph.edges(data=True):
        plain.add_edge(a,b,**{k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in d.items()})
    nx.write_graphml(plain,out/'graph.graphml')


def build_extension(out):
    base,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    candidates=read(out/'extraction/context.json')['candidates']
    graph=add_impacts(base,candidates)
    validation=validate_extension(base,graph)
    assert validation['passed'],validation
    repeated=add_impacts(graph,candidates)
    assert canonical(nx.node_link_data(graph))==canonical(nx.node_link_data(repeated))
    export_graph(graph,out/'graph')
    stats={'nodes':len(graph),'edges':graph.number_of_edges(),
           'entity_counts':dict(Counter(d['type'] for _,d in graph.nodes(data=True))),
           'relationship_counts':dict(Counter(d['type'] for _,_,d in graph.edges(data=True))),
           'text_evidence_count':sum(e['evidence_id'].startswith('t2e:') for e in graph.graph['ledger'])}
    save(out/'graph/statistics.json',stats)
    save(out/'graph/validation.json',validation)
    reloaded=nx.node_link_graph(read(out/'graph/graph.json'))
    assert canonical(nx.node_link_data(reloaded))==canonical(nx.node_link_data(graph))
    graphml=nx.read_graphml(out/'graph/graph.graphml')
    assert set(graphml.edges)==set(graph.edges) and set(graphml.nodes)==set(graph.nodes)
    save(out/'graph/reimport_check.json',{'passed':True,'same_graph_after_repeated_import':True,
         'json_reload_exact':True,'graphml_node_edge_identity':True,
         'graph_json_sha256':sha256(out/'graph/graph.json')})
    before=answer_queries(base)
    after=answer_queries(structured_projection(graph))
    stored=read(ROOT/'results/task1_full/queries.json')
    assert before==after==stored,'Q1-Q3 results changed'
    queries={**after,**impact_queries(graph)}
    for name,rows in queries.items():
        save(out/f'queries/{name}.json',rows)
        table(out/f'queries/{name}.csv',rows)
    for name,rows in before.items():
        save(out/f'queries/before_{name}.json',rows)
    save(out/'queries/comparison.json',{'Q1_Q3_exactly_equal':True,
         'before':{k:len(v) for k,v in before.items()},'after':{k:len(v) for k,v in queries.items()},
         'Q4_before':'unanswerable from modeled structured relations',
         'Q5_before':'unanswerable from modeled structured relations',
         'limitations':['Dictionary coverage and context rules are incomplete.',
                       'Unresolved candidates are excluded from graph answers.',
                       'Rule acceptance is not human confirmation.']})
    by_type={}
    for c in candidates:
        by_type.setdefault(c['impact_type'],[]).append(c)
    merged=next((cs[:3] for cs in by_type.values() if len({c['mention'].lower() for c in cs if c['decision']=='accepted'})>1),[])
    unresolved=[c for c in candidates if c['decision']=='unresolved'][:4]
    separate=[]
    for kind in ('RCE','CODE_EXECUTION','COMMAND_EXECUTION'):
        separate.extend([c for c in candidates if c['impact_type']==kind][:1])
    save(out/'extraction/matching_examples.json',{'merged_mentions_same_concept':merged,
         'separate_concepts':separate,'unresolved':unresolved,
         'reason':'Controlled concept vocabulary, context gating, original CVE identities retained.'})
    save(out/'graph/added_nodes.json',[{'id':n,**d} for n,d in graph.nodes(data=True) if n not in base])
    save(out/'graph/added_edges.json',[{'source':a,'target':b,**d} for a,b,d in graph.edges(data=True) if not base.has_edge(a,b)])
    print(stats)
    print({k:len(v) for k,v in queries.items()})
