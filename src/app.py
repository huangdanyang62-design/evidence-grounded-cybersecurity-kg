"""Trilingual evidence-grounded KEV explorer; core pipeline remains unchanged."""
import sys,io,csv,json,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'.deps'))
import streamlit as st
import pandas as pd
import altair as alt
from kevkg import ROOT,build,check,answer_queries,canonical
from i18n import LANGUAGES,TEXT,tr,validate_translations
from graph_ui import graph_html,neighborhood,COLORS
st.set_page_config(page_title='KEV · Knowledge graph',page_icon=':material/hub:',layout='wide')
for key,value in {'lang':'en','page':'dashboard','search':'CVE-2022-41082','vendor':'Cisco','vendor2':'*','query':'Q1','cve':'CVE-2022-41082','graph_namespace':str(uuid.uuid4())}.items():st.session_state.setdefault(key,value)
# Stable raw values and keys retain state even when labels and format functions change.
with st.sidebar:
    st.segmented_control('中文 | English | Русский',list(LANGUAGES),format_func=LANGUAGES.get,key='lang',required=True,persist_state='session',wrap=False)
lang=st.session_state.lang;t=lambda key:tr(lang,key)
assert validate_translations()
with st.sidebar:
    st.markdown('### KEV / '+t('navigation'))
    st.radio(t('navigation'),['dashboard','graph','queries','evidence','quality'],format_func=t,key='page',persist_state='session',label_visibility='collapsed')
    st.divider();st.caption('Huang Danyang · Task 1');st.caption('CISA KEV · 2026.11.13')
    with st.expander(t('glossary')):st.write(t('glossary_text'))
st.title(t('title'));st.caption(t('subtitle'))
@st.cache_resource
def data():
    g,issues,stats=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    return g,issues,stats,check(g),{e['evidence_id']:e for e in g.graph['ledger']}
@st.cache_data(max_entries=64)
def queries(vendor,second):return answer_queries(data()[0],vendor,second)
g,issues,stats,validation,ledger=data();vendors=sorted(d['name'] for _,d in g.nodes(data=True) if d['type']=='Vendor')
manifest=json.loads((ROOT/'data/raw/snapshot_manifest.json').read_text(encoding='utf-8'))
def dataframe(rows,key):
    displayed=[{t(k):canonical(v) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows]
    st.dataframe(displayed,width='stretch',hide_index=True,key=key,alt=t('results'))
def graph(ids,key,paths=(),focus=None):
    pairs=[(a,b) for p in paths for a,b in zip(p,p[1:])]
    st.caption(' · '.join(t(k) for k in COLORS));st.caption(t('graph_help'))
    st.iframe(graph_html(g,ids,lang,st.session_state.graph_namespace+key,pairs,focus),height=850,alt=t('graph'))
    st.caption(f'{len(set(ids))} / {t("nodes")} · '+t('bounded'))
    if len(ids)>100:st.info(t('performance'))
def metric(col,label,value):
    with col.container(border=True):st.metric(label,value,help=t('metrics_help'))
def chart(counts,title,key,colors=None):
    rows=[{t('type'):t(k) if k in TEXT[lang] else k,t('count'):v} for k,v in counts.items()]
    df=pd.DataFrame(rows)
    enc=alt.Color(t('type')+':N',legend=None)
    if colors:enc=alt.Color(t('type')+':N',scale=alt.Scale(domain=[t(k) for k in counts],range=colors),legend=None)
    st.subheader(title)
    st.altair_chart(alt.Chart(df).mark_bar(cornerRadiusEnd=5).encode(x=alt.X(t('count')+':Q'),y=alt.Y(t('type')+':N',sort='-x',axis=alt.Axis(labelLimit=260,title=None)),color=enc,tooltip=list(df.columns)).properties(height=220),width='stretch',key=key,alt=title)
page=st.session_state.page
if page=='dashboard':
    for c,(k,v) in zip(st.columns(4),stats['entity_counts'].items()):metric(c,t(k),v)
    a,b,c=st.columns(3);metric(a,t('edges'),sum(stats['relationship_counts'].values()));metric(b,t('coverage'),'100%' if validation['passed'] else '—');metric(c,t('missing_cwe'),stats['missing_cwe_records'])
    left,right=st.columns(2)
    with left:chart(stats['entity_counts'],t('entity_chart'),'entities',[COLORS[k] for k in stats['entity_counts']])
    with right:chart(stats['relationship_counts'],t('relation_chart'),'relations')
    statuses={k:sum(d['properties'].get('knownRansomwareCampaignUse')==k for _,d in g.nodes(data=True) if d['type']=='Vulnerability') for k in ['Known','Unknown']}
    chart(statuses,t('status_chart'),'statuses',['#6689ad','#b6c1cc'])
    st.info(t('limitations'))
    with st.expander(t('snapshot')):
        st.write(t('version')+': '+manifest['catalogVersion']);st.code(stats['source_sha256']);st.json(manifest)
elif page=='graph':
    with st.container(border=True):
        st.text_input(t('search'),key='search',persist_state='session')
        matches=[n for n,d in g.nodes(data=True) if st.session_state.search.casefold() in (n+' '+d['name']).casefold()][:200]
        if matches:
            if st.session_state.get('center') not in matches:st.session_state.center=matches[0]
            center=st.selectbox(t('center'),matches,key='center',persist_state='session')
            a,b=st.columns(2)
            with a:hops=st.slider(t('hops'),1,2,1,key='hops',persist_state='session')
            with b:limit=st.slider(t('limit'),10,150,45,step=5,key='limit',persist_state='session')
        else:st.info(t('no_match'))
    if matches:graph(neighborhood(g,center,hops,limit),'explorer',focus=center)
elif page=='queries':
    which=st.segmented_control(t('query'),['Q1','Q2','Q3'],key='query',required=True,persist_state='session')
    a,b=st.columns(2)
    with a:vendor=st.selectbox(t('vendor'),vendors,key='vendor',persist_state='session')
    with b:second=st.selectbox(t('vendor2'),['*']+vendors,format_func=lambda v:t('all') if v=='*' else v,key='vendor2',persist_state='session')
    rows=queries(vendor,None if second=='*' else second)[which]
    st.info(t(which+'_help'));st.subheader(f'{t("results")} · {len(rows):,}');dataframe([{**{k:r[k] for k in ('cve','vendor','product','cwe','vendor_count','dateAdded','dueDate','status') if k in r},'path':' → '.join(g.nodes[n]['name'] for n in (r.get('path') or r['paths'][0]['path']))} for r in rows],'query_table')
    buff=io.StringIO();w=csv.DictWriter(buff,fieldnames=list(rows[0]) if rows else []);w.writeheader();w.writerows({k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows)
    a,b=st.columns(2)
    a.download_button(t('export_json'),json.dumps(rows,ensure_ascii=False,indent=2),which+'.json',key='download_json',width='stretch')
    b.download_button(t('export_csv'),buff.getvalue(),which+'.csv',key='download_csv',width='stretch')
    if rows:
        index=st.number_input(t('path_index'),0,len(rows)-1,0,key='path_'+which,persist_state='session')
        selected=rows[index];ps=selected.get('paths',[selected]);path_values=[r['path'] for r in ps[:10]]
        st.caption(t('highlight'));graph(list(dict.fromkeys(n for p in path_values for n in p)),'query_'+which,path_values)
        with st.expander(t('raw')):st.json(selected)
    st.caption(t('limitations'))
elif page=='evidence':
    cve=st.selectbox(t('cve'),sorted(n for n,d in g.nodes(data=True) if d['type']=='Vulnerability'),key='cve',persist_state='session')
    props=g.nodes[cve]['properties'];st.subheader(cve)
    st.caption(t('source_note'))
    dataframe([{'vendor':props['vendorProject'],'product':props['product'],'dateAdded':props['dateAdded'],'dueDate':props['dueDate'],'status':props.get('knownRansomwareCampaignUse')}],'source_summary')
    with st.expander(t('original')):st.json(props)
    st.link_button(t('source_url'),g.graph['source_url']);st.caption(t('source_sha256'));st.code(g.graph['source_sha256'])
    evidence=[e for e in g.graph['ledger'] if e['cve']==cve]
    st.caption(t('chain'))
    st.caption(f'{t("version")}: {manifest["catalogVersion"]}')
    dataframe([{k:e[k] for k in ('pointer','source_fields','original_values','predicate','subject','object') if k in e} for e in evidence],'evidence_table')
    with st.expander(t('facts')):
        st.json(evidence)
    eid=st.text_input(t('inspect'),key='evidence_search',persist_state='session')
    if eid:
        if eid in ledger:
            with st.expander(t('raw'),expanded=True):st.json(ledger[eid])
        else:st.warning(t('not_found'))
elif page=='quality':
    if validation['passed']:
        st.success(t('passed'))
    else:
        st.error(t('failed'))
    for col,label,value in zip(st.columns(3),['accepted','rejected','duplicates'],[stats['accepted_records'],stats['rejected_records'],stats['duplicate_records']]):metric(col,t(label),value)
    st.subheader(t('missing'));dataframe([{'field':k,'count':v} for k,v in stats['missing_fields'].items()],'missing_table')
    st.warning(t('pending_notice'))
    with st.expander(t('checks')):st.json(validation);st.json(issues)
    with st.expander(t('commands')):st.code('python src/kevkg.py build\npython -m pytest -q\npython -m streamlit run src/app.py')

