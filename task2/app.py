"""Read-only Task 2 experiment and provenance interface."""
import csv
import html
import io
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / '.deps'), str(ROOT / 'src')]
import streamlit as st
import networkx as nx
import pandas as pd
import altair as alt
from task2.common import read, run_dir, canonical
from task2.extraction import ONTOLOGY
from task2.i18n import LANGUAGES, TRANSLATIONS, validate

st.set_page_config(page_title='KEV · Task 2', layout='wide')
assert validate()
for key, value in {'t2_lang':'en','t2_stage':'input','t2_cve':'CVE-2022-41082',
                   't2_query':'Q4','t2_impact':'*','t2_namespace':str(uuid.uuid4())}.items():
    st.session_state.setdefault(key, value)
with st.sidebar:
    st.segmented_control('中文 | English | Русский', list(LANGUAGES), format_func=LANGUAGES.get,
                         key='t2_lang', required=True, persist_state='session', wrap=False)
lang = st.session_state.t2_lang
t = lambda key: TRANSLATIONS[lang][key]
out = run_dir()
with st.sidebar:
    st.radio(t('stage'), ['input','protocol','reference','baseline','context','graph','queries','evaluation','tests'],
             format_func=t, key='t2_stage', persist_state='session')
    st.caption('Huang Danyang · Task 2')
    st.caption(out.name)
st.title(t('title'))
st.caption('CISA KEV · 2026.11.13 · impact-v1')


@st.cache_data(max_entries=32)
def load_json(path,modified):
    return read(path)


def artifact(path):
    p = out / path
    return load_json(str(p),p.stat().st_mtime_ns) if p.exists() else None


def show_table(rows):
    def display(key,value):
        if key in ('impact_type','type','decision','authentication') and isinstance(value,str) and value in TRANSLATIONS[lang]:
            return t(value)
        return canonical(value) if isinstance(value,(dict,list)) else value
    st.dataframe([{t(k) if k in TRANSLATIONS[lang] else k: display(k,v) for k,v in row.items()}
                  for row in rows], hide_index=True, width='stretch', alt=t('results'))


def downloads(rows, name):
    a,b = st.columns(2)
    a.download_button(t('download_json'), json.dumps(rows,ensure_ascii=False,indent=2), name+'.json', key=name+'_json')
    buf=io.StringIO()
    writer=csv.DictWriter(buf,fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
    writer.writeheader()
    writer.writerows({k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in row.items()} for row in rows)
    b.download_button(t('download_csv'),buf.getvalue().encode('utf-8-sig'),name+'.csv',key=name+'_csv')


def evidence(candidate):
    text=candidate['original_text']
    start,end=candidate['start'],candidate['end']
    highlighted=html.escape(text[:start])+'<mark>'+html.escape(text[start:end])+'</mark>'+html.escape(text[end:])
    st.subheader(t('original'))
    st.html('<p>'+highlighted+'</p>')
    st.caption(candidate['cve']+' · '+candidate['pointer'])
    show_table([{k:candidate[k] for k in ('impact_type','mention','start','end','decision')}])
    st.caption(t('authentication')+' · '+t(candidate['qualifiers']['authentication']))
    st.link_button(t('source'),candidate['source_url'])
    st.code(candidate['snapshot_sha256'],language=None)
    with st.expander(t('raw')):
        st.json(candidate)


stage=st.session_state.t2_stage
st.header(t(stage))
if stage=='input':
    result=artifact('metadata/input_check.json')
    if result:
        st.metric(t('records'),result['records'])
        st.json(result)
    else:
        st.info(t('not_ready'))
elif stage=='protocol':
    st.info(t('protocol_note'))
    show_table([{'impact_type':t(kind),'entity_id':'impact:'+kind} for kind in ONTOLOGY['types']])
    source=read(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    example=next(r for r in source['vulnerabilities'] if r['cveID']=='CVE-2022-41082')
    st.subheader(example['cveID'])
    st.text(example['shortDescription'])
    with st.expander(t('raw')):
        st.code((ROOT/'task2/docs/PROTOCOL.md').read_text(encoding='utf-8-sig'),language=None)
elif stage=='reference':
    result=artifact('evaluation/reference_template.json')
    if result:
        st.warning(t('pending_reference'))
        st.caption(t('reference_note'))
        st.metric(t('records'),len(result['samples']))
        show_table([{k:s[k] for k in ('sample_id','cve','stratum','status')} for s in result['samples']])
        downloads(result['samples'],'reference_template')
        with st.expander(t('raw')):
            st.json(artifact('evaluation/split_manifest.json'))
    else:
        st.info(t('not_ready'))
elif stage in ('baseline','context'):
    result=artifact('extraction/'+stage+'.json')
    if result:
        for col,key in zip(st.columns(4),('candidate_mentions','accepted','rejected','unresolved')):
            col.metric(t(key),result['statistics'][key])
        counts=result['statistics']['accepted_by_type']
        df=pd.DataFrame([{t('impact_type'):t(k),t('count'):v} for k,v in counts.items()])
        st.altair_chart(alt.Chart(df).mark_bar().encode(x=t('count')+':Q',y=t('impact_type')+':N',tooltip=list(df.columns)),width='stretch',alt=t('impact_type'))
        options=sorted({c['cve'] for c in result['candidates']})
        st.selectbox(t('select_cve'),options,key='t2_cve',persist_state='session')
        for c in result['candidates']:
            if c['cve']==st.session_state.t2_cve:
                evidence(c)
        downloads(result['candidates'],stage)
    else:
        st.info(t('not_ready'))
elif stage=='graph':
    stats=artifact('graph/statistics.json')
    if stats:
        st.warning(t('machine_note'))
        a,b=st.columns(2)
        a.metric(t('nodes'),stats['nodes'])
        b.metric(t('edges'),stats['edges'])
        show_table([{'type':k,'count':v} for k,v in stats['entity_counts'].items()])
        show_table([{'type':k,'count':v} for k,v in stats['relationship_counts'].items()])
        rows=artifact('queries/Q4.json')
        ids=sorted({r['cve'] for r in rows})
        st.selectbox(t('select_cve'),ids,key='t2_cve',persist_state='session')
        selected=[r for r in rows if r['cve']==st.session_state.t2_cve]
        from task2.render import render_graph
        st.iframe(render_graph(out,selected,lang,st.session_state.t2_namespace),height=850,alt=t('graph'))
        with st.expander(t('raw')):
            st.json(artifact('graph/validation.json'))
    else:
        st.info(t('not_ready'))
elif stage=='queries':
    which=st.segmented_control(t('select_query'),['Q1','Q2','Q3','Q4','Q5'],key='t2_query',required=True,persist_state='session')
    rows=artifact('queries/'+which+'.json')
    if rows is not None:
        if which in ('Q4','Q5'):
            st.info(t(which+'_help'))
        st.selectbox(t('impact_type'),['*']+list(ONTOLOGY['types']),format_func=lambda k:t('all') if k=='*' else t(k),key='t2_impact',persist_state='session')
        if which in ('Q4','Q5') and st.session_state.t2_impact!='*':
            rows=[r for r in rows if r['impact_type']==st.session_state.t2_impact]
        st.metric(t('results'),len(rows))
        keys=('cve','vendor','product','cwe','vendor_count','impact_type','authentication','dateAdded','dueDate','status','path_label')
        show_table([{k:r[k] for k in keys if k in r} for r in rows])
        downloads(rows,which)
        if rows and which in ('Q4','Q5'):
            options=sorted({r['cve'] for r in rows})
            if st.session_state.t2_cve not in options:
                st.session_state.t2_cve=options[0]
            st.selectbox(t('select_cve'),options,key='t2_cve',persist_state='session')
            selected=next(r for r in rows if r['cve']==st.session_state.t2_cve)
            st.subheader(selected['cve'])
            show_table([{k:selected[k] for k in ('vendor','product','status','dateAdded','dueDate','authentication')}])
            evidence(selected['text_evidence'][0])
            with st.expander(t('raw')):
                st.json(selected)
    else:
        st.info(t('not_ready'))
elif stage=='evaluation':
    result=artifact('evaluation/evaluation_status.json')
    if not result or result['status']=='Pending':
        st.warning(t('pending_reference'))
    elif result.get('metrics'):
        show_table([{'method':method,'unit':unit,**metrics} for method,data in result['metrics'].items()
                    for unit,metrics in data.items()])
    comparison=[]
    for method in ('baseline','context'):
        method_result=artifact('extraction/'+method+'.json')
        if method_result:
            comparison.append({'method':t(method),**{k:method_result['statistics'][k]
                              for k in ('candidate_mentions','accepted','rejected','unresolved')}})
    show_table(comparison)
    if result:
        with st.expander(t('raw')):
            st.json(result)
    matching=artifact('extraction/matching_examples.json')
    if matching:
        st.subheader(t('matching'))
        with st.expander(t('raw')):
            st.json(matching)
elif stage=='tests':
    logfile=out/'tests/pytest.log'
    if logfile.exists():
        st.code(logfile.read_text(encoding='utf-8-sig')[-5000:],language=None)
    else:
        st.info(t('not_ready'))
