import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from i18n import TEXT,validate_translations
from graph_ui import neighborhood,graph_html
from kevkg import build,ROOT
from streamlit.testing.v1 import AppTest
import pytest

def test_translations_complete():assert validate_translations();assert len(TEXT['en'])>=90
@pytest.mark.parametrize('lang',['zh','en','ru'])
def test_all_pages(lang):
    at=AppTest.from_file(str(ROOT/'src/app.py'),default_timeout=30)
    at.session_state['lang']=lang
    at.run();assert not at.exception
    for page in ['graph','queries','evidence','quality']:
        at.radio(key='page').set_value(page).run();assert not at.exception

def test_switch_preserves_state():
    at=AppTest.from_file(str(ROOT/'src/app.py'),default_timeout=30).run()
    at.radio(key='page').set_value('graph').run()
    at.text_input(key='search').set_value('CVE-2022-27926').run()
    at.session_state['lang']='ru';at.run()
    assert at.session_state['page']=='graph';assert at.text_input(key='search').value=='CVE-2022-27926';assert not at.exception
    at.radio(key='page').set_value('evidence').run();at.selectbox(key='cve').set_value('CVE-2022-41082').run()
    at.session_state['lang']='zh';at.run();assert at.selectbox(key='cve').value=='CVE-2022-41082'

def test_graph_bounds_and_missing():
    g,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    assert neighborhood(g,'absent')==[]
    assert len(neighborhood(g,'CWE-79',2,9999))<=150
    assert len(neighborhood(g,'CWE-79',1,30))<=30

def test_graph_source_unmodified():
    g,_,_=build(ROOT/'data/raw/known_exploited_vulnerabilities.json')
    before=dict(g.nodes['CVE-2022-41082']['properties'])
    for lang in TEXT:
        rendered=graph_html(g,neighborhood(g,'CVE-2022-41082'),lang,'test')
        assert 'CVE-2022-41082' in rendered and 'Exchange Server' in rendered
    assert before==g.nodes['CVE-2022-41082']['properties']
