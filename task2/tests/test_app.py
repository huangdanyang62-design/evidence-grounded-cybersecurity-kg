"""Task 2 Streamlit state and page regression checks."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from task2.common import ROOT
from streamlit.testing.v1 import AppTest
import pytest


@pytest.mark.parametrize('lang',['zh','en','ru'])
def test_task2_pages(lang):
    app=AppTest.from_file(str(ROOT/'task2/app.py'),default_timeout=45)
    app.session_state['t2_lang']=lang
    app.run()
    assert not app.exception
    for stage in ('protocol','reference','baseline','context','graph','queries','evaluation','tests'):
        app.radio(key='t2_stage').set_value(stage).run()
        assert not app.exception


def test_language_state():
    app=AppTest.from_file(str(ROOT/'task2/app.py'),default_timeout=45).run()
    app.radio(key='t2_stage').set_value('context').run()
    app.selectbox(key='t2_cve').set_value('CVE-2022-41082').run()
    app.session_state['t2_lang']='ru'
    app.run()
    assert app.session_state['t2_stage']=='context'
    assert app.session_state['t2_cve']=='CVE-2022-41082'
    assert not app.exception
