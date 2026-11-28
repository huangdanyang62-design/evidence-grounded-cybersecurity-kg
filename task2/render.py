"""Reuse the existing bounded interactive renderer with explicit Impact vocabulary."""
from task2.common import read
from task2.i18n import TRANSLATIONS
import networkx as nx
import graph_ui


def render_graph(out,rows,lang,namespace):
    # The view is a copy with only selected query paths, bounded by the renderer.
    graph=nx.node_link_graph(read(out/'graph/graph.json'))
    for _,data in graph.nodes(data=True):
        if data['type']=='Impact':
            data['name']=TRANSLATIONS[lang][data['impact_type']]
    ids=list(dict.fromkeys(n for row in rows for n in row['path']))[:45]
    selected=[(a,b) for row in rows for a,b in zip(row['path'],row['path'][1:])]
    # Module maps are extended once with stable values, never with per-user state.
    graph_ui.COLORS.setdefault('Impact','#879fbd')
    graph_ui.SHAPES.setdefault('Impact','ellipse')
    for language in TRANSLATIONS:
        graph_ui.TEXT[language].setdefault('Impact',TRANSLATIONS[language]['Impact'])
        graph_ui.TEXT[language].setdefault('REPORTS_IMPACT',TRANSLATIONS[language]['REPORTS_IMPACT'])
    return graph_ui.graph_html(graph,ids,lang,namespace,selected,rows[0]['cve'] if rows else None)
