from pathlib import Path
p=Path('scripts/generate_report.py');s=p.read_text(encoding='utf-8-sig').replace('24 passing tests','31 passing tests')
s=s.replace('The Python Streamlit interface provides Dashboard, Graph Explorer, Q1-Q3 Query Explorer, Source Evidence and Data Quality tabs.', 'The upgraded Python Streamlit interface provides Dashboard, Graph Explorer, Q1-Q3 queries, Source Evidence and Data Quality views in Simplified Chinese, English and Russian, using a centralized translation dictionary. Official source values remain unchanged. Session-persistent widget keys preserve filters and selections. The force-directed graph supports dragging, zooming, pinning, pause/resume, node evidence and highlighted query paths. Browser session storage preserves subgraph interaction state.')
s=s.replace('Neighborhood display is bounded to 100 nodes','Neighborhood display defaults to 45 nodes and is bounded to 150 nodes; above 80 nodes it starts static')
p.write_text(s,encoding='utf-8')
