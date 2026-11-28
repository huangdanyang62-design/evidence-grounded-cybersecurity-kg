from pathlib import Path
p=Path('src/app.py'); s=p.read_text(encoding='utf-8-sig'); s=s.replace("components.html(net.generate_html(),height=570,scrolling=True)","st.iframe(net.generate_html(),height=570)")
s=s.replace("use_container_width=True","width='stretch'").replace("st.slider('Neighborhood hops',1,3,2)","st.slider('Neighborhood hops',1,3,1)")
s=s.replace("st.dataframe(evidence)","st.dataframe([{k:canonical(v) if isinstance(v,(dict,list)) else str(v) for k,v in e.items()} for e in evidence])")
s=s.replace("st.dataframe(rows,width='stretch')","st.dataframe([{k:canonical(v) if isinstance(v,(dict,list)) else v for k,v in r.items()} for r in rows],width='stretch')")
p.write_text(s,encoding='utf-8')
