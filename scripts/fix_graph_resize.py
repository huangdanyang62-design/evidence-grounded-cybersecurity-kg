from pathlib import Path
p=Path('src/app.py');s=p.read_text(encoding='utf-8');s=s.replace("st.iframe(net.generate_html(),height=570)","""html=net.generate_html()
    html=html.replace('</body>', '''<script>
let previousWidth=0;
setInterval(function(){let width=document.getElementById('mynetwork').clientWidth;
if(width>0 && width!==previousWidth){previousWidth=width;network.redraw();network.fit({animation:false});}},350);
</script></body>''')
    st.iframe(html,height=570)""");p.write_text(s,encoding='utf-8')
