from pathlib import Path
p=Path('src/graph_ui.py');s=p.read_text(encoding='utf-8-sig');s=s.replace("function persist(){sessionStorage", "let ready=false; const hadSaved=!!saved;\nfunction persist(){if(!ready)return;sessionStorage")
s=s.replace("network.once('stabilized',()=>{setRunning(false);persist()});", "network.once('stabilized',()=>{setRunning(false);if(!hadSaved)network.fit({animation:false});ready=true;persist()});")
s=s.replace("saved=null}else network.fit({animation:false});", "saved=null;ready=true}else {network.fit({animation:false});ready=true;}")
p.write_text(s,encoding='utf-8')
