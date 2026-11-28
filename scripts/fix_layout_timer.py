from pathlib import Path
p=Path('src/graph_ui.py');s=p.read_text(encoding='utf-8');s=s.replace("if(value)timer=setTimeout(()=>{setRunning(false);persist()},4000);", "if(value)timer=setTimeout(()=>{running=false;network.stopSimulation();network.setOptions({physics:{enabled:false}});document.getElementById('pause').textContent=texts.resume;status.textContent=texts.stable;if(!hadSaved)network.fit({animation:false});ready=true;persist()},2500);")
s=s.replace("network.once('stabilized',()=>{setRunning(false);if(!hadSaved)network.fit({animation:false});ready=true;persist()});", "// The bounded timer freezes simulation, including cases that never emit stabilized.")
p.write_text(s,encoding='utf-8')
