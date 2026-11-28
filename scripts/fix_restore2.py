from pathlib import Path
p=Path('src/graph_ui.py');s=p.read_text(encoding='utf-8');s=s.replace("'iterations':160,'fit':True","'iterations':160,'fit':False")
s=s.replace("setRunning(saved.running===true);if(saved.selected", "Object.entries(saved.positions||{}).forEach(([id,p])=>{if(facts[id])network.moveNode(id,p.x,p.y)});setRunning(false);if(saved.selected")
s=s.replace("window.addEventListener('pagehide',persist);", "// Persist only on explicit interactions, before iframe teardown changes dimensions.")
p.write_text(s,encoding='utf-8')
