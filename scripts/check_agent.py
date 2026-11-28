import json,urllib.request
base='http://127.0.0.1:8765'
spec=json.load(urllib.request.urlopen(base+'/_stcore/agent/openapi.json'));print(json.dumps({'info':spec['info'],'paths':list(spec['paths'])},ensure_ascii=True))
req=urllib.request.Request(base+'/_stcore/agent/interact',data=b'{}',headers={'Content-Type':'application/json'})
r=json.load(urllib.request.urlopen(req));open('results/task1_full/agent_initial.json','w',encoding='utf-8').write(json.dumps(r,ensure_ascii=False,indent=2));print(r['status']);print(r.get('actions'))
