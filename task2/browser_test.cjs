/* Actual browser interactions on the frozen Task 2 experiment, with time-stamped captures. */
const fs=require('fs');
const path=require('path');
const assert=require('assert');
const {chromium}=require(process.env.TASK2_PLAYWRIGHT);
const root=path.resolve(__dirname,'..');
const run=fs.readFileSync(path.join(root,'task2/latest_run.txt'),'utf8').trim();
const out=path.join(root,'results/task2',run);
const words={
 en:{language:'English',title:'Text evidence and vulnerability impacts',graph:'Extended graph',queries:'Q1–Q5 queries',context:'Context method',evaluation:'Evaluation and errors',tests:'Automated tests',cve:'Select CVE',impact:'Impact type',filter:'Remote code execution'},
 zh:{language:'中文',title:'文本证据与漏洞影响',graph:'扩展图谱',queries:'Q1–Q5 查询',context:'上下文改进',evaluation:'评估与错误分析',tests:'自动化测试',cve:'选择 CVE',impact:'影响类型',filter:'远程代码执行'},
 ru:{language:'Русский',title:'Текстовые доказательства и последствия уязвимостей',graph:'Расширенный граф',queries:'Запросы Q1–Q5',context:'Контекстный метод',evaluation:'Оценка и ошибки',tests:'Автоматизированные тесты',cve:'Выберите CVE',impact:'Тип последствия',filter:'Удалённое выполнение кода'}
};
(async()=>{
 const started=new Date().toISOString();
 const b=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true});
 const p=await b.newPage({viewport:{width:1600,height:1100},acceptDownloads:true});
 const checks=[],errors=[],captures=[];
 p.on('pageerror',e=>errors.push(String(e)));
 await p.goto('http://127.0.0.1:8772');
 await p.getByText(words.en.title,{exact:true}).waitFor({timeout:60000});
 async function choose(label){
  await p.getByText(label,{exact:true}).first().click();
  await p.waitForTimeout(1000);
  assert.equal(await p.locator('[data-testid="stException"]').count(),0);
 }
 async function capture(lang,stage,conditions){
  const now=new Date().toISOString();
  const file=now.replace(/[:.]/g,'-')+'_'+lang+'_'+stage+'.png';
  await p.screenshot({path:path.join(out,'screenshots',file),fullPage:true});
  const item={file:'screenshots/'+file,captured_at_utc:now,run_id:run,stage,language:lang,
   caption:`Actual ${stage} view in ${lang}`,query_conditions:conditions||null,
   observation:'Browser interaction completed without application exception',
   limitation:'Static capture; graph motion checks are separately recorded',
   result_files:stage.startsWith('Q')?[`queries/${stage}.json`]:stage==='graph'?['graph/graph.json']:['extraction/context.json']};
  captures.push(item);fs.appendFileSync(path.join(out,'screenshots/captures.jsonl'),JSON.stringify(item)+'\n');
 }
 async function frame(){
  for(let i=0;i<150;i++){
   const f=p.frames().find(f=>f.url()==='about:srcdoc');
   if(f&&await f.locator('#controls').count()){await f.locator('canvas').waitFor();return f;}
   await p.waitForTimeout(200);
  }
  throw Error('graph iframe did not render');
 }
 let state;
 for(const lang of ['en','zh','ru']){
  const w=words[lang];
  await choose(w.language);
  await choose(w.context);
  await p.getByText(w.title,{exact:true}).waitFor();
  const combo=p.getByRole('combobox',{name:w.cve,exact:true});
  await combo.click();await p.getByRole('option',{name:'CVE-2022-41082',exact:true}).click();
  await p.waitForTimeout(600);
  assert(await p.locator('mark').count()>0);
  assert((await p.locator('mark').first().innerText()).toLowerCase().includes('remote code execution'));
  await capture(lang,'context','CVE-2022-41082');
  checks.push(lang+' context evidence highlights exact original RCE text');
  await choose(w.queries);
  for(const q of ['Q1','Q2','Q3','Q4','Q5']){
   await choose(q);
   if(q==='Q4'||q==='Q5'){
    const metric=p.locator('[data-testid="stMetricValue"]').first();
    await metric.waitFor();
    assert(Number((await metric.innerText()).replace(/,/g,''))>0);
    await capture(lang,q,{impact:'*',cve:'selected row'});
    await p.locator('mark').first().scrollIntoViewIfNeeded();
    await capture(lang,q+'_evidence',{impact:'*',cve:await p.getByRole('combobox',{name:w.cve,exact:true}).inputValue()});
   }
   checks.push(lang+' '+q+' results rendered');
  }
  await choose('Q4');
  const filter=p.getByRole('combobox',{name:w.impact,exact:true});
  await filter.click();await p.getByRole('option',{name:w.filter,exact:true}).click();
  await p.waitForTimeout(600);
  const reduced=Number((await p.locator('[data-testid="stMetricValue"]').first().innerText()).replace(/,/g,''));
  assert(reduced>0&&reduced<1293);
  checks.push(lang+' impact filter reduces Q4 rows');
  await filter.click();await p.getByRole('option',{name:lang==='en'?'All':lang==='zh'?'全部':'Все',exact:true}).click();
  await choose(w.graph);
  const cveselect=p.getByRole('combobox',{name:w.cve,exact:true});
  await cveselect.click();await p.getByRole('option',{name:'CVE-2022-41082',exact:true}).click();
  let f=await frame();
  await f.waitForFunction(()=>typeof network!=='undefined' && typeof nodes!=='undefined');
  await f.locator('canvas').scrollIntoViewIfNeeded();
  assert(await f.evaluate(()=>nodes.get().some(n=>n.id==='impact:RCE')));
  assert(await f.evaluate(()=>edges.get().some(e=>e.width===4)));
  if(lang==='en'){
   const canvas=await f.locator('canvas').boundingBox();
   const point=await f.evaluate(()=>network.canvasToDOM(network.getPositions(['CVE-2022-41082'])['CVE-2022-41082']));
   await p.mouse.click(canvas.x+point.x,canvas.y+point.y);
   await f.locator('#detail h3').waitFor();
   const before=await f.evaluate(()=>network.getPositions(['CVE-2022-41082'])['CVE-2022-41082']);
   await p.mouse.move(canvas.x+point.x,canvas.y+point.y);await p.mouse.down();
   await p.mouse.move(canvas.x+point.x+65,canvas.y+point.y+25,{steps:12});
   const during=await f.evaluate(()=>network.getPositions(['CVE-2022-41082'])['CVE-2022-41082']);
   await capture(lang,'graph_dragging','CVE-2022-41082; 65px horizontal drag');
   await p.mouse.up();
   await f.waitForFunction(()=>typeof running==='undefined'||!running,{},{timeout:15000});
   const after=await f.evaluate(()=>network.getPositions(['CVE-2022-41082'])['CVE-2022-41082']);
   assert(Math.hypot(after.x-before.x,after.y-before.y)>5);
   state={before,during,after};checks.push('actual graph node click, drag, settle and highlighted directed query edges');
   await f.getByRole('button',{name:'Pin selected node',exact:true}).click();
   assert(await f.evaluate(()=>nodes.get('CVE-2022-41082').fixed.x));
   await f.getByRole('button',{name:'Unpin selected node',exact:true}).click();
   checks.push('Impact graph pin and unpin');
  }
  await capture(lang,'graph','CVE-2022-41082');
  checks.push(lang+' bounded real extended graph');
  await choose(w.evaluation);await capture(lang,'evaluation','human reference Pending');
  const body=await p.locator('body').innerText();
  assert(!body.includes('\ufffd')&&!body.includes('DeltaGenerator'));
  assert(!await p.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+2));
 }
 await choose('English');await choose(words.en.queries);await choose('Q5');
 const downloadPromise=p.waitForEvent('download');
 await p.getByRole('button',{name:'Download full JSON',exact:true}).click();
 const download=await downloadPromise;
 const dest=path.join(out,'queries/browser_download_Q5.json');await download.saveAs(dest);
 assert.deepEqual(JSON.parse(fs.readFileSync(dest,'utf8')),JSON.parse(fs.readFileSync(path.join(out,'queries/Q5.json'),'utf8')));
 checks.push('downloaded Q5 JSON exactly equals saved experimental result');
 await choose(words.en.context);
 await choose('Русский');
 assert((await p.getByRole('combobox',{name:words.ru.cve,exact:true}).inputValue()).includes('CVE-2022-41082'));
 checks.push('language switching preserves selected CVE and current context page');
 await p.setViewportSize({width:1366,height:768});await capture('ru','laptop','1366x768');
 assert(!await p.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+2));
 fs.writeFileSync(path.join(out,'tests/browser_checks.json'),JSON.stringify({started_at_utc:started,finished_at_utc:new Date().toISOString(),checks,errors,graph_coordinates:state,captures,passed:errors.length===0},null,2));
 await b.close();assert.equal(errors.length,0);
 console.log(JSON.stringify({checks:checks.length,errors,screenshots:captures.length,graph_coordinates:state}));
})().catch(e=>{console.error(e);process.exit(1)});
