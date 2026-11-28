const {chromium}=require('C:/Program Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1112-737-0_26.1112.737.0_x64__3k8sg7r9htsxt/dependencies/node/node_modules/playwright');
const fs=require('fs'); const assert=require('assert');
(async()=>{const b=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true});const p=await b.newPage({viewport:{width:1440,height:1080}});const errors=[];p.on('pageerror',e=>errors.push(String(e)));const report={checks:[],timings:[],errors};const dir='results/task1_full/ui_final';fs.mkdirSync(dir,{recursive:true});
const labels={en:['English','Dashboard','Graph explorer','Q1–Q3 queries','Source evidence','Data quality'],zh:['中文','数据概览','图谱探索','Q1–Q3 查询','来源证据','数据质量'],ru:['Русский','Обзор данных','Исследование графа','Запросы Q1–Q3','Исходные данные','Качество данных']};
await p.goto('http://127.0.0.1:8769');await p.getByText('295',{exact:true}).first().waitFor({timeout:60000});
async function choose(text){await p.getByText(text,{exact:true}).first().click();await p.waitForTimeout(700);assert.equal(await p.locator('[data-testid="stException"]').count(),0)}
async function frame(){for(let i=0;i<40;i++){let f=p.frames().find(f=>f.url()==='about:srcdoc');if(f&&await f.locator('#controls').count())return f;await p.waitForTimeout(200)}throw Error('graph missing')}
for(const [lang,ls] of Object.entries(labels)){
await choose(ls[0]);
for(let i=1;i<=5;i++){const start=Date.now();await choose(ls[i]);if(i===2){const f=await frame();await f.locator('#status').getByText(lang==='en'?'Layout is stable':lang==='zh'?'布局已稳定':'Раскладка стабилизирована',{exact:true}).waitFor({timeout:15000});}
if(i===3){for(const q of ['Q1','Q2','Q3']){await choose(q);await p.waitForTimeout(600);await p.screenshot({path:`${dir}/${lang}_${q}.png`,fullPage:true});report.checks.push(lang+' '+q)}}
await p.screenshot({path:`${dir}/${lang}_${['','dashboard','graph','queries','evidence','quality'][i]}.png`,fullPage:true});report.timings.push({lang,page:i,milliseconds:Date.now()-start});report.checks.push(lang+' page '+i);assert(!(await p.locator('body').innerText()).includes('DeltaGenerator'));assert(!(await p.locator('body').innerText()).includes('\ufffd'));
const overflow=await p.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+2);assert(!overflow,'horizontal page overflow '+lang);}
}
await choose('English');await choose('Graph explorer');let f=await frame();await p.waitForTimeout(4500);
const id='CVE-2022-41082';await f.locator('canvas').scrollIntoViewIfNeeded();let iframeBox=await f.locator('canvas').boundingBox();let point=await f.evaluate(id=>network.canvasToDOM(network.getPositions([id])[id]),id);
await p.mouse.click(iframeBox.x+point.x,iframeBox.y+point.y);await f.locator('#detail h3').waitFor();assert((await f.locator('#detail').innerText()).includes(id));report.checks.push('actual node click opens properties and evidence');
await f.getByRole('button',{name:'Pin selected node',exact:true}).click();assert(await f.evaluate(id=>nodes.get(id).fixed.x,id));report.checks.push('pin selected node');
const fixedBefore=await f.evaluate(id=>network.getPositions([id])[id],id);
const adjacent=await f.evaluate(id=>network.getConnectedNodes(id)[0],id);
const box=await f.locator('canvas').boundingBox();
const adjacentPoint=await f.evaluate(id=>network.canvasToDOM(network.getPositions([id])[id]),adjacent);
await p.mouse.move(box.x+adjacentPoint.x,box.y+adjacentPoint.y);
await p.mouse.down();
await p.mouse.move(box.x+adjacentPoint.x+45,box.y+adjacentPoint.y+25,{steps:10});
await p.mouse.up();
await f.waitForFunction(()=>!running);
assert.deepEqual(await f.evaluate(id=>network.getPositions([id])[id],id),fixedBefore);
report.checks.push('pinned node stays fixed during adjacent drag');
await f.evaluate(id=>show(id),id);
await f.getByRole('button',{name:'Unpin selected node',exact:true}).click();assert(!(await f.evaluate(id=>nodes.get(id).fixed,id)));report.checks.push('unpin selected node');
iframeBox=await f.locator('canvas').boundingBox();point=await f.evaluate(id=>network.canvasToDOM(network.getPositions([id])[id]),id);const before=await f.evaluate(id=>network.getPositions([id])[id],id);
await p.mouse.move(iframeBox.x+point.x,iframeBox.y+point.y);await p.mouse.down();await p.mouse.move(iframeBox.x+point.x+65,iframeBox.y+point.y+30,{steps:12});const follower=await f.evaluate(id=>network.getConnectedNodes(id)[0],id);
const startFollower=await f.evaluate(id=>gesture.followers.get(id).x0,follower);
await p.waitForTimeout(300);
const during=await f.evaluate(id=>network.getPositions([id])[id].x,follower);
assert(Math.abs(during-startFollower)>5);
await p.screenshot({path:dir+'/spring_during.png'});
await p.mouse.up();
await f.waitForFunction(()=>!running);
await p.screenshot({path:dir+'/spring_settled.png'});
report.checks.push('spring follower displacement '+Math.abs(during-startFollower)+' graph units; settled');
const after=await f.evaluate(id=>network.getPositions([id])[id],id);assert(Math.abs(after.x-before.x)>5);report.checks.push('actual node drag');
await p.mouse.wheel(0,-250);await p.waitForTimeout(500);const scale=await f.evaluate(()=>network.getScale());const position=await f.evaluate(id=>network.getPositions([id])[id],id);
await choose('Русский');f=await frame();await p.waitForTimeout(1000);assert((await f.locator('#detail').innerText()).includes(id));assert(Math.abs((await f.evaluate(()=>network.getScale()))-scale)<0.02);const restored=await f.evaluate(id=>network.getPositions([id])[id],id);assert(Math.abs(restored.x-position.x)<2);report.checks.push('language change retains selected node, zoom and dragged position');
await f.getByRole('button',{name:'Приостановить раскладку',exact:true}).click();await f.getByRole('button',{name:'Продолжить раскладку',exact:true}).click();report.checks.push('resume and pause layout');await f.getByRole('button',{name:'Сбросить вид',exact:true}).click();report.checks.push('reset view');
await choose('English');await choose('Q1–Q3 queries');await choose('Q1');f=await frame();assert(await f.evaluate(()=>edges.get().some(e=>e.width===4)));report.checks.push('query path edges highlighted');
await p.setViewportSize({width:1920,height:1080});await choose('Dashboard');await p.screenshot({path:dir+'/en_dashboard_1920.png',fullPage:true});await p.setViewportSize({width:1366,height:768});await choose('Русский');await p.screenshot({path:dir+'/ru_dashboard_1366.png',fullPage:true});assert(!(await p.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+2)));report.checks.push('1920 and 1366 viewport layouts');
fs.writeFileSync(dir+'/browser_checks.json',JSON.stringify(report,null,2));await b.close();assert.equal(errors.length,0);console.log(JSON.stringify(report));})().catch(e=>{console.error(e);process.exit(1)});




