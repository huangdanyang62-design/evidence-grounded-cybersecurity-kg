const {chromium}=require('C:/Program Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1112-737-0_26.1112.737.0_x64__3k8sg7r9htsxt/dependencies/node/node_modules/playwright');
const fs=require('fs'), assert=require('assert');
(async()=>{
 const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true});
 try{
 const page=await browser.newPage({viewport:{width:1920,height:1080}});
 const dir='results/task1_full/ui_final';fs.mkdirSync(dir,{recursive:true});
 await page.goto('http://127.0.0.1:8769');
 await page.getByText('Graph explorer',{exact:true}).click();
 const search=page.getByRole('textbox',{name:'Search vendor, product, CVE or CWE'});
 await search.fill('CWE-502');await search.press('Enter');
 const hop=page.getByRole('slider',{name:'Neighborhood depth'});
 await hop.focus();await hop.press('End'); const limit=page.getByRole('slider',{name:'Maximum displayed nodes'});await limit.focus();for(let j=0;j<11;j++)await limit.press('ArrowRight');
 await page.locator('iframe').waitFor({timeout:30000});await page.waitForTimeout(3500);
 const f=page.frames().find(f=>f.url()==='about:srcdoc');
 await f.locator('canvas').scrollIntoViewIfNeeded();
 await f.locator('#reset').click();await f.locator('canvas').scrollIntoViewIfNeeded();
 const start=await f.evaluate(()=>({pos:network.getPositions(),scale:network.getScale(),selected:network.getSelectedNodes()}));
 const point=await f.evaluate(()=>network.canvasToDOM(network.getPositions(['CWE-502'])['CWE-502']));
 const box=await f.locator('canvas').boundingBox();
 assert(point.x+200<box.width);
 await page.screenshot({path:dir+'/cwe502_before.png'});
 await page.mouse.move(box.x+point.x,box.y+point.y);
 await page.mouse.down();console.log('down',point);
 const samples=[];
 for(let step=1;step<=10;step++){
   await page.mouse.move(box.x+point.x+20*step,box.y+point.y);
   await page.waitForTimeout(32);
   samples.push(await f.evaluate(()=>network.getPositions()));console.log('sample',step);
 }
 await page.waitForTimeout(250);
 const during=await f.evaluate(()=>network.getPositions());
 await page.mouse.up();console.log('up'); const cdp=await page.context().newCDPSession(page); const shot=await cdp.send('Page.captureScreenshot',{format:'png'});fs.writeFileSync(dir+'/cwe502_dragging.png',Buffer.from(shot.data,'base64'));
 await f.waitForFunction(()=>!running);
 const after=await f.evaluate(()=>network.getPositions());
 const groups=await f.evaluate(()=>{const one=network.getConnectedNodes('CWE-502');return {one,two:[...new Set(one.flatMap(n=>network.getConnectedNodes(n)))].filter(n=>n!=='CWE-502'&&!one.includes(n))}});
 const shift=(id)=>Math.hypot(during[id].x-start.pos[id].x,during[id].y-start.pos[id].y);
 const average=ids=>ids.reduce((sum,id)=>sum+shift(id),0)/ids.length;
 console.log({center:shift('CWE-502'),one:average(groups.one),two:average(groups.two),counts:[groups.one.length,groups.two.length],box});assert.equal(start.selected[0],'CWE-502');assert(average(groups.one)>average(groups.two));assert(average(groups.two)>3);
 assert.equal(await f.evaluate(()=>network.getScale()),start.scale);
 await page.screenshot({path:dir+'/cwe502_settled.png'});
 await f.locator('#reset').click();await f.locator('canvas').scrollIntoViewIfNeeded();
 const cropped=await f.evaluate(()=>{const c=document.querySelector('canvas');return Object.entries(network.getPositions()).filter(([,p])=>{const d=network.canvasToDOM(p);return d.x<12||d.y<12||d.x>c.clientWidth-12||d.y>c.clientHeight-12}).map(([id])=>id)});
 assert.deepEqual(cropped,[]);
 fs.writeFileSync(dir+'/cwe502_motion.json',JSON.stringify({drag_pixels:200,nodes:Object.keys(after).length,mean_first_hop:average(groups.one),mean_second_hop:average(groups.two),start,samples,during,after,cropped},null,2));
 console.log({nodes:Object.keys(after).length,first:average(groups.one),second:average(groups.two)});
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});






