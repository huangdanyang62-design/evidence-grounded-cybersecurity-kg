/* Real Chromium screenshots of the current, already executed experiment stage. */
const fs=require('fs');
const path=require('path');
const {chromium}=require(process.env.TASK2_PLAYWRIGHT);
const assert=require('assert');
const root=path.resolve(__dirname,'..');
const run=fs.readFileSync(path.join(root,'task2/latest_run.txt'),'utf8').trim();
const out=path.join(root,'results/task2',run);
const labels={input:'Input checks',protocol:'Extraction protocol',reference:'Human reference sample',baseline:'Baseline',context:'Context method',graph:'Extended graph',queries:'Q1–Q5 queries',evaluation:'Evaluation and errors',tests:'Automated tests'};
(async()=>{
 const stage=process.argv[2],caption=process.argv[3]||labels[stage];
 assert(labels[stage]);
 const browser=await chromium.launch({executablePath:'C:/Program Files/Google/Chrome/Application/chrome.exe',headless:true});
 const page=await browser.newPage({viewport:{width:1600,height:1100}});
 await page.goto('http://127.0.0.1:8772');
 await page.getByText('Text evidence and vulnerability impacts',{exact:true}).waitFor({timeout:60000});
 await page.getByText(labels[stage],{exact:true}).first().click();
 await page.waitForTimeout(1600);
 if(stage==='graph'){
   await page.waitForFunction(()=>document.querySelectorAll('iframe').length>0,{},{timeout:45000});
   for(let i=0;i<100;i++){
     const frame=page.frames().find(f=>f.url()==='about:srcdoc');
     if(frame && await frame.locator('#controls').count()){await frame.locator('canvas').waitFor();break;}
     await page.waitForTimeout(200);
   }
 }
 assert.equal(await page.locator('[data-testid="stException"]').count(),0);
 const now=new Date().toISOString();
 const file=`${now.replace(/[:.]/g,'-')}_${stage}_en.png`;
 await page.screenshot({path:path.join(out,'screenshots',file),fullPage:true});
 const item={file:'screenshots/'+file,captured_at_utc:now,run_id:run,stage,language:'en',caption,
  query_conditions:stage==='protocol'?'CVE-2022-41082':null,
  observation:'Actual Streamlit stage rendered without exception',
  limitation:'Static screenshot records the visible page only',
  result_files:{input:['metadata/input_check.json'],protocol:['task2/docs/PROTOCOL.md','task2/ontology.json'],reference:['evaluation/reference_template.json'],baseline:['extraction/baseline.json'],context:['extraction/context.json'],graph:['graph/statistics.json'],queries:['queries/Q4.json'],evaluation:['evaluation/evaluation_status.json'],tests:['tests/pytest.log']}[stage]};
 fs.appendFileSync(path.join(out,'screenshots/captures.jsonl'),JSON.stringify(item)+'\n');
 await browser.close();
 console.log(JSON.stringify(item));
})().catch(e=>{console.error(e);process.exit(1)});
