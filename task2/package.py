"""Assemble verified experiment assets and acceptance status from actual outputs."""
import csv
import io
import json
import shutil
import zipfile
from datetime import datetime,timezone
from pathlib import Path
import xml.etree.ElementTree as ET

from task2.common import ROOT, read, run_dir, save, sha256, table


def main():
    out=run_dir()
    assets=out/'report_assets'
    assets.mkdir(exist_ok=True)
    before=read(out/'metadata/task1_preservation.json')
    preservation={name:sha256(ROOT/name)==value for name,value in before.items()}
    assert all(preservation.values()),'Task 1 files changed'
    save(out/'metadata/task1_preservation_verified.json',{'passed':True,'files_checked':len(preservation),'files':preservation})
    stats=read(out/'graph/statistics.json')
    validation=read(out/'graph/validation.json')
    comparison=read(out/'queries/comparison.json')
    evaluation=read(out/'evaluation/evaluation_status.json')
    browser=read(out/'tests/browser_checks.json')
    suite=ET.parse(out/'tests/pytest.xml').getroot().find('testsuite')
    tests={k:suite.attrib[k] for k in ('tests','failures','errors','skipped','time')}
    assert tests['failures']==tests['errors']=='0' and browser['passed'] and validation['passed']
    save(assets/'measured_results.json',{'graph':stats,'queries':comparison,'tests':tests,
         'browser_checks':len(browser['checks']),'evaluation':evaluation})
    table(assets/'graph_counts.csv',[{'unit':'node','type':k,'count':v} for k,v in stats['entity_counts'].items()]+
          [{'unit':'relation','type':k,'count':v} for k,v in stats['relationship_counts'].items()])
    method_stats=[]
    for method in ('baseline','context'):
        method_stats.append(read(out/f'extraction/{method}.json')['statistics'])
    table(assets/'method_counts.csv',method_stats)
    table(assets/'query_counts.csv',[{'query':k,'before':comparison['before'].get(k,'unanswerable'),
                                     'after':v} for k,v in comparison['after'].items()])
    captures=[json.loads(line) for line in (out/'screenshots/captures.jsonl').read_text(encoding='utf-8').splitlines()]
    # Keep the capture history, including the early screenshot taken before the iframe had loaded.
    for c in captures:
        if c['file'].endswith('17-39-05-940Z_graph_en.png'):
            c['observation']='Early graph statistics capture; iframe had not finished loading'
            c['limitation']='Use later graph screenshots to illustrate the rendered network'
        if c['stage'].startswith('Q'):
            c['result_files']=['queries/'+c['stage'].split('_')[0]+'.json']
        elif c['stage'].startswith('graph'):
            c['result_files']=['graph/graph.json','tests/browser_checks.json']
        p=out/c['file']
        assert p.is_file()
        c['sha256']=sha256(p)
    from PIL import Image
    for c in captures:
        p=out/c['file']
        gray=assets/'figures'/(p.stem+'_grayscale.png')
        gray.parent.mkdir(exist_ok=True)
        with Image.open(p) as im:
            im.convert('L').save(gray)
        c['grayscale_file']=gray.relative_to(out).as_posix()
    table(out/'screenshot_index.csv',captures)
    table(assets/'figure_captions.csv',[{'figure':i+1,'file':c['file'],'caption':c['caption'],
                                       'limitation':c['limitation']} for i,c in enumerate(captures)])
    save(assets/'manual_corrections_audit.json',{'corrections':[],'status':'No manual corrections applied to machine outputs'})
    (assets/'ERROR_ANALYSIS_STATUS.txt').write_text(
        'Final false-positive / false-negative analysis is Pending human reference and teacher approval.\n'
        'extraction/matching_examples.json supplies real normalization and unresolved examples for inspection.\n'
        'Candidate differences alone do not establish correctness.\n',encoding='utf-8')
    commands=[read(p) for p in sorted((out/'metadata').glob('*.json')) if isinstance(read(p),dict) and 'command' in read(p)]
    save(assets/'experiment_commands.json',commands)
    run_metadata=read(out/'metadata/run.json')
    run_metadata.update(technical_status='Pass',evaluation_status=evaluation['status'],
                        last_packaged_at_utc=datetime.now(timezone.utc).isoformat(),
                        status='Pending human reference, teacher approval and final evaluation' if evaluation['status']=='Pending'
                        else 'Pending author submission and defense')
    save(out/'metadata/run.json',run_metadata)
    source_paths=[ROOT/'docs/Teacher_Task.pdf',ROOT.parent/'Huang_Danyang_KEV_Proposal_2026-11-17.pdf']
    for p in source_paths:
        (assets/'requirements').mkdir(exist_ok=True)
        shutil.copy2(p,assets/'requirements'/p.name)
    shutil.copy2(ROOT/'task2/docs/PROTOCOL.md',assets/'schema_and_methods.md')
    shutil.copy2(ROOT/'task2/docs/ANNOTATION_GUIDE_CN.md',assets/'annotation_instructions.md')
    (assets/'SOURCES.txt').write_text(
        'CISA KEV official catalog https://www.cisa.gov/known-exploited-vulnerabilities-catalog\n'
        'CISA-maintained data https://github.com/cisagov/kev-data\n'
        'Original file URLs and retrieval date are in metadata/source_manifest.json.\n'
        'Local frozen JSON, CSV and Schema hashes are in data/raw/snapshot_manifest.json.\n'
        'Impact vocabulary is project-defined impact-v1, not an imported ontology.\n',encoding='utf-8')
    rows=[
        ('Frozen source and original Task 1 files','Pass','metadata/input_check.json; metadata/task1_preservation_verified.json'),
        ('Impact protocol and normalization','Pass','task2/docs/PROTOCOL.md; task2/ontology.json; extraction/matching_examples.json'),
        ('Thirty isolated source passages','Pass','evaluation/reference_template.json; evaluation/split_manifest.json'),
        ('Teacher approval',evaluation.get('teacher_approval','Pending'),'evaluation/approval.json'),
        ('Human reference annotations',evaluation.get('human_reference','Pending'),'evaluation/reference_completed.json required'),
        ('Baseline and context extraction','Pass','extraction/baseline.json; extraction/context.json'),
        ('Connected graph, evidence, repeat import and reload','Pass','graph/validation.json; graph/reimport_check.json'),
        ('Q1-Q5, structured regression and saved results','Pass','queries/Q1.json through Q5.json; queries/comparison.json'),
        ('Final entity/relation metrics and reference-based error analysis',evaluation['status'],'evaluation/evaluation_status.json'),
        ('Automated regression','Pass',f"tests/pytest.xml; {tests['tests']} tests, {tests['failures']} failures"),
        ('Trilingual real browser checks','Pass',f"tests/browser_checks.json; {len(browser['checks'])} recorded checks"),
        ('Experiment screenshots and report assets','Pass','screenshot_index.csv; report_assets/'),
        ('Public GitHub submission and individual defense','Pending','Author approval, publication and defense required')]
    status='Pending human reference, teacher approval, final measured evaluation and submission'
    if evaluation['status']=='Pass':
        status='Pending author publication and individual defense'
    acceptance='# Task 2 final acceptance\n\nAuthor Huang Danyang. Run '+out.name+'.\n\nOverall status — '+status+'.\n\n'
    acceptance+='| Requirement | Status | Evidence |\n|---|---|---|\n'
    acceptance+=''.join('| '+name+' | '+state+' | '+evidence+' |\n' for name,state,evidence in rows)
    acceptance+='\nGraph results — '+str(stats['nodes'])+' nodes, '+str(stats['edges'])+' relations. All new Impact assertions are machine-extracted.\n'
    acceptance+='\nComplete the actual thirty-passage annotations and obtain teacher approval using task2/docs/ANNOTATION_GUIDE_CN.md. Then run python -m task2.run evaluate, inspect errors, recapture the evaluation page and rerun python -m task2.package.\n'
    acceptance+='\nThe full Task 2 submission remains incomplete while final human-reference evaluation is Pending.\n'
    (ROOT/'FINAL_TASK2_ACCEPTANCE.md').write_text(acceptance,encoding='utf-8')
    (assets/'FINAL_TASK2_ACCEPTANCE.md').write_text(acceptance,encoding='utf-8')
    matrix='# Task 2 requirement compliance matrix\n\nTeacher_Task.pdf Task 2 items 1–6, Evaluation and shared submission requirements.\n\n'
    matrix+='| Requirement | Status | Implementation | Evidence |\n|---|---|---|---|\n'
    implementations=[
        'task2/run.py; audit.py; existing src/kevkg.py',
        'task2/ontology.json; extraction.py; docs/PROTOCOL.md',
        'task2/sampling.py',
        'Author and teacher — task2/docs/ANNOTATION_GUIDE_CN.md',
        'Author — task2/docs/ANNOTATION_GUIDE_CN.md',
        'task2/extraction.py',
        'task2/pipeline.py',
        'task2/pipeline.py; audit.py',
        'task2/evaluate.py',
        'task2/tests/; task2/check.py; existing tests/',
        'task2/app.py; i18n.py; render.py; browser_test.cjs',
        'task2/capture.cjs; package.py',
        'Author publication and defense']
    for (name,state,evidence),implementation in zip(rows,implementations):
        matrix+='| '+name+' | '+state+' | '+implementation+' | '+evidence+' |\n'
    (ROOT/'task2/REQUIREMENT_COMPLIANCE_MATRIX.md').write_text(matrix,encoding='utf-8')
    (assets/'00_READ_ME_CN.txt').write_text(
        'Task 2 报告素材包。作者 Huang Danyang。\n'
        '先看 FINAL_TASK2_ACCEPTANCE.md、measured_results.json 和 figure_captions.csv。\n'
        '截图按实际实验过程保存，原始截图在 screenshots，灰度版在 report_assets/figures。\n'
        '人工参考与教授批准待完成，当前没有最终 P/R/F1 实验指标。\n'
        'tests 中的受控小样本仅用于验证算法与评分代码。\n'
        'Task 1 数据、已有测试、原始图谱和查询作为基线保留。\n'
        '扩展图谱保存了规则接受的候选关系，人工验证状态为 Pending。\n',encoding='utf-8-sig')
    files=set()
    for folder in (ROOT/'task2',out,ROOT/'src',ROOT/'tests',ROOT/'data/raw'):
        files.update(p for p in folder.rglob('*') if p.is_file() and '__pycache__' not in p.parts
                     and p.suffix not in ('.zip','.pyc') and p.name!='package_audit.json')
    for name in ('graph.json','statistics.json','validation.json','queries.json'):
        files.add(ROOT/'results/task1_full'/name)
    files.add(ROOT/'FINAL_TASK2_ACCEPTANCE.md')
    for pattern in ('requirements*.txt','README*.md','LICENSE'):
        files.update(ROOT.glob(pattern))
    manifest=[{'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha256(p)} for p in sorted(files)]
    package=ROOT/'Task2_Report_Materials_Huang_Danyang.zip'
    with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED) as z:
        for p in sorted(files):
            z.write(p,p.relative_to(ROOT))
        z.writestr('MANIFEST_SHA256.json',json.dumps(manifest,indent=2))
        z.writestr('00_START_HERE_CN.txt','Read results/task2/'+out.name+'/report_assets/00_READ_ME_CN.txt\n')
    with zipfile.ZipFile(package) as z:
        assert z.testzip() is None
        import hashlib
        for item in manifest:
            assert hashlib.sha256(z.read(item['path'])).hexdigest()==item['sha256']
    save(ROOT/'task2/package_audit.json',{'created_at_utc':datetime.now(timezone.utc).isoformat(),
         'archive':package.name,'files':len(manifest)+2,'bytes':package.stat().st_size,
         'archive_sha256':sha256(package),'crc_and_source_hashes_verified':True,'screenshots':len(captures)})
    print(read(ROOT/'task2/package_audit.json'))


if __name__=='__main__':
    main()
