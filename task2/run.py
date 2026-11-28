"""Offline stage commands. Each invocation creates a timestamped execution record."""
import argparse
import hashlib
import json
import platform
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from task2.common import ROOT, read, run_dir, save, sha256, table
from task2.extraction import extract_all


def prepare(out):
    from kevkg import load_records
    raw = ROOT / 'data/raw'
    manifest = read(raw / 'snapshot_manifest.json')
    checks = {name: sha256(raw/name) == meta['sha256'] for name,meta in manifest['files'].items()}
    records = load_records(raw/'known_exploited_vulnerabilities.json')
    csv_records = load_records(raw/'known_exploited_vulnerabilities.csv')
    assert all(checks.values())
    assert {r['cveID']:r for r in records} == {r['cveID']:r for r in csv_records}
    assert len({r['cveID'] for r in records}) == len(records)
    save(out/'metadata/input_check.json', {'records':len(records),'catalog_version':manifest['catalogVersion'],
         'sha256_matches':checks,'csv_json_field_equality':True,'unique_cves':True,
         'snapshot_sha256':sha256(raw/'known_exploited_vulnerabilities.json')})
    save(out/'metadata/source_manifest.json',manifest)
    save(out/'metadata/environment.json',{'python':sys.version,'platform':platform.platform(),
         'extraction':'deterministic local rules; no inference API calls',
         'assistant':'OpenAI Codex; exact model identifier unavailable to runtime'})
    print('Frozen input verified:',len(records),'records, all three SHA-256 values matched.')


def execute(stage, out):
    raw = ROOT/'data/raw/known_exploited_vulnerabilities.json'
    manifest = read(raw.parent/'snapshot_manifest.json')
    records = read(raw)['vulnerabilities']
    source_hash = sha256(raw)
    url = manifest['files'][raw.name]['url']
    if stage == 'prepare':
        prepare(out)
    elif stage == 'sample':
        from task2.sampling import sample
        if (out/'evaluation/reference_template.json').exists():
            raise ValueError('Reference already frozen. Reuse it or start a separate run.')
        selected = sample(records,out/'evaluation',source_hash)
        print('Frozen held-out sample:',len(selected),'passages; human annotations Pending.')
    elif stage in ('baseline','context'):
        if not (out/'evaluation/split_manifest.json').exists():
            raise ValueError('Freeze sampling and protocol before extraction.')
        start = time.perf_counter()
        candidates, statistics = extract_all(records,source_hash,url,stage)
        statistics['elapsed_seconds'] = time.perf_counter()-start
        save(out/f'extraction/{stage}.json',{'statistics':statistics,'candidates':candidates})
        table(out/f'extraction/{stage}.csv',candidates)
        print(json.dumps(statistics,indent=2))
    elif stage == 'build':
        from task2.pipeline import build_extension
        build_extension(out)
    elif stage == 'evaluate':
        from task2.evaluate import evaluate_files
        evaluate_files(out)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('stage',choices=['prepare','sample','baseline','context','build','evaluate'])
    parser.add_argument('--new-run',action='store_true',help='Create a fresh isolated run; valid only with prepare')
    args=parser.parse_args()
    if args.new_run:
        if args.stage!='prepare':
            parser.error('--new-run requires prepare')
        name=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        fresh=ROOT/'results/task2'/name
        for folder in ('metadata','extraction','graph','queries','evaluation','tests','logs','screenshots','report_assets'):
            (fresh/folder).mkdir(parents=True)
        (ROOT/'task2/latest_run.txt').write_text(name,encoding='utf-8')
        preserved={p.relative_to(ROOT).as_posix():sha256(p) for folder in ('src','tests','data/raw')
                   for p in (ROOT/folder).rglob('*') if p.is_file() and p.suffix!='.pyc'}
        preserved['docs/manual_source_check_Huang_Danyang_CONFIRMED.csv']=sha256(ROOT/'docs/manual_source_check_Huang_Danyang_CONFIRMED.csv')
        save(fresh/'metadata/task1_preservation.json',preserved)
        save(fresh/'metadata/run.json',{'run_id':name,'started_at_utc':datetime.now(timezone.utc).isoformat(),
                                      'author':'Huang Danyang','status':'In progress'})
    out=run_dir()
    started=datetime.now(timezone.utc)
    start=time.perf_counter()
    status=0
    try:
        execute(args.stage,out)
    except Exception:
        status=1
        traceback.print_exc()
    finally:
        sources={p.relative_to(ROOT).as_posix():sha256(p) for p in (ROOT/'task2').rglob('*')
                 if p.suffix in ('.py','.json','.md') and '__pycache__' not in p.parts}
        record={'command':[sys.executable,*sys.argv], 'started_at_utc':started.isoformat(),
                'finished_at_utc':datetime.now(timezone.utc).isoformat(), 'exit_code':status,
                'elapsed_seconds':time.perf_counter()-start,'source_sha256':sources,
                'input_sha256':sha256(ROOT/'data/raw/known_exploited_vulnerabilities.json'),
                'output_directory':out.relative_to(ROOT).as_posix(),
                'output_files':sorted(p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file())}
        save(out/'metadata'/f'{started.strftime("%Y%m%dT%H%M%S%f")}_{args.stage}.json',record)
    sys.exit(status)


if __name__=='__main__':
    main()
