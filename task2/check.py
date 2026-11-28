"""Run regression tests with exact stdout, JUnit and command provenance."""
import os
import subprocess
import sys
import time
from datetime import datetime,timezone

from task2.common import ROOT, run_dir, save, sha256


def main():
    out=run_dir()
    command=[sys.executable,'-u','-m','pytest','tests','task2/tests','-q',
             '--junitxml='+str(out/'tests/pytest.xml')]
    started=datetime.now(timezone.utc)
    tick=time.perf_counter()
    env=dict(os.environ,PYTHONPATH=str(ROOT/'.deps'))
    with (out/'tests/pytest.log').open('w',encoding='utf-8') as logfile:
        result=subprocess.run(command,cwd=ROOT,env=env,stdout=logfile,stderr=subprocess.STDOUT)
    save(out/'metadata/test_command.json',{'command':command,'started_at_utc':started.isoformat(),
         'finished_at_utc':datetime.now(timezone.utc).isoformat(),'elapsed_seconds':time.perf_counter()-tick,
         'exit_code':result.returncode,'input_sha256':sha256(ROOT/'data/raw/known_exploited_vulnerabilities.json'),
         'sources':{p.relative_to(ROOT).as_posix():sha256(p) for p in (ROOT/'task2').rglob('*.py')},
         'output_files':['tests/pytest.log','tests/pytest.xml']})
    print((out/'tests/pytest.log').read_text(encoding='utf-8'))
    sys.exit(result.returncode)


if __name__=='__main__':
    main()
