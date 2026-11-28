"""Paths and deterministic artifact serialization."""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / '.deps'))
sys.path.insert(0, str(ROOT / 'src'))
from kevkg import canonical, save, table


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_dir():
    name = (ROOT / 'task2/latest_run.txt').read_text(encoding='utf-8').strip()
    return ROOT / 'results/task2' / name


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))
