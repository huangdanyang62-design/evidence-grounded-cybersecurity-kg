"""Seeded source-only stratification before method runs or reference labels."""
import random
import re
from difflib import SequenceMatcher

from task2.common import canonical, save, sha256, table
from task2.extraction import PATTERNS

DEVELOPMENT = {'CVE-2026-20320', 'CVE-2026-124194', 'CVE-2026-123039', 'CVE-2026-114713',
               'CVE-2022-27926', 'CVE-2022-42948', 'CVE-2022-39197', 'CVE-2022-41082',
               'CVE-2022-27925', 'CVE-2022-37042'}
SEED = 20261128


def fingerprint(text):
    text = re.sub(r'CVE-\d{4}-\d{4,}', 'CVE', text)
    return ' '.join(re.findall(r'[a-z]+', text.casefold()))


def near_duplicate(a, b):
    return SequenceMatcher(None, a, b, autojunk=False).ratio() >= .82


def sample(records, out, source_sha256):
    out.mkdir(parents=True, exist_ok=True)
    pools = {}
    dev = [fingerprint(r['shortDescription']) for r in records if r['cveID'] in DEVELOPMENT]
    for index, record in enumerate(records):
        if record['cveID'] in DEVELOPMENT:
            continue
        text = record.get('shortDescription', '')
        features = [kind for kind, pattern in PATTERNS.items() if pattern.search(text)]
        if re.search(r'\b(?:CVE-\d{4}-\d{4,}|chain|combined|unclear|not confirmed)\b', text, re.I):
            stratum = 'context_or_chain'
        elif re.search(r'\b(?:unauthenticated|authenticated|without authentication)\b', text, re.I):
            stratum = 'authentication'
        else:
            stratum = features[0] if features else 'no_dictionary_hit'
        pools.setdefault(stratum, []).append((index, record))
    rng = random.Random(SEED)
    for pool in pools.values():
        rng.shuffle(pool)
    selected, prints, vendors = [], [], set()
    # Round-robin strata; prefer previously unseen vendors without exhausting a stratum.
    while len(selected) < 30 and any(pools.values()):
        for stratum, pool in sorted(pools.items()):
            if len(selected) == 30:
                break
            pool.sort(key=lambda pair: pair[1]['vendorProject'] in vendors)
            while pool:
                index, record = pool.pop(0)
                text = record['shortDescription']
                fp = fingerprint(text)
                if any(near_duplicate(fp, other) for other in dev + prints):
                    continue
                selected.append({'sample_id': f'T2-{len(selected)+1:03}', 'cve': record['cveID'],
                                 'record_index': index, 'stratum': stratum, 'original_text': text,
                                 'snapshot_sha256': source_sha256, 'source_record': record,
                                 'entities': [], 'relations': [], 'matches': [],
                                 'reviewer': '', 'review_date': '', 'status': 'Pending', 'notes': ''})
                prints.append(fp)
                vendors.add(record['vendorProject'])
                break
    if len(selected) != 30:
        raise ValueError('Insufficient distinct held-out passages')
    save(out / 'reference_template.json', {'schema_version': 'impact-v1', 'samples': selected})
    table(out / 'annotation_worksheet.csv', [{k: s[k] for k in ('sample_id','cve','stratum','original_text','entities','relations','matches','reviewer','review_date','status','notes')} for s in selected])
    save(out / 'approval.json', {'status': 'Pending', 'approved_by': '', 'date': '', 'sample_size': 30,
                                'reference_template_sha256': sha256(out / 'reference_template.json')})
    save(out / 'split_manifest.json', {'seed': SEED, 'size': len(selected), 'stratification': 'source keyword round-robin; prefer distinct vendors',
                                      'near_duplicate_threshold': .82, 'comparison': 'SequenceMatcher on letters with CVE IDs masked',
                                      'development_cves': sorted(DEVELOPMENT), 'evaluation_cves': [s['cve'] for s in selected],
                                      'reference_template_sha256': sha256(out / 'reference_template.json'),
                                      'rule_tuning_on_reference': False, 'distinct_vendors': len(vendors)})
    return selected
