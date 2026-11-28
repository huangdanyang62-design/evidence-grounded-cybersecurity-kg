"""Dictionary baseline and a controlled context-eligibility change.

Offsets always index the unchanged Python Unicode shortDescription string.
"""
import hashlib
import re
from collections import Counter

from task2.common import ROOT, canonical, read, sha256

ONTOLOGY = read(ROOT / 'task2/ontology.json')
PATTERNS = {key: re.compile(value['pattern'], re.I) for key, value in ONTOLOGY['types'].items()}
METHODS = {'baseline': 'dictionary-v1', 'context': 'dictionary-context-v1'}
AUTH = re.compile(r'\b(?:unauthenticated|authenticated|without authentication|without requiring authentication|requires authentication)\b', re.I)
MODAL = re.compile(r'\b(?:could|may|might|potential(?:ly)?)\b', re.I)
CONDITION = re.compile(r'\b(?:if|when|requires?|combined|chained|in conjunction)\b', re.I)
UNCERTAIN = re.compile(r'\b(?:not confirmed|unclear|unknown whether|unconfirmed|no evidence)\b', re.I)
NEGATION = re.compile(r'\b(?:not|never|cannot|does not|do not|no)\b', re.I)
CHAIN = re.compile(r'\b(?:chain(?:ed|ing)?|combined with|in conjunction with)\b', re.I)


def passages(text):
    """Yield nonempty sentence-like passages and exact half-open offsets."""
    start = 0
    for match in re.finditer(r'(?<=[.!?])\s+', text):
        if text[start:match.start()].strip():
            yield start, match.start(), text[start:match.start()]
        start = match.end()
    if text[start:].strip():
        yield start, len(text), text[start:]


def qualifier_matches(pattern, text, offset):
    return [{'text': m.group(), 'start': offset + m.start(), 'end': offset + m.end()}
            for m in pattern.finditer(text)]


def context_features(passage, offset, mention_start):
    auth = qualifier_matches(AUTH, passage, offset)
    values = {'unauthenticated' if 'unauthenticated' in a['text'].lower() or a['text'].lower().startswith('without')
              else 'authenticated' for a in auth}
    authentication = next(iter(values)) if len(values) == 1 else 'unspecified'
    prefix = passage[max(0, mention_start - 85):mention_start]
    # "not only" is not treated as denial. Remaining errors are retained for evaluation.
    negated = bool(NEGATION.search(re.sub(r'\bnot only\b', '', prefix, flags=re.I)))
    return {'authentication': authentication, 'authentication_evidence': auth,
            'authentication_ambiguous': len(values) > 1,
            'modality': qualifier_matches(MODAL, passage, offset),
            'conditions': qualifier_matches(CONDITION, passage, offset),
            'negated': negated, 'uncertain': bool(UNCERTAIN.search(passage)),
            'chain_dependency': bool(CHAIN.search(passage))}


def extract_record(record, index, snapshot_sha256, source_url, method='context'):
    if method not in METHODS:
        raise ValueError('Unsupported extraction method')
    text = record.get('shortDescription')
    if not isinstance(text, str) or not text.strip():
        return [], [{'cve': record['cveID'], 'reason': 'missing or non-text shortDescription'}]
    candidates = []
    for pstart, pend, passage in passages(text):
        found = [(kind, m) for kind, pattern in PATTERNS.items() for m in pattern.finditer(passage)]
        remote_spans = [(m.start(), m.end()) for kind, m in found if kind == 'RCE']
        for kind, match in sorted(found, key=lambda item: (item[1].start(), item[0])):
            if kind == 'CODE_EXECUTION' and any(a <= match.start() and match.end() <= b for a, b in remote_spans):
                continue
            features = context_features(passage, pstart, match.start())
            others = sorted(set(re.findall(r'CVE-\d{4}-\d{4,}', passage)) - {record['cveID']})
            decision, reason = 'accepted', 'literal in-schema mention'
            if method == 'context':
                if features['uncertain']:
                    decision, reason = 'unresolved', 'explicit uncertainty requires human scope decision'
                elif features['negated']:
                    decision, reason = 'rejected', 'nearby negation'
                elif others or features['chain_dependency']:
                    decision, reason = 'unresolved', 'other-CVE or chain-dependent attribution'
                elif features['authentication_ambiguous']:
                    decision, reason = 'unresolved', 'authentication scope ambiguous'
            start, end = pstart + match.start(), pstart + match.end()
            evidence = {'cve': record['cveID'], 'field': 'shortDescription',
                        'pointer': f'/vulnerabilities/{index}/shortDescription',
                        'snapshot_sha256': snapshot_sha256, 'source_url': source_url,
                        'original_text': text, 'passage': passage,
                        'passage_start': pstart, 'passage_end': pend,
                        'start': start, 'end': end, 'mention': text[start:end],
                        'impact_type': kind, 'impact_id': 'impact:' + kind,
                        'canonical_match': 'impact:' + kind if decision == 'accepted' else None,
                        'method': method, 'method_version': METHODS[method],
                        'rule_id': 'impact-v1/' + kind,
                        'ontology_sha256': sha256(ROOT / 'task2/ontology.json'),
                        'qualifiers': features, 'other_cves': others,
                        'decision': decision, 'reason': reason,
                        'assertion_type': 'text-supported rule extraction', 'human_review': 'Pending'}
            evidence['evidence_id'] = 't2e:' + hashlib.sha256(canonical(evidence).encode()).hexdigest()
            candidates.append(evidence)
    return candidates, []


def extract_all(records, snapshot_sha256, source_url, method):
    candidates, issues = [], []
    for index, record in enumerate(records):
        extracted, errors = extract_record(record, index, snapshot_sha256, source_url, method)
        candidates.extend(extracted)
        issues.extend(errors)
    counts = Counter(c['decision'] for c in candidates)
    return candidates, {'method': method, 'version': METHODS[method], 'input_records': len(records),
                        'candidate_mentions': len(candidates),
                        'accepted': counts['accepted'], 'rejected': counts['rejected'],
                        'unresolved': counts['unresolved'], 'input_issues': issues,
                        'records_without_candidate': len(records) - len({c['cve'] for c in candidates}),
                        'accepted_by_type': dict(Counter(c['impact_type'] for c in candidates if c['decision'] == 'accepted'))}
