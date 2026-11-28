"""Strict scoring with a human-reference gate; no synthetic experimental scores."""
from task2.common import read, save, sha256, table
from task2.extraction import ONTOLOGY


def score(predicted, reference):
    tp=len(predicted & reference)
    fp=len(predicted-reference)
    fn=len(reference-predicted)
    precision=tp/(tp+fp) if tp+fp else 0.0
    recall=tp/(tp+fn) if tp+fn else 0.0
    return {'TP':tp,'FP':fp,'FN':fn,'precision':precision,'recall':recall,
            'F1':2*precision*recall/(precision+recall) if precision+recall else 0.0}


def validate_reference(reference, template, approval):
    if approval.get('status')!='Approved' or not approval.get('approved_by') or not approval.get('date'):
        raise ValueError('Teacher approval must be recorded before final scoring')
    frozen={s['sample_id']:s for s in template['samples']}
    assert len(reference['samples'])==len(frozen)==30
    assert {s['sample_id'] for s in reference['samples']}==set(frozen)
    for sample in reference['samples']:
        original=frozen[sample['sample_id']]
        for key in ('cve','original_text','snapshot_sha256','record_index','source_record','stratum'):
            if sample[key]!=original[key]:
                raise ValueError('Reference source was changed: '+key)
        if sample['status']!='Confirmed' or not sample['reviewer'] or not sample['review_date']:
            raise ValueError('Every passage, including empty negatives, requires human confirmation')
        text=sample['original_text']
        for entity in sample['entities']:
            if entity['type'] not in ONTOLOGY['types']:
                raise ValueError('Unknown impact type')
            if not 0<=entity['start']<entity['end']<=len(text):
                raise ValueError('Invalid entity span')
        entity_keys={(e['start'],e['end'],e['type']) for e in sample['entities']}
        for relation in sample['relations']:
            if relation.get('relation')!='REPORTS_IMPACT' or relation.get('subject')!=sample['cve']:
                raise ValueError('Invalid relation type or direction')
            kind=relation['object'].removeprefix('impact:')
            if (relation['start'],relation['end'],kind) not in entity_keys:
                raise ValueError('Relation has no annotated mention')
            if relation['authentication'] not in ('authenticated','unauthenticated','unspecified'):
                raise ValueError('Invalid authentication value')
        for match in sample['matches']:
            if not any(e['start']==match['start'] and e['end']==match['end'] for e in sample['entities']):
                raise ValueError('Match has no annotated mention')
            if match['impact_id'] is not None and match['impact_id'] not in {'impact:'+k for k in ONTOLOGY['types']}:
                raise ValueError('Invalid canonical entity match')
        if {(m['start'],m['end']) for m in sample['matches']}!={(e['start'],e['end']) for e in sample['entities']}:
            raise ValueError('Every annotated mention needs a matching decision')


def score_method(candidates, samples):
    cves={s['cve'] for s in samples}
    candidates=[c for c in candidates if c['cve'] in cves]
    accepted=[c for c in candidates if c['decision']=='accepted']
    pe={(c['cve'],c['impact_type'],c['start'],c['end']) for c in accepted}
    pr={(c['cve'],'REPORTS_IMPACT',c['impact_id'],c['start'],c['end'],c['qualifiers']['authentication']) for c in accepted}
    ge={(s['cve'],e['type'],e['start'],e['end']) for s in samples for e in s['entities']}
    gr={(s['cve'],r['relation'],r['object'],r['start'],r['end'],r['authentication']) for s in samples for r in s['relations']}
    reference_matches={(s['cve'],m['start'],m['end']):m['impact_id'] for s in samples for m in s['matches']}
    predictions={(c['cve'],c['start'],c['end']):c['canonical_match'] for c in candidates if c['decision']!='rejected'}
    checked=set(reference_matches)&set(predictions)
    correct=sum(predictions[k] is not None and predictions[k]==reference_matches[k] for k in checked)
    unresolved=sum(predictions[k] is None for k in checked)
    matching={'correct':correct,'total_checked':len(checked),'unresolved':unresolved,
              'incorrect_resolved':len(checked)-correct-unresolved,
              'unmatched_predicted_spans':len(set(predictions)-set(reference_matches)),
              'denominator':'exact-span aligned predicted mentions only'}
    errors={'entity_false_positive':sorted(pe-ge),'entity_false_negative':sorted(ge-pe),
            'relation_false_positive':sorted(pr-gr),'relation_false_negative':sorted(gr-pr)}
    per_sample=[{'sample_id':s['sample_id'],'cve':s['cve'],'entities_reference':s['entities'],
                 'relations_reference':s['relations'],
                 'raw_predictions':[c for c in candidates if c['cve']==s['cve']]} for s in samples]
    return {'entities':score(pe,ge),'relations':score(pr,gr),'matching':matching},errors,per_sample


def evaluate_files(out):
    completed=out/'evaluation/reference_completed.json'
    approval=read(out/'evaluation/approval.json')
    if not completed.exists() or approval.get('status')!='Approved':
        save(out/'evaluation/evaluation_status.json',{'status':'Pending','human_reference': 'Pending' if not completed.exists() else 'Needs validation',
             'teacher_approval':approval['status'],'metrics':None,
             'required_files':['evaluation/reference_completed.json','evaluation/approval.json'],
             'instructions':'task2/docs/ANNOTATION_GUIDE_CN.md'})
        print('Final evaluation Pending: human reference and teacher approval required.')
        return
    template=read(out/'evaluation/reference_template.json')
    if approval['reference_template_sha256']!=sha256(out/'evaluation/reference_template.json'):
        raise ValueError('Approval refers to a different sample template')
    reference=read(completed)
    validate_reference(reference,template,approval)
    metrics,errors={},{}
    for method in ('baseline','context'):
        candidates=read(out/f'extraction/{method}.json')['candidates']
        metrics[method],errors[method],cases=score_method(candidates,reference['samples'])
        save(out/f'evaluation/{method}_per_sample.json',cases)
    save(out/'evaluation/reference_freeze.json',{'sha256':sha256(completed),'approval_sha256':sha256(out/'evaluation/approval.json')})
    save(out/'evaluation/metrics.json',metrics)
    save(out/'evaluation/errors.json',errors)
    save(out/'evaluation/evaluation_status.json',{'status':'Pass','human_reference':'Confirmed','teacher_approval':'Approved','metrics':metrics})
    table(out/'evaluation/metrics.csv',[{'method':m,'unit':unit,**values} for m,result in metrics.items() for unit,values in result.items()])
    print(metrics)
