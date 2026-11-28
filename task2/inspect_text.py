"""Print a selected original passage with Unicode code-point offsets."""
import argparse
from task2.common import read,run_dir
p=argparse.ArgumentParser()
p.add_argument('sample_id')
a=p.parse_args()
sample=next(s for s in read(run_dir()/'evaluation/reference_template.json')['samples'] if s['sample_id']==a.sample_id)
print(sample['cve'])
print(sample['original_text'])
for index,char in enumerate(sample['original_text']):
 print(index,repr(char))
