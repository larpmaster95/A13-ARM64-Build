"""Surface actionable reports in the CI log without using Actions storage."""
import json
from pathlib import Path
root=Path(__file__).resolve().parent
for folder in ('candidate/metadata-reports','candidate/networking','OneUI7-output'):
    for p in sorted((root/folder).glob('*.json')):
        print(f'--- {p.relative_to(root)} ---',flush=True)
        try: data=json.loads(p.read_text())
        except (OSError,ValueError) as e: print(str(e));continue
        if 'differences' in data:
            print(json.dumps({k:v for k,v in data.items() if k!='differences'},indent=2)[:16000]); print(json.dumps(data['differences'][:10],indent=2)[:32000])
        else: print(json.dumps(data,indent=2)[:24000])
