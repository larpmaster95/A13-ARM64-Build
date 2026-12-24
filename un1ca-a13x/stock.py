"""Read the extracted target's own SDHMS policies before applying upstream patches."""
import re, subprocess, sys, tempfile
from pathlib import Path
from port import import_stock
stock, rom = map(Path, sys.argv[1:])
base = stock/'system/system'
target = rom/'target/a13x'
import_stock(stock,target)
apk = base/'priv-app/SamsungDeviceHealthManagerService/SamsungDeviceHealthManagerService.apk'
with tempfile.TemporaryDirectory() as tmp:
    decoded=Path(tmp)/'decoded'
    subprocess.run(['apktool','d','-s',str(apk),'-o',str(decoded)],check=True)
    policies=sorted((decoded/'res/raw').glob('dvfs_policy*.xml'))
    thermal=sorted((decoded/'assets').glob('siop*.xml'))
    config=(target/'config.sh').read_text()
    for kind, choices in [('DVFS',policies),('SSRM',thermal)]:
        relevant=[p for p in choices if 'a13x' in p.stem.split('_')]
        if len(relevant)==1:
            choices=relevant
        if len(choices)!=1 or not re.fullmatch('[a-z][a-z0-9_]*',choices[0].stem):
            sys.exit('Unresolved '+kind+' stock policy selection '+str([p.name for p in choices]))
        source=choices[0]
        config=config.replace('CONFIG_'+kind+'_POLICY_FILENAME=none',
                              'CONFIG_'+kind+'_POLICY_FILENAME='+source.stem)
        dest=target/'dvfs'/(source.name if kind=='DVFS' else 'siop_model.xml')
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes(source.read_bytes())
    (target/'config.sh').write_text(config)
