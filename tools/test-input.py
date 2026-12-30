"""Offline regression for strict owner-dispatch data: no secrets, publications or external calls."""
import hashlib, importlib.util, json, os, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('public_input',Path(__file__).with_name('public_input.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
c=json.loads((p.REVIEW/'release.json').read_bytes())
files=json.loads((p.REVIEW/'manifest.json').read_bytes())
notes=json.loads((p.REVIEW/'notes.json').read_bytes())
data=dict(manifest=files,notes=notes,previous_version=c['previous_version'],previous_zip_sha256=c['previous_zip_sha256'])
def reject(case,env):
    with patch.dict(os.environ,env):
        try: p.settings()
        except (ValueError,TypeError): print('PASS reject',case)
        else: raise AssertionError('unsafe dispatch accepted: '+case)
with tempfile.TemporaryDirectory() as work, patch.dict(os.environ,dict(RUNNER_TEMP=work,REQUEST_MODE='production',
        PUBLIC_COMMIT=c['public_commit'],EXPECTED_SHA256=c['manifest_sha256'],RELEASE_DATA=json.dumps(data))):
    cfg,names,key=p.settings()
    assert cfg['candidate_enabled'] and names==files
    assert (Path(work)/'tow-reviewed/manifest.json').read_bytes()==(p.REVIEW/'manifest.json').read_bytes()
    reject('unknown input field',{'RELEASE_DATA':json.dumps(data|{'url':'other'})})
    reject('duplicate JSON key',{'RELEASE_DATA':'{"manifest":{},"manifest":{}}'})
    reject('wrong public commit format',{'PUBLIC_COMMIT':'main'})
    reject('unreviewed or modified manifest digest',{'EXPECTED_SHA256':'0'*64})
    reject('oversize dispatch',{'RELEASE_DATA':' '*48001})
    reject('fixture with user-provided release fields',{'REQUEST_MODE':'gate-check'})
    reject('invalid notes',{'RELEASE_DATA':json.dumps(data|{'notes':notes|{'ru':['x'*181]}})})
    bad={'assets/../bad':'a'*64,'index.html':'b'*64}
    sig=hashlib.sha256((json.dumps(bad,sort_keys=True,indent=2)+'\n').encode()).hexdigest()
    reject('data-only path traversal',{'RELEASE_DATA':json.dumps(data|{'manifest':bad}),'EXPECTED_SHA256':sig})
    print('PASS current public fixture and data-only canonical result agree exactly')
