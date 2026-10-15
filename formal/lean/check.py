#!/usr/bin/env python3
"""Check Lean proofs and kernel-checked concrete agreement with the Python model."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT/'evaluation'))
from historical_witnesses import usable_epoch

source = HERE/'Twilight.lean'
text = source.read_text()
# This artifact intentionally contains neither admitted proofs nor custom axioms.
assert not re.search(r'\b(sorry|admit|axiom|unsafe)\b', text)
version = subprocess.check_output(['lean', '--version'], cwd=HERE, text=True).strip()
assert 'version 4.35.0,' in version, version
checked = subprocess.run(['lean', '-DwarningAsError=true', source.name], cwd=HERE, text=True, capture_output=True, check=True)
assert 'sorryAx' not in checked.stdout
examples = []
for h in (-30, -25, -24, -10, -7, -1, 0):
    for v in (-30, -25, -24, -10, -7, -1, 0):
        for k in (1, 4, 24):
            for m in sorted({1, min(4, k), k}):
                for age in (6, 24):
                    result = usable_epoch(h, v, k, m, age)
                    expected = 'none' if result is None else f'some ({result})'
                    examples.append(f'example : Twilight.select ({h}) ({v}) {k} {m} {age} = {expected} := by decide')
with tempfile.TemporaryDirectory(prefix='twilight-lean-') as tmp:
    test = Path(tmp)/'CrossCheck.lean'
    test.write_text(text+'\n'+'\n'.join(examples)+'\n')
    subprocess.run(['lean', '-DwarningAsError=true', str(test)], cwd=HERE, capture_output=True, text=True, check=True)
report = dict(lean_version=version,source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
              named_theorems=len(re.findall(r'^theorem ',text,re.M)),
              main_theorem_axioms=checked.stdout.strip().splitlines(),
              admitted_proofs=0,custom_axioms=0,python_model_concrete_checks=len(examples),
              scope='Consecutive-history integer model only. No Python refinement proof, identity/hash/signature model, cryptographic circuit or ZK security theorem.')
(HERE/'validation.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
