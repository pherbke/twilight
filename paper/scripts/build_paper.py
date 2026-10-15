#!/usr/bin/env python3
"""Build in an isolated directory; never overwrite the release PDF."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT=Path(__file__).resolve().parents[1]
PAPER=ROOT/'paper' if (ROOT/'paper').is_dir() else ROOT
TEMPLATE=PAPER
FILES=('main.tex','references.bib','hyperxmp.sty',
       'figures/fig_analytical_policies.pdf','figures/fig_analytical_evidence.pdf')
SOURCE_FOLDERS=('sections','figures','tables','results')
TEMPLATE_FILES=('acmart.cls','ACM-Reference-Format.bst')

def paper_sources():
    names=list(FILES)
    for folder in SOURCE_FOLDERS:
        paths=sorted((PAPER/folder).glob('*.tex'))
        if not paths:
            raise SystemExit('Missing manuscript source directory: '+folder)
        names.extend(str(path.relative_to(PAPER)) for path in paths)
    return {name:PAPER/name for name in names}

def template_sources():
    manifest=json.loads((TEMPLATE/'TEMPLATE-MANIFEST.json').read_text())
    sources={name:TEMPLATE/name for name in TEMPLATE_FILES}
    for name,path in sources.items():
        if hashlib.sha256(path.read_bytes()).hexdigest()!=manifest[name]:
            raise SystemExit('Official template checksum mismatch: '+name)
    return sources

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,default=ROOT/'build/paper')
    args=parser.parse_args()
    destination=args.output.resolve()
    if destination in {ROOT,PAPER,TEMPLATE}:
        raise SystemExit('Use a separate build directory.')
    template=template_sources()
    destination.mkdir(parents=True,exist_ok=True)
    # Prevent prior drafts' balancing state from changing a clean release.
    for suffix in ('aux','bbl','blg','log','out'):
        (destination / ('twilight.' + suffix)).unlink(missing_ok=True)
    for name,path in paper_sources().items():
        target=destination/name
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy2(path,target)
    for name,path in template.items():
        shutil.copy2(path,destination/name)
    shutil.copy2(TEMPLATE/'TEMPLATE-MANIFEST.json',destination/'TEMPLATE-MANIFEST.json')
    env=os.environ.copy()
    env.update(SOURCE_DATE_EPOCH='1791979200',FORCE_SOURCE_DATE='1',TZ='UTC')
    env['PATH']='/Library/TeX/texbin:'+env.get('PATH','')
    commands=[['pdflatex','-interaction=nonstopmode','-halt-on-error','-no-shell-escape','-jobname=twilight','main.tex'],['bibtex','twilight']]
    commands += [commands[0]]*4  # Settle acmart automatic column balancing.
    with (destination/'build-transcript.txt').open('w') as log:
        for command in commands:
            subprocess.run(command,cwd=destination,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    log=(destination/'twilight.log').read_text(errors='replace')
    problems=re.findall(r'^.*(?:undefined references|Citation .* undefined|Reference .* undefined|Overfull \\[hv]box).*$' ,log,re.M)
    info=subprocess.check_output(['pdfinfo',str(destination/'twilight.pdf')],text=True)
    pages=int(re.search(r'^Pages:\s+(\d+)',info,re.M)[1])
    result={'pages':pages,'sha256':hashlib.sha256((destination/'twilight.pdf').read_bytes()).hexdigest(),'diagnostics':problems,
            'template_sha256':{name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in template.items()}}
    (destination/'build-validation.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    if problems or not 4<=pages<=10:
        raise SystemExit('Review build: expected 4–10 pages and clean references/boxes.')

if __name__=='__main__': main()
