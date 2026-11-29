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
TEMPLATE_FILES=('llncs.cls','splncs04.bst')

def paper_sources():
    """Bundle only the active input graph, not historical/unused manuscript files."""
    names={'references.bib'}
    pending=['main.tex']
    while pending:
        name=pending.pop()
        if name in names:
            continue
        names.add(name)
        content=(PAPER/name).read_text()
        for dependency in re.findall(r'\\input\{([^}]+)\}',content):
            pending.append(dependency if dependency.endswith('.tex') else dependency+'.tex')
        for dependency in re.findall(r'\\includegraphics(?:\[[^]]*\])?\{([^}]+)\}',content):
            names.add(dependency)
        # Generated table rows use primitive input inside a tabular environment.
        names.update(re.findall(r'\\csname @@input\\endcsname\s+(\S+\.tex)',content))
    return {name:PAPER/name for name in sorted(names)}

def template_sources():
    manifest=json.loads((TEMPLATE/'TEMPLATE-MANIFEST.json').read_text())
    sources={name:TEMPLATE/name for name in TEMPLATE_FILES}
    for name,path in sources.items():
        if hashlib.sha256(path.read_bytes()).hexdigest()!=manifest[name]:
            raise SystemExit('Official template checksum mismatch: '+name)
    return sources

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,default=ROOT/'build/ifip-sec2027')
    args=parser.parse_args()
    destination=args.output.resolve()
    if destination in {ROOT,PAPER,TEMPLATE}:
        raise SystemExit('Use a separate build directory.')
    template=template_sources()
    main_source=(PAPER/'main.tex').read_text()
    authors=(PAPER/'sections/00_authors.tex').read_text()
    if r'\documentclass[runningheads]{llncs}' not in main_source or r'\bibliographystyle{splncs04}' not in main_source:
        raise SystemExit('Expected official Springer class and bibliography style.')
    if 'pending' in authors.lower() or 'anonymous' in authors.lower() or r'\email{' not in authors:
        raise SystemExit('IFIP SEC requires confirmed named authors and affiliations.')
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
    env.update(SOURCE_DATE_EPOCH='1795824000',FORCE_SOURCE_DATE='1',TZ='UTC')
    env['PATH']='/Library/TeX/texbin:'+env.get('PATH','')
    commands=[['pdflatex','-interaction=nonstopmode','-halt-on-error','-no-shell-escape','-jobname=twilight','main.tex'],['bibtex','twilight']]
    commands += [commands[0]]*4  # Settle cross-references and floats.
    with (destination/'build-transcript.txt').open('w') as log:
        for command in commands:
            subprocess.run(command,cwd=destination,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    log=(destination/'twilight.log').read_text(errors='replace')
    problems=re.findall(r'^.*(?:undefined references|Citation .* undefined|Reference .* undefined|Overfull \\[hv]box|destination with the same identifier).*$' ,log,re.M)
    info=subprocess.check_output(['pdfinfo',str(destination/'twilight.pdf')],text=True)
    pages=int(re.search(r'^Pages:\s+(\d+)',info,re.M)[1])
    layout=re.search(r'TWILIGHT-LAYOUT:([0-9.]+)pt,([0-9.]+)pt,([0-9.]+)pt',log)
    if not layout or any(abs(float(a)-b)>0.02 for a,b in zip(layout.groups(),(347.12354,549.1433,12.0))):
        raise SystemExit('Unexpected Springer text dimensions or baseline spacing.')
    result={'venue':'IFIP SEC 2027','named_authors':True,'layout_pt':list(map(float,layout.groups())),'pages':pages,'sha256':hashlib.sha256((destination/'twilight.pdf').read_bytes()).hexdigest(),'diagnostics':problems,
            'template_sha256':{name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in template.items()}}
    (destination/'build-validation.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    if problems or not 1<=pages<=14:
        raise SystemExit('Review build: expected at most 14 pages including references (no appendix in this draft) and clean references/boxes.')

if __name__=='__main__': main()
