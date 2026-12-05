#!/usr/bin/env python3
"""Render IFIP layouts from unchanged recorded CSVs; no new measurements."""
import csv
import hashlib
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'paper/figures'
INPUTS=['evaluation/analytical-split-20261015/policy-curves.csv','evaluation/analytical-split-20261015/evidence-curves.csv','evaluation/availability-results.csv']
plt.rcParams.update({'font.family':'STIXGeneral','font.size':8,'axes.labelsize':8,'legend.fontsize':8,'xtick.labelsize':8,'ytick.labelsize':8,'pdf.fonttype':42})
def read(name):
 with (ROOT/name).open() as f:return list(csv.DictReader(f))
meta={'CreationDate':None,'ModDate':None,'Creator':'Twilight recorded-evidence renderer'}
a,b=read(INPUTS[0]),read(INPUTS[1])
fig,axs=plt.subplots(1,2,figsize=(4.8,2.3)); fig.subplots_adjust(left=.10,right=.98,bottom=.23,top=.87,wspace=.30)
for key,label,col,style in [('designated','Designated','#547A95','--'),('twilight','Twilight','#356B52','-'),('holder_carried','Carried*','#687880','-.')]:
 rows=[r for r in a if r['policy']==key]; axs[0].plot([float(r['mean_lag_hours']) for r in rows],[100*float(r['probability']) for r in rows],label=label,color=col,ls=style)
for lag,col,style in [(1,'#547A95','--'),(6,'#356B52','-'),(24,'#B56F2A','-.')]:
 rows=[r for r in b if float(r['mean_lag_hours'])==lag]; axs[1].plot([float(r['evidence_depth']) for r in rows],[100*float(r['probability']) for r in rows],label=f's = {lag} h',color=col,ls=style)
for ax in axs:
 ax.set(xlim=(1,24),ylim=(0,104),xticks=[1,6,12,18,24],yticks=[0,50,100]); ax.grid(axis='y',alpha=.25); ax.legend(loc='lower left',frameon=True,facecolor='white',framealpha=1,edgecolor='none',handlelength=1.6,labelspacing=.15)
axs[0].legend(loc='upper right',frameon=False,handlelength=1.6,labelspacing=.15)
axs[1].legend(loc='center right',frameon=False,handlelength=1.6,labelspacing=.15)
axs[0].set(title='(a) Admission policies',xlabel='Mean lag s (h)',ylabel='Readiness (%)')
axs[1].set(title='(b) Witness retention',xlabel='Witness depth m')
fig.savefig(OUT/'fig_ifip_analytical.pdf',metadata=meta); plt.close(fig)
rows=read(INPUTS[2]); fig,axs=plt.subplots(3,1,figsize=(4.8,5.3)); fig.subplots_adjust(left=.17,right=.99,top=.95,bottom=.10,hspace=.40)
from matplotlib.colors import LinearSegmentedColormap
cmap=LinearSegmentedColormap.from_list('twilight',['white','#003B5C'])
cols=[(d,s) for d in (1,6,24,72) for s in (1,6,24)]; yrows=[(a,k) for a in (24,72,168) for k in (1,4,24)]
assert len(rows)==324 and all(int(r['trials'])==100000 for r in rows)
for ax,model in zip(axs,['exponential','lognormal','correlated']):
 values={(float(r['offline_hours']),float(r['mean_sync_hours']),float(r['max_age_hours']),int(r['retained_epochs'])):float(r['agreed_percent']) for r in rows if r['lag_model']==model}
 assert len(values)==108 and set(values)=={(d,s,a,k) for d,s in cols for a,k in yrows}
 data=np.array([[values[d,s,a,k] for d,s in cols] for a,k in yrows]); ax.imshow(data,vmin=0,vmax=100,cmap=cmap,aspect='auto')
 ax.set_title('Shared outage (correlated)' if model=='correlated' else model.capitalize(),fontsize=9,pad=3); ax.set_yticks(range(9),[f'{a}, {k}' for a,k in yrows]); ax.set_ylabel(r'$(\Delta, k)$'); ax.set_xticks(range(12),[f'{d}\n{s}' for d,s in cols]); ax.tick_params(length=0,pad=2)
 for y in range(9):
  for x in range(12):ax.text(x,y,str(round(data[y,x])),ha='center',va='center',fontsize=8,color='white' if data[y,x]>=55 else 'black')
 for boundary in (2.5,5.5):ax.axhline(boundary,color='#808080',linewidth=.45)
 for boundary in (2.5,5.5,8.5):ax.axvline(boundary,color='#808080',linewidth=.45)
axs[-1].set_xlabel('Offline duration d (h), mean lag s (h)')
fig.savefig(OUT/'fig_ifip_retention.pdf',metadata=meta); plt.close(fig)
report={'scope':'Layout regeneration from recorded evidence; no reruns','inputs':{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in INPUTS},'outputs':{n:hashlib.sha256((OUT/n).read_bytes()).hexdigest() for n in ['fig_ifip_analytical.pdf','fig_ifip_retention.pdf']}}
p=ROOT/'build/ifip-sec2027/figure-provenance.json';p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(report,indent=2)+'\n')
