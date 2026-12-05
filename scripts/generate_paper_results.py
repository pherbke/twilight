#!/usr/bin/env python3
"""Generate manuscript table rows from the recorded evidence."""
import csv
import math
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]
RESTART_STUDY = ROOT / 'evaluation/three-credential-restart-20261130'

def rows(name):
    with (ROOT / 'evaluation' / name).open(newline='') as f:
        return list(csv.DictReader(f))

def restart_rows():
    renderer = runpy.run_path(str(RESTART_STUDY / 'table_rows.py'))['table_rows']
    with (RESTART_STUDY / 'recorded/decisions.csv').open(newline='') as recorded:
        rendered = renderer(list(csv.DictReader(recorded)))
    if rendered != (RESTART_STUDY / 'recorded/retention_rows.tex').read_text():
        raise ValueError('Three-credential table differs from the recorded decisions.')
    return rendered

def wilson_bounds(successes, trials):
    proportion = successes / trials
    squared_z = 1.959963984540054 ** 2
    denominator = 1 + squared_z / trials
    center = (proportion + squared_z / (2 * trials)) / denominator
    radius = math.sqrt(proportion * (1 - proportion) / trials + squared_z / (4 * trials ** 2)) * math.sqrt(squared_z) / denominator
    return 100 * (center - radius), 100 * (center + radius)

def generated():
    core = rows('witness-core-benchmark-results.csv')
    micro = []
    for r in core:
        micro.append(f"{r['retained_epochs']} & {int(r['offer_bytes_json']):,} & "
                     f"{float(r['selection_median_us']):.2f} ({float(r['selection_p95_us']):.2f}) & "
                     f"{float(r['binding_median_us']):.2f} ({float(r['binding_p95_us']):.2f}) " + r'\\')
    availability = rows('availability-results.csv')
    offline_coordinates = []
    for duration, command in [(1, 'twOfflineOneCoordinates'), (6, 'twOfflineSixCoordinates'), (24, 'twOfflineDayCoordinates')]:
        selected = [row for row in availability if row['lag_model']=='exponential' and float(row['offline_hours'])==duration and float(row['mean_sync_hours'])==6 and float(row['max_age_hours'])==24]
        selected.sort(key=lambda row:int(row['retained_epochs']))
        assert [int(row['retained_epochs']) for row in selected]==[1,4,24]
        coordinates = ' '.join(f"({row['retained_epochs']},{float(row['agreed_percent']):g})" for row in selected)
        offline_coordinates.append('\\newcommand{\\'+command+'}{'+coordinates+'}\n')
    models = []
    for model, label in [('exponential','Independent exponential'),('lognormal','Heavy-tailed lognormal'),('correlated','Correlated shared outage')]:
        selected = [r for r in availability if r['lag_model']==model and float(r['offline_hours'])==6 and float(r['mean_sync_hours'])==6 and float(r['max_age_hours'])==24]
        selected.sort(key=lambda r:int(r['retained_epochs']))
        assert len(selected)==3
        models.append(label+' & '+' & '.join(f"{float(r['agreed_percent']):.1f}" for r in selected)+' '+r'\\')
    policies = rows('policy-comparison.csv')
    policy_rows = []
    for model,label in [('exponential','Exponential'),('lognormal','Lognormal'),('correlated','Shared outage')]:
        values = {r['policy']: float(r['percent']) for r in policies if r['model']==model}
        policy_rows.append(label+' & '+' & '.join(f"{values[p]:.1f}" for p in ['designated','twilight','holder_carried'])+' '+r'\\')
    witness = [r for r in rows('witness-retention.csv') if r['model']=='exponential']
    ready_coords = ' '.join(f"({r['evidence_epochs']},{r['percent']})" for r in witness)
    root_coords = ' '.join(f"({r['evidence_epochs']},{int(r['root_agreements'])/1000:.3f})" for r in witness)
    retention = [row for row in availability if row['lag_model']=='exponential' and float(row['offline_hours'])==6 and float(row['mean_sync_hours'])==6 and float(row['max_age_hours'])==24]
    retention.sort(key=lambda row:int(row['retained_epochs']))
    assert [int(row['retained_epochs']) for row in retention]==[1,4,24]
    no_common_coords = ' '.join(f"({row['retained_epochs']},{row['no_common_percent']})" for row in retention)
    stale_coords = ' '.join(f"({row['retained_epochs']},{row['unknown_stale_percent']})" for row in retention)
    ready_intervals = ' '.join(f"({row['evidence_epochs']},{row['percent']}) += (0,{float(row['ci95_high'])-float(row['percent']):.3f}) -= (0,{float(row['percent'])-float(row['ci95_low']):.3f})" for row in witness)
    completion = rows('completion-results.csv')
    complete_coords = ' '.join(f"({r['m']},{int(r['VALID'])/int(r['trials'])*100:.1f})" for r in completion if r['model']=='exponential')
    complete_intervals = []
    for row in completion:
        if row['model'] != 'exponential':
            continue
        percent = int(row['VALID']) / int(row['trials']) * 100
        low, high = wilson_bounds(int(row['VALID']), int(row['trials']))
        complete_intervals.append(f"({row['m']},{percent:.1f}) += (0,{high-percent:.3f}) -= (0,{percent-low:.3f})")
    visual_coordinates = (r'\newcommand{\twNoCommonCoordinates}{'+no_common_coords+'}\n'
                          +r'\newcommand{\twStaleCoordinates}{'+stale_coords+'}\n'
                          +r'\newcommand{\twReadyIntervals}{'+ready_intervals+'}\n'
                          +r'\newcommand{\twCompletedIntervals}{'+' '.join(complete_intervals)+'}\n'
                          +r'\newcommand{\twOverlapPercent}{'+f"{int(witness[0]['root_agreements'])/1000:.1f}"+'}\n')
    return {'tables.tex':''.join(offline_coordinates)+visual_coordinates+r'\newcommand{\twCompletedCoordinates}{'+complete_coords+'}\n'+r'\newcommand{\twReadyCoordinates}{'+ready_coords+'}\n'+r'\newcommand{\twRootCoordinates}{'+root_coords+'}\n'+r'\newcommand{\twMicroRows}{'+ '\n'.join(micro)+'}\n'+r'\newcommand{\twModelRows}{'+'\n'.join(models)+'}\n'+r'\newcommand{\twPolicyRows}{'+'\n'.join(policy_rows)+'}\n'}

if __name__ == '__main__':
    destination=ROOT/'paper/results'
    destination.mkdir(parents=True,exist_ok=True)
    results = generated()
    results['retention_rows.tex'] = restart_rows()
    for name, content in results.items():
        (destination/name).write_text(content)
    print('Generated evidence-derived table rows and all numerical plot coordinates.')
