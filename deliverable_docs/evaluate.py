"""Reproduce the offline measurements used by deliverable_docs/analysis.pdf. Run from the repository root."""
import json, platform, statistics, subprocess, sys, time
from pathlib import Path
from datetime import date
import yaml
from sable.graph.build import analyze
from sable.fix.planner import finalize_results
from sable.score.voi import compute_voi
from sable.report.html import write_report
from sable.remediate.verification import compare_after_apply, verification_config

root = Path.cwd()
report = {'date': date.today().isoformat(), 'revision': subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
          'python': sys.version.split()[0], 'platform': platform.platform(), 'machine': platform.machine(),
          'processor': (subprocess.check_output(['sysctl', '-n', 'machdep.cpu.brand_string'], text=True).strip() if platform.system() == 'Darwin' else platform.processor()),
          'method': 'One warm-up then 10 sequential in-process runs per target. perf_counter times analyze (including KB loading and validation), finalize_results, compute_voi and write_report. Snapshot loading, Python startup and SSH excluded. Output overwritten on each run.',
          'targets': {}}
for name in ['weak1','weak2','weak3','hardened']:
    base=root/'targets'/name
    snapshot=json.loads((base/'snapshot.json').read_text(encoding='utf-8'))
    expected=yaml.safe_load((base/'expected.yaml').read_text(encoding='utf-8'))
    config={k:expected.get(k,[]) for k in ['extra_entry_points','asset_goals']}
    runs=[]
    output=root/'output'/'evaluation'/name
    for repeat in range(11):
        times=[]; start=time.perf_counter()
        analysis=analyze(snapshot,config); times.append(time.perf_counter())
        complete=finalize_results(analysis,config); times.append(time.perf_counter())
        complete['voi']=compute_voi(complete,config); times.append(time.perf_counter())
        write_report(complete,output); times.append(time.perf_counter())
        if repeat:
            runs.append(dict(zip(['analyze_ms','plan_ms','voi_ms','report_ms','total_ms'],[(times[0]-start)*1000]+[(times[i]-times[i-1])*1000 for i in range(1,4)]+[(times[-1]-start)*1000])))
    actual={(p['entry'],p['goal']) for p in complete['paths']}
    wanted={(p['entry'],p['goal']) for p in expected['expected_paths']}
    actual_high={(p['entry'],p['goal']) for p in complete['paths'] if p['band']=='High'}
    wanted_high={(p['entry'],p['goal']) for p in expected['expected_paths'] if p['band']=='High'}
    automatic=[f['id'] for f in complete['fixes'] if f['execution']=='script_and_apply']
    counts=compare_after_apply(complete,{'applied':automatic},complete,verification_config(complete,config))
    report['targets'][name]={'evidence_count':len(complete['evidence']), 'nodes':len(complete['graph']['nodes']), 'edges':len(complete['graph']['edges']),
      'paths':complete['paths'], 'fixes':complete['fixes'], 'unknowns':complete['unknowns'], 'voi':complete['voi'],
      'missing':complete['missing'], 'no_writes':complete['no_writes'], 'planning':complete['planning'],
      'predicted_all_selected_residual_count':len(complete['residual']['paths']),
      'predicted_automatic_only_residual_count':counts['predicted_residual_paths'],
      'expected_pairs':len(wanted), 'found_expected_pairs':len(actual&wanted),'unexpected_pairs':len(actual-wanted),
      'expected_high_pairs':len(wanted_high),'found_expected_high_pairs':len(wanted_high&actual_high), 'unexpected_high_pairs':len(actual_high-wanted_high),
      'report_bytes':(output/'report.html').stat().st_size, 'runs_ms':runs,
      'timing_summary':{k:{'median':statistics.median(r[k] for r in runs),'min':min(r[k] for r in runs),'max':max(r[k] for r in runs)} for k in runs[0]}}
Path('deliverable_docs/evaluation.json').write_text(json.dumps(report,indent=2)+'\n', encoding='utf-8')
for name,t in report['targets'].items():
    print(name, 'paths', [(p['goal'],p['confidence'],p['band']) for p in t['paths']], 'fixes',[(f['type'],f['execution']) for f in t['fixes']], 'residual', t['predicted_all_selected_residual_count'],t['predicted_automatic_only_residual_count'], 'median ms',round(t['timing_summary']['total_ms']['median'],2))
print(report['platform'],report['processor'])
