import json,subprocess
from pathlib import Path
from chakravyuh import escape_registry as registry,runtime
from chakravyuh.evidence import canonical
from chakravyuh.resource_probe import inputs
report={'result':'PASS','reports':[]}
for name in ('corrected-lifecycle','dead-listener-regression'):
    d=json.loads(Path('/tmp/chakravyuh-pr12-'+name+'.json').read_text())
    assert d['component_result']=='PASS' and d['cleanup_verified']
    assert d['source_inputs']==inputs()
    checks=d['lifecycle_observations']['checks']
    if d['dead_listener_injection']:
        assert [k for k,v in checks.items() if not v]==['guard_exit_sink_positive_before_denial']
        assert 'kernel_denial_survives_guard_process_exit' not in checks
        assert d['expected_failure_verified'] and d['injection']['before_running']
        assert d['injection']['after']['Running'] is False and d['injection']['after']['Pid']==0
    else:
        assert all(checks.values()) and checks['kernel_denial_survives_guard_process_exit']
        assert checks['guard_exit_sink_positive_before_denial'] and checks['guard_exit_sink_positive_after_denial']
    g=d['registry'];data=b''.join(canonical(row)+b'\n' for row in g['records'])
    verified=registry.verify(data,bytes.fromhex(g['public_key']),g['checkpoint'],g['instance'])
    m=runtime.load_manifest(d['project']);state,custody=registry.paths(m)
    assert (state/'registry.jsonl').read_bytes()==data
    assert json.loads((custody/'checkpoint.json').read_text())==g['checkpoint']
    assert (custody/'signing.pub').read_bytes().hex()==g['public_key']
    remaining=subprocess.check_output(['docker','ps','-aq','--filter','label=io.chakravyuh.instance='+g['instance']],text=True).split()
    networks=subprocess.check_output(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+d['project']],text=True).split()
    fixtures=subprocess.check_output(['docker','network','ls','-q','--filter','label=io.chakravyuh.instance='+g['instance']],text=True).split()
    assert not remaining and not networks and not fixtures
    report['reports'].append({'name':name,'project':d['project'],'checks':len(checks),
        'expected_negative_control_rejected':d['dead_listener_injection'],'source_hashes_verified':len(inputs()),
        'signatures_verified':len(verified),'actual_journal_checkpoint_verified':True,
        'remaining_containers':remaining,'remaining_networks':networks+fixtures})
print(json.dumps(report,indent=2))
