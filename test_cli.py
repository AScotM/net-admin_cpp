import json
import subprocess
import sys
import tempfile
from pathlib import Path

binary = str(Path(sys.argv[1]).resolve())

def run(*args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=10)

with tempfile.TemporaryDirectory() as tmp:
    net = Path(tmp) / 'net'
    net.mkdir()
    row = '0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12345\n'
    for proto in ('tcp', 'tcp6', 'udp', 'udp6'):
        (net / proto).write_text('sl local_address remote_address st\n' + (row if proto == 'tcp' else ''))
    args = ('--proc-root', tmp, '--format', 'json')
    result = json.loads(run(*args, '--protocol', 'all').stdout)
    assert result['complete'] and result['count'] == 1
    assert result['connections'][0]['local_address'] == '127.0.0.1'
    assert json.loads(run(*args, '--port', '80').stdout)['count'] == 1
    assert json.loads(run(*args, '--port', '81').stdout)['count'] == 0
    assert run(*args, '--port', '65536').returncode != 0
    assert run(*args, '--ip', 'invalid').returncode != 0
    assert run(*args, '--watch', '1').returncode != 0
    (net / 'tcp6').unlink()
    assert not json.loads(run(*args).stdout)['complete']
    assert run('--proc-root', tmp, '--strict').returncode != 0
    assert 'Socket constellation' in run('--proc-root', tmp, '--observatory').stdout
print('10 assertions passed')
