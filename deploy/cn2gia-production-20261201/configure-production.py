"""Materialize owner02 private production env from06 originals; never start/connect."""
import argparse
import grp
import importlib.util
import json
import os
from pathlib import Path
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('production_common', Path(__file__).with_name('production-common.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--descriptor-file', required=True)
args = parser.parse_args()
d = m.descriptor(args.descriptor_file)
env, source = m.expected_environment(d)
m.require(m.digest(m.ROOT / 'artifacts/sub2api') == m.BINARY_SHA, 'fixed binary SHA')
m.require(m.digest(m.FALLBACK) == m.FALLBACK_SHA, 'preserved old fallback')
outputs = ['production-06.json', 'production.env', 'production-config.yaml', 'production-seal.json']
m.require(all(not (m.PRIVATE / n).exists() for n in outputs), 'production files exist; review explicitly before replacement')
gid = grp.getgrnam('cn2-fire').gr_gid


def write(name, contents, mode):
    p = m.PRIVATE / name
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        f.write(contents)
    os.chown(p, 0, gid)
    os.chmod(p, mode)


def quote(value):
    m.require('\x00' not in value, 'NUL in source environment')
    # systemd EnvironmentFile quoting, not shell/JSON encoding. $ and ` are
    # literal; real newlines stay inside the quoted assignment.
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


write('production-06.json', json.dumps(d, ensure_ascii=False, indent=2) + '\n', 0o600)
write('production.env', ''.join(k + '=' + quote(v) + '\n' for k, v in sorted(env.items())), 0o600)
# Preserve original YAML bytes. Host/path/pool changes are explicit env overrides.
config = m.private_file(d['source_config_file']).read_bytes()
p = m.PRIVATE / 'production-config.yaml'
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'wb') as f:
    f.write(config)
os.chown(p, 0, gid)
seal = {'owner': '02', 'contract_revision': 6, 'candidate_id': d['candidate_id'],
        'binary_sha256': m.BINARY_SHA,
        'private_files': {n: m.digest(m.PRIVATE / n) for n in outputs if n != 'production-seal.json'},
        'candidate_files': {n: m.digest(m.ROOT / 'production' / n) for n in
                            ['cn2gia-fire.service', 'production-preflight.py', 'production-common.py', 'configure-production.py']},
        'source_parameter_count': len(source), 'changed_parameter_names': sorted(k for k in env if source.get(k) != env[k]),
        'removed_parameter_names': sorted(set(source) & m.REMOVED), 'application_started': False}
write('production-seal.json', json.dumps(seal, ensure_ascii=False, indent=2) + '\n', 0o600)
print('02 production private files prepared from06 originals; no app start, database connection or secret output')
