"""Finalize only06 descriptor + its seal SHA; preserve prepared env/config/keys."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('production_common', Path(__file__).with_name('production-common.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--descriptor-file', required=True)
parser.add_argument('--final-boundary-id', required=True)
args = parser.parse_args()
m.require(os.geteuid() == 0, 'root required')
m.require(args.final_boundary_id.strip(), 'explicit final boundary required')
m.require(not (m.PRIVATE / 'production-activated.json').exists(), 'already activated; finalizer is first-switch only')
state = subprocess.check_output(['systemctl', 'show', 'cn2gia-fire.service', '-p', 'ActiveState', '--value'], text=True).strip()
m.require(state in ('inactive', 'failed'), 'formal Fire must remain stopped')
old = m.descriptor(m.PRIVATE / 'production-06.json')
d = m.descriptor(args.descriptor_file)
seal_path = m.PRIVATE / 'production-seal.json'
seal = m.read_json(seal_path)
m.require(d['candidate_id'] == old['candidate_id'] == seal.get('candidate_id')
          and seal.get('owner') == '02' and seal.get('contract_revision') == 6
          and seal.get('binary_sha256') == m.BINARY_SHA, 'same prepared candidate/seal required')
m.require(d.get('final_boundary_id') == args.final_boundary_id, '06 descriptor must match explicit final boundary')
for key in ['final_data_ready', 'source_fire_stopped', 'fire_billing_queues_reconciled',
            'source_identity_at_final_boundary_verified', 'final_pg_role_non_superuser',
            'file_references_reviewed', 'task_settings_preserved', 'secret_session_continuity_verified',
            'jwt_bootstrap_secret_preserved', 'totp_key_matches_source', 'payment_resume_key_preserved',
            'redis_state_and_absolute_ttl_verified']:
    m.require(d.get(key) is True, '06 final fact missing: ' + key)
m.require(isinstance(d.get('final_pg_role_connection_limit'), int)
          and d['final_pg_role_connection_limit'] >= 16, 'final role connection budget')
review = d.get('migration_review', {})
m.require(review.get('source_commit') == '20d86805aa7d54a3e7614cb8ce3a4f0c790d3ae0'
          and review.get('source_count') == review.get('exact_matches') == 424
          and review.get('missing') == [] and review.get('mismatches') == [], '06 final424 compatibility')
for key in ['extra_history_retained', 'atlas_metadata_unchanged', 'startup_role_permissions_reviewed', 'startup_secret_persistence_reviewed']:
    m.require(review.get(key) is True, '06 final migration review: ' + key)
m.require(set(seal.get('private_files', {})) == {'production-06.json', 'production.env', 'production-config.yaml'}, 'original three-file private seal required')
for name, expected in seal['private_files'].items():
    m.require(m.digest(m.private_file(m.PRIVATE / name)) == expected, 'prepared private seal mismatch: ' + name)
for name, expected in seal['candidate_files'].items():
    m.require(m.digest(m.ROOT / 'production' / name) == expected, 'prepared candidate mismatch: ' + name)
m.require(m.digest(m.ROOT / 'artifacts/sub2api') == m.BINARY_SHA, 'fixed binary identity')
m.require(d['source_config_sha256'] == old['source_config_sha256']
          == m.digest(m.PRIVATE / 'production-config.yaml'), 'original config changed; explicit review required')
m.require(d.get('credential_operations_key_required') == old.get('credential_operations_key_required'), 'original credential-key requirement changed')
key_name = 'secrets/credential-operations.key'
if key_name in old.get('state_files', {}):
    m.require(d.get('state_files', {}).get(key_name) == old['state_files'][key_name], 'original credential key changed')
env, _ = m.expected_environment(d)


def quote(value):
    m.require('\x00' not in value, 'NUL in source environment')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


# Byte equality with the existing canonical configure output verifies all final
# DSN/secret/source effective parameters, without printing or rewriting them.
expected_env = ''.join(k + '=' + quote(v) + '\n' for k, v in sorted(env.items())).encode('utf-8')
m.require(expected_env == (m.PRIVATE / 'production.env').read_bytes(), 'final expected environment changed (DSN/keys/source); no files changed')
m.verify_final_files(d, activated=False)
descriptor_bytes = (json.dumps(d, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
seal['private_files']['production-06.json'] = hashlib.sha256(descriptor_bytes).hexdigest()
seal_bytes = (json.dumps(seal, ensure_ascii=False, indent=2) + '\n').encode('utf-8')


def stage(target, contents):
    fd, name = tempfile.mkstemp(prefix='.' + target.name + '.', dir=m.PRIVATE)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchown(stream.fileno(), 0, target.stat().st_gid)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


descriptor_path = m.PRIVATE / 'production-06.json'
staged = []
try:
    staged.append(stage(descriptor_path, descriptor_bytes))
    staged.append(stage(seal_path, seal_bytes))
    # Descriptor first: between the two atomic replaces, preflight fails closed
    # on the old seal. No environment, config, key or application state is written.
    os.replace(staged[0], descriptor_path)
    os.replace(staged[1], seal_path)
    directory_fd = os.open(m.PRIVATE, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    for path in staged:
        path.unlink(missing_ok=True)
print(json.dumps({'owner': '02', 'finalized': True, 'production_seal_sha256': m.digest(seal_path),
                  'environment_config_keys_unchanged': True, 'app_started': False}))
